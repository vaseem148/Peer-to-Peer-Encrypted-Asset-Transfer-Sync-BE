"""SPAKE2 (RFC 9382) with P-256, SHA-256, HKDF and HMAC.

Two people who share a few short words get a strong key out of them. Whoever listens, or stands in
the middle, learns nothing to try words against later: every guess needs a live answer from the other
side, and that side counts.
"""

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Literal

from qanat import p256
from qanat.kdf import hkdf

# The two points of the standard, for which nobody knows the discrete logarithm.
M = p256.decode(bytes.fromhex("02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"))
N = p256.decode(bytes.fromhex("03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49"))


class WrongCode(Exception):
    """The other side used other words, or somebody changed a message on the way."""


@dataclass(frozen=True)
class Agreement:
    key: bytes
    """Ke of the standard: 16 bytes that both sides share once the confirmations were right."""
    confirm: bytes
    """What this side sends to prove that it has the key."""
    expected: bytes
    """What the other side has to send."""

    def check(self, received: bytes) -> None:
        if not hmac.compare_digest(received, self.expected):
            raise WrongCode("The other side used another code")


def password_scalar(secret: bytes, context: str) -> int:
    """48 bytes, so that the remainder is as good as random. The words are not stretched with a slow
    hash: nobody can try them offline, which is the point of SPAKE2."""
    return int.from_bytes(hkdf(secret, b"qanat code v1", context.encode(), 48), "big") % p256.N


class Spake2:
    def __init__(
        self,
        side: Literal["a", "b"],
        w: int,
        *,
        id_a: bytes,
        id_b: bytes,
        aad: bytes = b"",
        random: int | None = None,
    ) -> None:
        self._side = side
        self._w = w % p256.N
        self._ids = (id_a, id_b)
        self._aad = aad
        self._x = random if random is not None else secrets.randbelow(p256.N - 1) + 1
        self._mine, self._theirs = (M, N) if side == "a" else (N, M)
        blind = p256.multiply(self._w, self._mine)
        self.message = p256.encode(p256.add(p256.multiply(self._x, p256.G), blind))

    def finish(self, received: bytes) -> Agreement:
        unblind = p256.negate(p256.multiply(self._w, self._theirs))
        try:
            shared = p256.multiply(self._x, p256.add(p256.decode(received), unblind))
        except ValueError as exc:
            raise WrongCode("That is not an answer of this protocol") from exc
        a, b = (self.message, received) if self._side == "a" else (received, self.message)
        w = self._w.to_bytes(32, "big")
        transcript = b"".join(
            len(part).to_bytes(8, "little") + part
            for part in (*self._ids, a, b, p256.encode(shared), w)
        )
        digest = hashlib.sha256(transcript).digest()
        confirmation = hkdf(digest[16:], b"", b"ConfirmationKeys" + self._aad, 32)
        of_a = hmac.digest(confirmation[:16], transcript, "sha256")
        of_b = hmac.digest(confirmation[16:], transcript, "sha256")
        mine, theirs = (of_a, of_b) if self._side == "a" else (of_b, of_a)
        return Agreement(digest[:16], mine, theirs)
