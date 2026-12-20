"""The channel between two devices: every message sealed with AES-256-GCM under a counter.

The counter is not sent. Both sides count, so a message that was dropped, repeated or moved does not
open any more than one that was changed. Each direction of each path has a key of its own, and a new
connection makes new ones: a counter never meets the same key twice.
"""

from dataclasses import dataclass
from typing import Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from qanat.kdf import hkdf

Path = Literal["signal", "direct", "relay"]
TAG = 16


class Tampered(Exception):
    """A message was changed, dropped, repeated or put in another place."""


class Sealer:
    def __init__(self, key: bytes) -> None:
        self._aes = AESGCM(key)
        self.count = 0

    def seal(self, data: bytes) -> bytes:
        nonce = self.count.to_bytes(12, "big")
        self.count += 1
        return self._aes.encrypt(nonce, data, None)


class Opener:
    def __init__(self, key: bytes) -> None:
        self._aes = AESGCM(key)
        self.count = 0

    def open(self, sealed: bytes) -> bytes:
        try:
            data = self._aes.decrypt(self.count.to_bytes(12, "big"), sealed, None)
        except (InvalidTag, ValueError) as exc:
            raise Tampered(f"Message {self.count} does not belong here") from exc
        self.count += 1
        return data


@dataclass(frozen=True)
class Pair:
    out: Sealer
    into: Opener


def open_path(key: bytes, path: Path, side: Literal["a", "b"]) -> Pair:
    """`key` is what SPAKE2 gave, `side` is a for the sender of the file."""
    other = "b" if side == "a" else "a"
    return Pair(
        Sealer(hkdf(key, b"qanat channel v1", f"{path} from {side}".encode())),
        Opener(hkdf(key, b"qanat channel v1", f"{path} from {other}".encode())),
    )


def resume_secret(key: bytes) -> bytes:
    """Takes the place of the words when the two find each other again after a lost connection."""
    return hkdf(key, b"qanat channel v1", b"resume")
