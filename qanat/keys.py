"""Devices and who vouches for them.

A device is two key pairs, one to sign and one to receive keys. Its id is a hash of both public
halves, so nobody can put other keys under a known id. Every device of an account was approved with a
signature by an earlier one, back to the first, the root. That chain is what other devices check:
the server only carries it.
"""

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from qanat.encoding import b64, pack, unb64
from qanat.hpke import public_bytes, public_key
from qanat.kdf import hkdf
from qanat.p256 import N

_ES256 = ec.ECDSA(hashes.SHA256())
PHRASE_ROUNDS = 100_000


def device_id(sign_key: bytes, agree_key: bytes) -> str:
    return hashlib.sha256(pack("qanat device v1", sign_key, agree_key)).hexdigest()[:32]


def verify(sign_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(signature) != 64:
        return False
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    try:
        public_key(sign_key).verify(encode_dss_signature(r, s), message, _ES256)
    except (InvalidSignature, ValueError):
        return False
    return True


class DeviceKeys:
    def __init__(self, sign: ec.EllipticCurvePrivateKey, agree: ec.EllipticCurvePrivateKey) -> None:
        self._sign = sign
        self.agree = agree
        self.sign_key = public_bytes(sign.public_key())
        self.agree_key = public_bytes(agree.public_key())
        self.id = device_id(self.sign_key, self.agree_key)

    @classmethod
    def generate(cls) -> "DeviceKeys":
        return cls(ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1()))

    @classmethod
    def from_phrase(cls, phrase: str, user_id: str) -> "DeviceKeys":
        """The recovery phrase is a device without a machine: the same words always give the same
        keys. Twelve words are 96 random bits, so the slow hash is a habit and not the protection."""
        words = " ".join(phrase.lower().split())
        salt = pack("qanat recovery v1", user_id)
        seed = hashlib.pbkdf2_hmac("sha256", words.encode(), salt, PHRASE_ROUNDS)

        def key(purpose: bytes) -> ec.EllipticCurvePrivateKey:
            scalar = int.from_bytes(hkdf(seed, b"", purpose, 48), "big") % (N - 1) + 1
            return ec.derive_private_key(scalar, ec.SECP256R1())

        return cls(key(b"sign"), key(b"agree"))

    def sign(self, message: bytes) -> bytes:
        """64 bytes, r and s, the form that browsers use."""
        r, s = decode_dss_signature(self._sign.sign(message, _ES256))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def to_json(self) -> dict[str, str]:
        def scalar(key: ec.EllipticCurvePrivateKey) -> str:
            return b64(key.private_numbers().private_value.to_bytes(32, "big"))

        return {"sign": scalar(self._sign), "agree": scalar(self.agree)}

    @classmethod
    def from_json(cls, data: dict[str, str]) -> "DeviceKeys":
        def key(text: str) -> ec.EllipticCurvePrivateKey:
            return ec.derive_private_key(int.from_bytes(unb64(text, 32), "big"), ec.SECP256R1())

        return cls(key(data["sign"]), key(data["agree"]))


def approval_message(user_id: str, device: str, by: str) -> bytes:
    return pack("qanat approve v1", user_id, device, by)


def revocation_message(user_id: str, device: str, by: str) -> bytes:
    return pack("qanat revoke v1", user_id, device, by)


@dataclass(frozen=True)
class DeviceRecord:
    """A device as the server lists it. Nothing in it is believed before `trusted_devices`."""

    id: str
    user_id: str
    name: str
    sign_key: bytes
    agree_key: bytes
    approved_by: str | None = None
    approval: bytes | None = None
    revoked_by: str | None = None
    revocation: bytes | None = None

    @property
    def keys_match(self) -> bool:
        return device_id(self.sign_key, self.agree_key) == self.id


@dataclass(frozen=True)
class Trusted:
    root: str
    devices: dict[str, DeviceRecord]
    """Every device with an unbroken chain to the root, also those that were revoked later."""
    revoked: frozenset[str]

    @property
    def active(self) -> list[DeviceRecord]:
        return [d for d in self.devices.values() if d.id not in self.revoked]


def trusted_devices(records: Iterable[DeviceRecord], root: str | None = None) -> Trusted:
    """Follows the approvals from the root. Devices whose chain is broken are left out, whatever the
    server says about them. `root` is the first device as this reader knows it already."""
    waiting = {d.id: d for d in records if d.keys_match and d.approved_by and d.approval}
    first = root or next((d.id for d in waiting.values() if d.approved_by == d.id), "")
    trusted: dict[str, DeviceRecord] = {}
    found = True
    while found:
        found = False
        for device in list(waiting.values()):
            by = (
                waiting.get(device.id)
                if device.id == first
                else trusted.get(device.approved_by or "")
            )
            if by is None or (device.id == first and device.approved_by != first):
                continue
            del waiting[device.id]
            message = approval_message(device.user_id, device.id, by.id)
            if verify(by.sign_key, message, device.approval or b""):
                trusted[device.id] = device
                found = True
    revoked = frozenset(
        d.id
        for d in trusted.values()
        if d.revocation
        and (by := trusted.get(d.revoked_by or "")) is not None
        and verify(by.sign_key, revocation_message(d.user_id, d.id, by.id), d.revocation)
    )
    return Trusted(first, trusted, revoked)


def safety_number(root_a: str, root_b: str) -> str:
    """Thirty digits that two people can compare on the phone. Equal digits: nobody is in between."""
    digest = hashlib.sha512(pack("qanat safety v1", *sorted((root_a, root_b)))).digest()
    groups = (int.from_bytes(digest[i : i + 5], "big") % 100_000 for i in range(0, 30, 5))
    return " ".join(f"{group:05d}" for group in groups)
