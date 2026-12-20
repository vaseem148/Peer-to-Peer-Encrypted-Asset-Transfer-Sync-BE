"""Keys of a shared folder: one secret per epoch, sealed for every device that may read it.

When a device or a person is removed, a new epoch begins with a new secret, and the removed ones do
not get it. What they could read before they may have copied, so old chunks are not sealed again.
"""

import hashlib
import hmac
import secrets
from collections.abc import Iterable
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from qanat import hpke
from qanat.encoding import pack
from qanat.kdf import hkdf
from qanat.keys import DeviceKeys, DeviceRecord, verify

_NONCE = bytes(12)


class DamagedChunk(Exception):
    """The server or another device handed out something else than what was stored."""


def new_secret() -> bytes:
    return secrets.token_bytes(32)


class VaultKeys:
    """Everything that one epoch secret is used for, each with a key of its own."""

    def __init__(self, secret: bytes, vault: str, epoch: int) -> None:
        salt = pack("qanat vault v1", vault, epoch)
        self.epoch = epoch
        self.operations = hkdf(secret, salt, b"operations")
        self.signal = hkdf(secret, salt, b"signal")
        self._ids = hkdf(secret, salt, b"chunk ids")
        self._chunks = hkdf(secret, salt, b"chunks")

    def chunk_id(self, digest: bytes) -> bytes:
        """The same chunk has the same id inside a vault, so it is stored once. Outside it the id
        means nothing: whoever has a certain file cannot ask the server whether it is in here."""
        return hmac.digest(self._ids, digest, "sha256")

    def seal_chunk(self, data: bytes) -> tuple[bytes, bytes]:
        name = self.chunk_id(hashlib.sha256(data).digest())
        return name, AESGCM(self._key(name)).encrypt(_NONCE, data, name)

    def open_chunk(self, name: bytes, blob: bytes) -> bytes:
        try:
            data = AESGCM(self._key(name)).decrypt(_NONCE, blob, name)
        except (InvalidTag, ValueError) as exc:
            raise DamagedChunk("The chunk was changed") from exc
        if self.chunk_id(hashlib.sha256(data).digest()) != name:
            raise DamagedChunk("The chunk is not the one that was asked for")
        return data

    def _key(self, name: bytes) -> bytes:
        """A key for one chunk. It only ever seals this content, so the nonce can stay zero."""
        return hkdf(self._chunks, b"", name)


@dataclass(frozen=True)
class Grant:
    """The secret of an epoch, sealed for one device and signed by the device that sealed it.
    Without the signature the server could hand out a secret of its own and read along."""

    vault: str
    epoch: int
    device: str
    enc: bytes
    ct: bytes
    by: str
    signature: bytes

    def message(self) -> bytes:
        return pack(
            "qanat grant v1", self.vault, self.epoch, self.device, self.enc, self.ct, self.by
        )

    def signed_by(self, sign_key: bytes) -> bool:
        return verify(sign_key, self.message(), self.signature)


def _purpose(vault: str, epoch: int, device: str) -> bytes:
    return pack("qanat vault key v1", vault, epoch, device)


def grant(secret: bytes, vault: str, epoch: int, to: DeviceRecord, by: DeviceKeys) -> Grant:
    enc, ct = hpke.seal(to.agree_key, _purpose(vault, epoch, to.id), secret)
    unsigned = Grant(vault, epoch, to.id, enc, ct, by.id, b"")
    return Grant(**{**unsigned.__dict__, "signature": by.sign(unsigned.message())})


def grants(
    secret: bytes, vault: str, epoch: int, to: Iterable[DeviceRecord], by: DeviceKeys
) -> list[Grant]:
    return [grant(secret, vault, epoch, device, by) for device in to]


def open_grant(given: Grant, keys: DeviceKeys) -> bytes:
    purpose = _purpose(given.vault, given.epoch, given.device)
    return hpke.open_(keys.agree, given.enc, purpose, given.ct)
