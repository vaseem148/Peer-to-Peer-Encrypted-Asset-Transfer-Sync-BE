"""HPKE (RFC 9180), base mode, single shot: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM.

This is how a vault key reaches one device and no other. Base mode does not say who sealed it, so
every sealed key also carries a signature (see `vaults.Grant`).
"""

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from qanat.kdf import expand, extract

_KEM_SUITE = b"KEM" + (0x0010).to_bytes(2, "big")
_SUITE = b"HPKE" + b"".join(part.to_bytes(2, "big") for part in (0x0010, 0x0001, 0x0001))


class CannotOpen(Exception):
    """Sealed for somebody else, for another purpose, or changed on the way."""


def public_bytes(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def public_key(data: bytes) -> ec.EllipticCurvePublicKey:
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), data)


def _labeled_extract(suite: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return extract(salt, b"HPKE-v1" + suite + label + ikm)


def _labeled_expand(suite: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    return expand(prk, length.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info, length)


def _shared_secret(dh: bytes, enc: bytes, recipient: bytes) -> bytes:
    prk = _labeled_extract(_KEM_SUITE, b"", b"eae_prk", dh)
    return _labeled_expand(_KEM_SUITE, prk, b"shared_secret", enc + recipient, 32)


def _key_and_nonce(shared_secret: bytes, info: bytes) -> tuple[bytes, bytes]:
    psk_id_hash = _labeled_extract(_SUITE, b"", b"psk_id_hash", b"")
    info_hash = _labeled_extract(_SUITE, b"", b"info_hash", info)
    context = b"\x00" + psk_id_hash + info_hash
    secret = _labeled_extract(_SUITE, shared_secret, b"secret", b"")
    return (
        _labeled_expand(_SUITE, secret, b"key", context, 16),
        _labeled_expand(_SUITE, secret, b"base_nonce", context, 12),
    )


def seal(
    recipient: bytes,
    info: bytes,
    plaintext: bytes,
    aad: bytes = b"",
    ephemeral: ec.EllipticCurvePrivateKey | None = None,
) -> tuple[bytes, bytes]:
    """Returns the public half of a key that is used once, and the sealed text."""
    once = ephemeral or ec.generate_private_key(ec.SECP256R1())
    enc = public_bytes(once.public_key())
    dh = once.exchange(ec.ECDH(), public_key(recipient))
    key, nonce = _key_and_nonce(_shared_secret(dh, enc, recipient), info)
    return enc, AESGCM(key).encrypt(nonce, plaintext, aad)


def open_(
    private: ec.EllipticCurvePrivateKey, enc: bytes, info: bytes, sealed: bytes, aad: bytes = b""
) -> bytes:
    try:
        dh = private.exchange(ec.ECDH(), public_key(enc))
        shared = _shared_secret(dh, enc, public_bytes(private.public_key()))
        key, nonce = _key_and_nonce(shared, info)
        return AESGCM(key).decrypt(nonce, sealed, aad)
    except (InvalidTag, ValueError) as exc:
        raise CannotOpen("This was not sealed for this device") from exc
