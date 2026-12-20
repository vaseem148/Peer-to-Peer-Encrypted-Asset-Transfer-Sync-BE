"""Bytes as text, and an encoding for signed data that has exactly one meaning."""

import binascii


def b64(data: bytes) -> str:
    """URL-safe base64 without padding."""
    return binascii.b2a_base64(data, newline=False).decode().translate(_TO_URL).rstrip("=")


def unb64(text: str, length: int | None = None) -> bytes:
    """Strict: one value has one spelling, so nobody can send the same bytes as two texts."""
    if any(ch in "+/=" for ch in text):
        raise ValueError("Not URL-safe base64")
    padded = text.translate(_FROM_URL) + "=" * (-len(text) % 4)
    data = binascii.a2b_base64(padded, strict_mode=True)
    if b64(data) != text:
        raise ValueError("Base64 with loose bits at its end")
    if length is not None and len(data) != length:
        raise ValueError(f"Expected {length} bytes, got {len(data)}")
    return data


_TO_URL = str.maketrans("+/", "-_")
_FROM_URL = str.maketrans("-_", "+/")


def pack(*fields: str | int | bytes) -> bytes:
    """Every field goes after its own length. Two different lists never give the same bytes, which is
    what a signature needs: joined with a separator, "ab"+"c" and "a"+"bc" could be confused."""
    out = bytearray()
    for field in fields:
        if isinstance(field, int):
            raw = field.to_bytes(8, "big")
        else:
            raw = field.encode() if isinstance(field, str) else field
        out += len(raw).to_bytes(4, "big") + raw
    return bytes(out)
