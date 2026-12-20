"""Bytes in JSON: URL-safe base64 without padding, with a fixed or a largest length."""

from typing import Annotated, Any

from pydantic import AfterValidator, Field, PlainSerializer, WithJsonSchema

from qanat.encoding import b64, unb64


def _wire(most: int, exact: int | None) -> Any:
    def read(value: str | bytes) -> bytes:
        data = unb64(value, exact) if isinstance(value, str) else value
        if len(data) > most:
            raise ValueError(f"At most {most} bytes")
        return data

    return Annotated[
        str | bytes,
        Field(max_length=most * 4 // 3 + 4),
        AfterValidator(read),
        PlainSerializer(b64, return_type=str, when_used="json"),
        WithJsonSchema({"type": "string", "description": "base64url without padding"}),
    ]


Point = _wire(65, 65)  # an uncompressed public key of P-256
Signature = _wire(64, 64)
Hash = _wire(32, 32)
SmallBytes = _wire(256, None)
SealedText = _wire(512 * 1024, None)

DeviceId = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
