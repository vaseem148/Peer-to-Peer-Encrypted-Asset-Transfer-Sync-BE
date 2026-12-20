"""Cuts files where their content says so (FastCDC).

Blocks of a fixed size all change when a byte is inserted at the front. Here a cut is made where a
hash over the last 32 bytes has enough zeros, so after an insertion the following cuts fall into the
same places again, and only the chunk around the change is new. That is what makes a second version
cheap, and it needs no other version to compare with.
"""

import hashlib
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache
from io import BytesIO
from typing import TYPE_CHECKING, BinaryIO

if TYPE_CHECKING:
    import numpy as np
    from numpy.typing import NDArray

MIN = 16 * 1024
NORMAL = 64 * 1024
MAX = 256 * 1024
WINDOW = 32
# Below the normal size 18 bits have to be zero, above it 14: sizes gather around the normal one.
EARLY_SHIFT = 32 - 18
LATE_SHIFT = 32 - 14


@dataclass(frozen=True)
class Chunk:
    data: bytes
    hash: bytes


@lru_cache(maxsize=1)
def gear() -> "NDArray[np.uint32]":
    """A random number for every byte value, the same on every device."""
    import numpy as np

    digests = (hashlib.sha256(b"qanat gear" + bytes([value])).digest() for value in range(256))
    return np.array([int.from_bytes(d[:4], "big") for d in digests], dtype=np.uint32)


def cut(window: bytes) -> int:
    """Length of the first chunk of `window`, which holds MAX bytes or the rest of the file.

    The hash of position i is the sum of gear[byte i-k] << k for k < 32. Going byte by byte is slow in
    Python, but the sum can be doubled: a hash over 2n bytes is the hash over n bytes plus the one n
    places earlier, shifted by n. Five steps on whole arrays give all positions.
    """
    import numpy as np

    size = min(len(window), MAX)
    if size <= MIN:
        return size
    start = MIN - (WINDOW - 1)
    hashes = gear()[np.frombuffer(window, np.uint8, size - start, start)]
    for step in (1, 2, 4, 8, 16):
        doubled = hashes.copy()
        doubled[step:] += hashes[:-step] << np.uint32(step)
        hashes = doubled
    hashes = hashes[WINDOW - 1 :]
    early = np.flatnonzero(hashes[: NORMAL - MIN] >> np.uint32(EARLY_SHIFT) == 0)
    if early.size:
        return MIN + int(early[0]) + 1
    late = np.flatnonzero(hashes[NORMAL - MIN :] >> np.uint32(LATE_SHIFT) == 0)
    return NORMAL + int(late[0]) + 1 if late.size else size


def split(source: bytes | BinaryIO) -> Iterator[Chunk]:
    stream = BytesIO(source) if isinstance(source, bytes) else source
    buffer = b""
    while True:
        while len(buffer) < MAX and (more := stream.read(4 * MAX)):
            buffer += more
        if not buffer:
            return
        length = cut(buffer[:MAX])
        data, buffer = buffer[:length], buffer[length:]
        yield Chunk(data, hashlib.sha256(data).digest())
