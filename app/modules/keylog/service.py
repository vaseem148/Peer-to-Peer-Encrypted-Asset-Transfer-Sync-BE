"""The public log of device keys, kept as a Merkle tree (RFC 9162).

If the server ever gave somebody a wrong key for a device, the key would have to stand in this log,
where its owner sees it, or the log would have to be rewritten, which every device notices that
remembers an earlier head.
"""

import hashlib
from collections.abc import Callable
from datetime import UTC, datetime
from functools import lru_cache

from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import func, select, text, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.errors import AppError, NotFound
from app.modules.devices.models import Device
from app.modules.keylog.models import KeyLogEntry, KeyLogNode
from qanat.encoding import pack
from qanat.kdf import hkdf
from qanat.keys import DeviceKeys
from qanat.merkle import EMPTY, Tree, leaf_hash, node_hash
from qanat.p256 import N

LOCK = 7_340_110


@lru_cache(maxsize=2)
def log_keys(secret: str) -> DeviceKeys:
    """The log signs its heads like a device signs an operation."""
    scalar = int.from_bytes(hkdf(secret.encode(), b"", b"qanat key log", 48), "big") % (N - 1) + 1
    key = ec.derive_private_key(scalar, ec.SECP256R1())
    return DeviceKeys(key, key)


def account_of(user_id: object) -> str:
    """The log is public, so it names accounts by a hash. Whoever knows the id can find the lines."""
    return hashlib.sha256(pack("qanat account v1", str(user_id))).hexdigest()


def milliseconds(at: datetime) -> int:
    return int(at.timestamp() * 1000)


def leaf_of(entry: KeyLogEntry) -> bytes:
    return pack(
        "qanat key log v1",
        entry.kind,
        entry.account,
        entry.device,
        entry.sign_key,
        entry.agree_key,
        entry.by,
        entry.signature,
        milliseconds(entry.created_at),
    )


async def length(session: AsyncSession) -> int:
    last: int | None = await session.scalar(select(func.max(KeyLogEntry.index)))
    return 0 if last is None else last + 1


async def append(
    session: AsyncSession, kind: str, device: Device, by: str, signature: bytes
) -> KeyLogEntry:
    """Adds a line inside the caller's transaction, one after the other across all instances."""
    await session.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": LOCK})
    now = datetime.now(UTC)
    entry = KeyLogEntry(
        index=await length(session),
        kind=kind,
        account=account_of(device.user_id),
        device=device.id,
        sign_key=device.sign_key,
        agree_key=device.agree_key,
        by=by,
        signature=signature,
        created_at=now.replace(microsecond=now.microsecond // 1000 * 1000),
    )
    session.add(entry)
    level, index, value = 0, entry.index, leaf_hash(leaf_of(entry))
    session.add(KeyLogNode(level=level, index=index, hash=value))
    while index & 1:
        left = await session.get_one(KeyLogNode, (level, index - 1))
        level, index, value = level + 1, index >> 1, node_hash(left.hash, value)
        session.add(KeyLogNode(level=level, index=index, hash=value))
    await session.flush()
    return entry


async def ask[T](session: AsyncSession, size: int, question: Callable[[Tree], T]) -> T:
    """Answers with one query: first a tree that only writes down which nodes the answer needs."""
    wanted: list[tuple[int, int]] = []

    def note(level: int, index: int) -> bytes:
        wanted.append((level, index))
        return b""

    question(Tree(size, note))
    rows = await session.execute(
        select(KeyLogNode.level, KeyLogNode.index, KeyLogNode.hash).where(
            tuple_(KeyLogNode.level, KeyLogNode.index).in_(wanted)
        )
    )
    nodes: dict[tuple[int, int], bytes] = {(at, number): value for at, number, value in rows}
    return question(Tree(size, lambda level, index: nodes[level, index]))


async def root(session: AsyncSession, size: int) -> bytes:
    return await ask(session, size, lambda tree: tree.root()) if size else EMPTY


def head_message(size: int, root_: bytes, at: int) -> bytes:
    return pack("qanat tree head v1", size, root_, at)


async def signed_head(session: AsyncSession, settings: Settings) -> tuple[int, bytes, int, bytes]:
    size = await length(session)
    top = await root(session, size)
    at = milliseconds(datetime.now(UTC))
    return size, top, at, log_keys(settings.log_secret).sign(head_message(size, top, at))


async def check_size(session: AsyncSession, size: int) -> None:
    if size > await length(session):
        raise AppError("LOG_SHORTER", "The log has not grown to that size", 409)


async def consistency(session: AsyncSession, first: int, second: int) -> list[bytes]:
    await check_size(session, second)
    if not 0 < first <= second:
        raise AppError("BAD_RANGE", "The first size comes before the second", 422)
    return await ask(session, second, lambda tree: tree.consistency(first))


async def inclusion(session: AsyncSession, index: int, size: int) -> list[bytes]:
    await check_size(session, size)
    if index >= size:
        raise NotFound("Entry")
    return await ask(session, size, lambda tree: tree.inclusion(index))
