"""The server's side of shared folders: it puts sealed operations in an order and keeps sealed chunks.

What it can check it checks: who is a member, that signatures and chains are right, that a device has
the same history as this server. That keeps the log clean. It is not what the devices rely on: they
check everything again, with keys that this server does not have.
"""

import uuid
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, func, literal_column, or_, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import metrics
from app.core.config import Settings
from app.core.errors import AppError, Conflict, Forbidden, NotFound
from app.core.realtime import publish
from app.modules.auth.deps import CurrentUser
from app.modules.auth.models import User
from app.modules.devices.models import Device, DeviceStatus
from app.modules.devices.router import DeviceOut
from app.modules.devices.service import active_device
from app.modules.vaults.access import require_vault
from app.modules.vaults.models import (
    Vault,
    VaultChunk,
    VaultGrant,
    VaultMember,
    VaultOperation,
    VaultRole,
)
from app.modules.vaults.schemas import (
    EpochIn,
    GrantIn,
    MemberIn,
    MemberOut,
    OperationIn,
    OperationOut,
    RawChunk,
    RawOperation,
    RawOut,
    VaultDetail,
    VaultIn,
    VaultOut,
)
from qanat.chunks import MAX
from qanat.keys import verify
from qanat.oplog import START, Operation, first_head, next_head
from qanat.sealed import TAG
from qanat.vaults import Grant

MOST_VAULTS = 50
MOST_MEMBERS = 20
LARGEST_CHUNK = MAX + TAG


def operation_of(vault: uuid.UUID, data: OperationIn) -> Operation:
    return Operation(vault=str(vault), **data.model_dump(exclude={"seq"}))


# ---------------------------------------------------------------------------- the log


async def append(
    session: AsyncSession, vault: Vault, user_id: uuid.UUID, operations: Sequence[OperationIn]
) -> int:
    """Numbers the operations. The row of the vault is locked, so they come one after the other."""
    for data in operations:
        op = operation_of(vault.id, data)
        try:
            await _check(session, vault, user_id, op)
        except AppError:
            metrics.OPERATIONS.labels("refused").inc()
            raise
        vault.length += 1
        digest = op.hash()
        vault.head = next_head(vault.head, digest)
        session.add(
            VaultOperation(
                vault_id=vault.id, seq=vault.length, device_id=op.device, epoch=op.epoch,
                counter=op.counter, prev=op.prev, at=op.at, head=op.head, ct=op.ct,
                signature=op.signature, hash=digest, log_head=vault.head,
            )
        )  # fmt: skip
        await session.flush()
        metrics.OPERATIONS.labels("accepted").inc()
    vault.updated_at = datetime.now(UTC)
    await publish(session, vault.id, {"type": "vault.changed", "length": vault.length})
    return vault.length


async def _check(session: AsyncSession, vault: Vault, user_id: uuid.UUID, op: Operation) -> None:
    device = await active_device(session, user_id, op.device)
    if op.epoch != vault.epoch:
        raise Conflict("OLD_EPOCH", "The folder has a new key", {"epoch": vault.epoch})
    if not verify(device.sign_key, op.message(), op.signature):
        raise AppError("BAD_SIGNATURE", "The operation is not signed by that device", 422)
    last = (
        await session.execute(
            select(VaultOperation.counter, VaultOperation.hash)
            .where(VaultOperation.vault_id == vault.id, VaultOperation.device_id == op.device)
            .order_by(VaultOperation.counter.desc())
            .limit(1)
        )
    ).one_or_none()
    counter, prev = (last.counter, last.hash) if last else (0, START)
    if op.counter != counter + 1 or op.prev != prev:
        raise Conflict("CHAIN", "Read the log again, then repeat", {"counter": counter})
    if op.at > vault.length or op.head != await head_at(session, vault, op.at):
        raise Conflict("FORK", "This device and the server have two different histories")


async def head_at(session: AsyncSession, vault: Vault, length: int) -> bytes:
    if length == vault.length:
        return vault.head
    if length == 0:
        return first_head(str(vault.id))
    return (await session.get_one(VaultOperation, (vault.id, length))).log_head


async def operations(
    session: AsyncSession, vault_id: uuid.UUID, after: int, limit: int
) -> list[OperationOut]:
    rows = await session.scalars(
        select(VaultOperation)
        .where(VaultOperation.vault_id == vault_id, VaultOperation.seq > after)
        .order_by(VaultOperation.seq)
        .limit(limit)
    )
    return [
        OperationOut(
            seq=row.seq, device=row.device_id, epoch=row.epoch, counter=row.counter, prev=row.prev,
            at=row.at, head=row.head, ct=row.ct, signature=row.signature,
        )
        for row in rows
    ]  # fmt: skip


# ---------------------------------------------------------------------------- keys and people


async def add_grants(
    session: AsyncSession,
    vault: Vault,
    user_id: uuid.UUID,
    grants: Iterable[GrantIn],
    people: set[uuid.UUID],
) -> None:
    """Stores sealed keys. They have to come from a device of the caller and go to active devices of
    `people`, the members after this step."""
    given = list(grants)
    senders = {by: await active_device(session, user_id, by) for by in {g.by for g in given}}
    wanted = {g.device for g in given}
    targets = {d.id: d for d in await session.scalars(select(Device).where(Device.id.in_(wanted)))}
    rows: list[dict[str, Any]] = []
    for g in given:
        target = targets.get(g.device)
        if target is None or target.user_id not in people:
            raise Forbidden("A key was sealed for a device that is not in the folder")
        if target.status is not DeviceStatus.ACTIVE:
            raise Conflict("DEVICE_GONE", "A key was sealed for a device that is not active")
        if g.epoch > vault.epoch:
            raise Conflict("OLD_EPOCH", "The folder has no such key", {"epoch": vault.epoch})
        sealed = Grant(vault=str(vault.id), **g.model_dump())
        if not sealed.signed_by(senders[g.by].sign_key):
            raise AppError("BAD_SIGNATURE", "The key is not signed by that device", 422)
        row = {"vault_id": vault.id, "device_id": g.device, **g.model_dump(exclude={"device"})}
        rows.append(row)
    await session.execute(insert(VaultGrant).values(rows).on_conflict_do_nothing())


async def member_ids(session: AsyncSession, vault_id: uuid.UUID) -> set[uuid.UUID]:
    return set(
        await session.scalars(select(VaultMember.user_id).where(VaultMember.vault_id == vault_id))
    )


async def create(
    session: AsyncSession, user: CurrentUser, data: VaultIn, settings: Settings
) -> VaultDetail:
    owned = await session.scalar(
        select(func.count())
        .select_from(VaultMember)
        .where(VaultMember.user_id == user.id, VaultMember.role == VaultRole.OWNER)
    )
    if (owned or 0) >= MOST_VAULTS:
        raise Conflict("TOO_MANY_VAULTS", "Delete a folder before adding another one")
    if await session.get(Vault, data.id) is not None:
        raise Conflict("VAULT_EXISTS", "A folder with this id exists")
    vault = Vault(
        id=data.id, epoch=1, length=0, head=first_head(str(data.id)), stored_bytes=0,
        quota_bytes=settings.demo_quota_bytes if user.is_demo else settings.vault_quota_bytes,
        is_demo=user.is_demo, created_at=datetime.now(UTC), updated_at=datetime.now(UTC),
    )  # fmt: skip
    session.add(vault)
    await session.flush()
    session.add(VaultMember(vault_id=vault.id, user_id=user.id, role=VaultRole.OWNER))
    await session.flush()
    await append(session, vault, user.id, data.operations)
    await add_grants(session, vault, user.id, data.grants, {user.id})
    await publish(session, user.id, {"type": "vaults.changed"})
    return await detail(session, data.id, user.id)


async def add_member(
    session: AsyncSession, vault_id: uuid.UUID, user: CurrentUser, data: MemberIn
) -> VaultDetail:
    """The signed operation, the keys and the right to fetch come together or not at all."""
    vault, _ = await require_vault(session, vault_id, user.id, owner=True, lock=True)
    people = await member_ids(session, vault_id)
    if data.user_id in people:
        raise Conflict("ALREADY_MEMBER", "This person is in the folder")
    if len(people) >= MOST_MEMBERS:
        raise Conflict("TOO_MANY_PEOPLE", f"A folder has at most {MOST_MEMBERS} people")
    person = await session.get(User, data.user_id)
    if person is None:
        raise NotFound("Person")
    if person.is_demo != user.is_demo:
        raise Conflict("DEMO_ONLY", "Demo accounts share folders only with each other")
    session.add(VaultMember(vault_id=vault_id, user_id=person.id, role=data.role))
    await session.flush()
    await append(session, vault, user.id, [data.operation])
    await add_grants(session, vault, user.id, data.grants, people | {person.id})
    await publish(session, person.id, {"type": "vaults.changed"})
    return await detail(session, vault_id, user.id)


async def new_epoch(
    session: AsyncSession, vault_id: uuid.UUID, user: CurrentUser, data: EpochIn
) -> VaultDetail:
    """Every member may renew the key, for example after losing a device. Only an owner takes
    somebody out."""
    person = data.remove
    vault, _ = await require_vault(session, vault_id, user.id, owner=person is not None, lock=True)
    if data.epoch != vault.epoch + 1:
        raise Conflict("OLD_EPOCH", "The folder has a new key", {"epoch": vault.epoch})
    people = await member_ids(session, vault_id)
    if person is not None:
        if person == user.id:
            raise Conflict("LAST_OWNER", "An owner cannot take themselves out")
        if person not in people:
            raise NotFound("Person")
        await session.execute(
            delete(VaultMember).where(
                VaultMember.vault_id == vault_id, VaultMember.user_id == person
            )
        )
        people.discard(person)
        await publish(session, person, {"type": "vaults.changed"})
    vault.epoch = data.epoch
    await append(session, vault, user.id, [data.operation])
    await add_grants(session, vault, user.id, data.grants, people)
    return await detail(session, vault_id, user.id)


async def remove(session: AsyncSession, vault_id: uuid.UUID, user: CurrentUser) -> None:
    vault, _ = await require_vault(session, vault_id, user.id, owner=True, lock=True)
    people = await member_ids(session, vault_id)
    if vault.is_demo and len(people) > 1:
        raise Conflict("DEMO_ONLY", "The next visitor of the demo needs this folder")
    await session.delete(vault)
    for person in people:
        await publish(session, person, {"type": "vaults.changed"})


# ---------------------------------------------------------------------------- reading


def _out(vault: Vault, role: VaultRole, people: int) -> VaultOut:
    return VaultOut(
        id=vault.id, role=role, epoch=vault.epoch, length=vault.length, head=vault.head,
        stored_bytes=vault.stored_bytes, quota_bytes=vault.quota_bytes, is_demo=vault.is_demo,
        people=people, created_at=vault.created_at, updated_at=vault.updated_at,
    )  # fmt: skip


async def vaults_of(session: AsyncSession, user_id: uuid.UUID) -> list[VaultOut]:
    people = (
        select(func.count())
        .select_from(VaultMember)
        .where(VaultMember.vault_id == Vault.id)
        .correlate(Vault)
        .scalar_subquery()
    )
    mine = VaultMember.__table__.alias("mine")
    rows = await session.execute(
        select(Vault, mine.c.role, people.label("people"))
        .join(mine, mine.c.vault_id == Vault.id)
        .where(mine.c.user_id == user_id)
        .order_by(Vault.created_at, Vault.id)
    )
    return [_out(row.Vault, VaultRole(row.role), row.people) for row in rows]


async def detail(session: AsyncSession, vault_id: uuid.UUID, user_id: uuid.UUID) -> VaultDetail:
    vault, role = await require_vault(session, vault_id, user_id)
    members = (
        await session.execute(
            select(User, VaultMember.role)
            .join(VaultMember, VaultMember.user_id == User.id)
            .where(VaultMember.vault_id == vault_id)
            .order_by(VaultMember.created_at, User.name)
        )
    ).all()
    authors = (
        select(Device.user_id)
        .join(VaultOperation, VaultOperation.device_id == Device.id)
        .where(VaultOperation.vault_id == vault_id)
    )
    devices = await session.scalars(
        select(Device)
        .where(
            Device.status != DeviceStatus.PENDING,
            or_(Device.user_id.in_([m.User.id for m in members]), Device.user_id.in_(authors)),
        )
        .order_by(Device.created_at, Device.id)
    )
    grants = await session.scalars(
        select(VaultGrant)
        .join(Device, Device.id == VaultGrant.device_id)
        .where(VaultGrant.vault_id == vault_id, Device.user_id == user_id)
        .order_by(VaultGrant.epoch)
    )
    return VaultDetail(
        **_out(vault, role, len(members)).model_dump(),
        members=[
            MemberOut(
                user_id=m.User.id,
                name=m.User.name,
                email=m.User.email,
                color=m.User.color,
                role=m.role,
            )
            for m in members
        ],
        devices=[DeviceOut.model_validate(d) for d in devices],
        grants=[
            GrantIn(
                epoch=g.epoch,
                device=g.device_id,
                enc=g.enc,
                ct=g.ct,
                by=g.by,
                signature=g.signature,
            )
            for g in grants
        ],
    )


async def raw(session: AsyncSession, vault_id: uuid.UUID, limit: int) -> RawOut:
    ops = await session.execute(
        select(
            VaultOperation.seq,
            VaultOperation.device_id,
            VaultOperation.epoch,
            func.length(VaultOperation.ct).label("size"),
            func.substr(VaultOperation.ct, 1, 48).label("start"),
            VaultOperation.created_at,
        )
        .where(VaultOperation.vault_id == vault_id)
        .order_by(VaultOperation.seq.desc())
        .limit(limit)
    )
    chunks = await session.execute(
        select(VaultChunk.id, VaultChunk.size, func.substr(VaultChunk.body, 1, 48).label("start"))
        .where(VaultChunk.vault_id == vault_id)
        .order_by(VaultChunk.created_at.desc(), VaultChunk.id)
        .limit(limit)
    )
    chunk_count = await session.scalar(
        select(func.count()).select_from(VaultChunk).where(VaultChunk.vault_id == vault_id)
    )
    grant_count = await session.scalar(
        select(func.count()).select_from(VaultGrant).where(VaultGrant.vault_id == vault_id)
    )
    return RawOut(
        operations=[
            RawOperation(
                seq=o.seq,
                device=o.device_id,
                epoch=o.epoch,
                size=o.size,
                start=o.start,
                at=o.created_at,
            )
            for o in ops
        ],
        chunks=[RawChunk(id=c.id, size=c.size, start=c.start) for c in chunks],
        chunk_count=chunk_count or 0,
        grants=grant_count or 0,
    )


# ---------------------------------------------------------------------------- chunks


async def missing(session: AsyncSession, vault_id: uuid.UUID, ids: Sequence[bytes]) -> list[bytes]:
    stored = set(
        await session.scalars(
            select(VaultChunk.id).where(VaultChunk.vault_id == vault_id, VaultChunk.id.in_(ids))
        )
    )
    return [chunk for chunk in dict.fromkeys(ids) if chunk not in stored]


async def store_chunk(
    session: AsyncSession, vault_id: uuid.UUID, user_id: uuid.UUID, chunk: bytes, body: bytes
) -> tuple[bool, int]:
    """Counts the bytes in the same statement that checks the quota, so two uploads at the same time
    cannot both take the last free megabyte."""
    vault, _ = await require_vault(session, vault_id, user_id)
    if not TAG < len(body) <= LARGEST_CHUNK:
        raise AppError("CHUNK_SIZE", f"A chunk has {TAG + 1} to {LARGEST_CHUNK} bytes", 422)
    added = await session.scalar(
        insert(VaultChunk)
        .values(vault_id=vault_id, id=chunk, size=len(body), body=body)
        .on_conflict_do_nothing()
        .returning(literal_column("1"))
    )
    if added is None:
        return False, vault.stored_bytes
    total = await session.scalar(
        text(
            "UPDATE vaults SET stored_bytes = stored_bytes + :size"
            " WHERE id = :id AND stored_bytes + :size <= quota_bytes RETURNING stored_bytes"
        ),
        {"size": len(body), "id": vault_id},
    )
    if total is None:
        raise AppError(
            "QUOTA", "The folder is full on this server", 413, {"quota": vault.quota_bytes}
        )
    metrics.CHUNK_BYTES.labels("in").inc(len(body))
    return True, int(total)


async def read_chunk(session: AsyncSession, vault_id: uuid.UUID, chunk: bytes) -> bytes:
    found = await session.get(VaultChunk, (vault_id, chunk))
    if found is None:
        raise NotFound("Chunk")
    metrics.CHUNK_BYTES.labels("out").inc(found.size)
    return found.body
