"""Devices of an account. Only a device that is already in can let another one in."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import AppError, Conflict, Forbidden, NotFound
from app.core.realtime import publish
from app.modules.auth.models import User
from app.modules.devices.models import Device, DeviceKind, DeviceStatus
from app.modules.keylog.service import append
from qanat.keys import DeviceRecord, approval_message, device_id, revocation_message, verify

MOST_DEVICES = 200  # an account of the demo is shared by its visitors


def record_of(device: Device) -> DeviceRecord:
    return DeviceRecord(
        id=device.id,
        user_id=str(device.user_id),
        name=device.name,
        sign_key=device.sign_key,
        agree_key=device.agree_key,
        approved_by=device.approved_by,
        approval=device.approval,
        revoked_by=device.revoked_by,
        revocation=device.revocation,
    )


async def devices_of(session: AsyncSession, *users: uuid.UUID) -> list[Device]:
    """Also the pending and the revoked ones: the chain of approvals can run through them."""
    stmt = select(Device).where(Device.user_id.in_(users)).order_by(Device.created_at, Device.id)
    return list(await session.scalars(stmt))


async def active_device(session: AsyncSession, user_id: uuid.UUID, device: str) -> Device:
    found = await session.get(Device, device)
    if found is None or found.user_id != user_id:
        raise NotFound("Device")
    if found.status is not DeviceStatus.ACTIVE:
        raise Forbidden("This device is not approved")
    return found


async def _lock(session: AsyncSession, user_id: uuid.UUID) -> None:
    await session.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:key))"), {"key": f"devices:{user_id}"}
    )


async def register(
    session: AsyncSession,
    user_id: uuid.UUID,
    *,
    name: str,
    kind: DeviceKind,
    sign_key: bytes,
    agree_key: bytes,
    by: str | None,
    signature: bytes | None,
) -> Device:
    """A new device waits for approval. Two exceptions: the first one of an account approves itself,
    and a device that is in can bring the approval along (the recovery phrase)."""
    await _lock(session, user_id)
    new_id = device_id(sign_key, agree_key)
    if (known := await session.get(Device, new_id)) is not None:
        if known.user_id != user_id:
            raise Conflict("DEVICE_TAKEN", "These keys belong to another account")
        return known
    count = await session.scalar(
        select(func.count()).select_from(Device).where(Device.user_id == user_id)
    )
    if (count or 0) >= MOST_DEVICES:
        raise Conflict("TOO_MANY_DEVICES", "Remove a device before adding another one")
    device = Device(
        id=new_id, user_id=user_id, name=name, kind=kind, sign_key=sign_key, agree_key=agree_key,
        status=DeviceStatus.PENDING, created_at=datetime.now(UTC),
    )  # fmt: skip
    session.add(device)
    await session.flush()
    if by is not None and signature is not None:
        if by == new_id and count:
            raise Forbidden("Only the first device of an account approves itself")
        await _approve(session, device, by, signature)
    await publish(session, user_id, {"type": "devices.changed"})
    return device


async def approve(
    session: AsyncSession, user_id: uuid.UUID, device: str, by: str, signature: bytes
) -> Device:
    await _lock(session, user_id)
    found = await session.get(Device, device)
    if found is None or found.user_id != user_id:
        raise NotFound("Device")
    if found.status is not DeviceStatus.PENDING:
        raise Conflict("NOT_PENDING", "This device does not wait for an approval")
    if by == device:
        raise Forbidden("A device cannot approve itself")
    await _approve(session, found, by, signature)
    await publish(session, user_id, {"type": "devices.changed"})
    return found


async def _approve(session: AsyncSession, device: Device, by: str, signature: bytes) -> None:
    approver = device if by == device.id else await active_device(session, device.user_id, by)
    message = approval_message(str(device.user_id), device.id, by)
    if not verify(approver.sign_key, message, signature):
        raise AppError("BAD_SIGNATURE", "The approval is not signed by that device", 422)
    device.status = DeviceStatus.ACTIVE
    device.approved_by, device.approval = by, signature
    device.approved_at = datetime.now(UTC)
    device.log_index = (await append(session, "approve", device, by, signature)).index


async def revoke(
    session: AsyncSession, user_id: uuid.UUID, device: str, by: str, signature: bytes
) -> Device:
    await _lock(session, user_id)
    found = await active_device(session, user_id, device)
    user = await session.get_one(User, user_id)
    if user.is_demo and found.kind is not DeviceKind.BROWSER:
        raise Conflict("DEMO_ONLY", "The next visitor of the demo needs this device")
    approver = await active_device(session, user_id, by)
    if not verify(
        approver.sign_key, revocation_message(str(user_id), found.id, approver.id), signature
    ):
        raise AppError("BAD_SIGNATURE", "The revocation is not signed by that device", 422)
    active = await session.scalar(
        select(func.count())
        .select_from(Device)
        .where(Device.user_id == user_id, Device.status == DeviceStatus.ACTIVE)
    )
    if active == 1:
        raise Conflict("LAST_DEVICE", "Nobody could open the folders without this device")
    found.status = DeviceStatus.REVOKED
    found.revoked_by, found.revocation = approver.id, signature
    found.revoked_at = datetime.now(UTC)
    await append(session, "revoke", found, approver.id, signature)
    await publish(session, user_id, {"type": "devices.changed"})
    return found


async def forget_pending(session: AsyncSession, user_id: uuid.UUID, device: str) -> None:
    found = await session.get(Device, device)
    if found is None or found.user_id != user_id:
        raise NotFound("Device")
    if found.status is not DeviceStatus.PENDING:
        raise Conflict("NOT_PENDING", "This device does not wait for an approval")
    await session.delete(found)
    await publish(session, user_id, {"type": "devices.changed"})
