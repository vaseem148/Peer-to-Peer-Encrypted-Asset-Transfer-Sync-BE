import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Query
from pydantic import EmailStr, Field
from sqlalchemy import select

from app.core.errors import AppError
from app.core.schemas import ERROR_RESPONSES, ApiModel, OkResponse
from app.core.wire import DeviceId, Point, Signature
from app.deps import SessionDep
from app.modules.auth.deps import AuthUser, LimiterDep
from app.modules.auth.models import User
from app.modules.devices import service
from app.modules.devices.models import Device, DeviceKind, DeviceStatus

router = APIRouter(tags=["devices"], responses=ERROR_RESPONSES)


class DeviceOut(ApiModel):
    id: DeviceId
    user_id: uuid.UUID
    name: str
    kind: DeviceKind
    status: DeviceStatus
    sign_key: Point
    agree_key: Point
    approved_by: DeviceId | None
    approval: Signature | None
    revoked_by: DeviceId | None
    revocation: Signature | None
    log_index: int | None
    created_at: datetime
    approved_at: datetime | None
    revoked_at: datetime | None
    last_seen_at: datetime | None


class Signed(ApiModel):
    by: DeviceId
    signature: Signature


class DeviceIn(ApiModel):
    name: str = Field(min_length=1, max_length=80)
    kind: DeviceKind = DeviceKind.BROWSER
    sign_key: Point
    agree_key: Point
    approval: Signed | None = None


class PersonOut(ApiModel):
    """What a device needs to share a folder with somebody."""

    user_id: uuid.UUID
    name: str
    email: str
    devices: list[DeviceOut]


def device_out(device: Device) -> DeviceOut:
    return DeviceOut.model_validate(device)


@router.get("/devices", response_model=list[DeviceOut])
async def list_devices(user: AuthUser, session: SessionDep) -> list[DeviceOut]:
    return [device_out(d) for d in await service.devices_of(session, user.id)]


@router.post("/devices", response_model=DeviceOut, status_code=201)
async def add_device(
    data: DeviceIn, user: AuthUser, session: SessionDep, limiter: LimiterDep
) -> DeviceOut:
    limiter.hit(f"device:{user.id}", capacity=40, per_seconds=600)
    async with session.begin():
        device = await service.register(
            session,
            user.id,
            name=data.name.strip() or "Device",
            kind=data.kind,
            sign_key=data.sign_key,
            agree_key=data.agree_key,
            by=data.approval.by if data.approval else None,
            signature=data.approval.signature if data.approval else None,
        )
        return device_out(device)


@router.post("/devices/{device_id}/approve", response_model=DeviceOut)
async def approve_device(
    device_id: DeviceId, data: Signed, user: AuthUser, session: SessionDep
) -> DeviceOut:
    async with session.begin():
        return device_out(
            await service.approve(session, user.id, device_id, data.by, data.signature)
        )


@router.post("/devices/{device_id}/revoke", response_model=DeviceOut)
async def revoke_device(
    device_id: DeviceId, data: Signed, user: AuthUser, session: SessionDep
) -> DeviceOut:
    async with session.begin():
        return device_out(
            await service.revoke(session, user.id, device_id, data.by, data.signature)
        )


@router.delete("/devices/{device_id}", response_model=OkResponse)
async def delete_pending(device_id: DeviceId, user: AuthUser, session: SessionDep) -> OkResponse:
    """Takes back a device that was never approved."""
    async with session.begin():
        await service.forget_pending(session, user.id, device_id)
    return OkResponse()


@router.get("/people", response_model=PersonOut)
async def find_person(
    email: Annotated[EmailStr, Query()],
    user: AuthUser,
    session: SessionDep,
    limiter: LimiterDep,
) -> PersonOut:
    """Looks up the devices of somebody to share a folder with. Slow on purpose: an address that has
    an account is worth something to people who collect addresses."""
    limiter.hit(f"people:{user.id}", capacity=20, per_seconds=600)
    person = await session.scalar(select(User).where(User.email == email.lower()))
    if person is None:
        raise AppError("USER_NOT_FOUND", "No account uses that email", 404)
    devices = await service.devices_of(session, person.id)
    if not any(d.status is DeviceStatus.ACTIVE for d in devices):
        raise AppError("NO_DEVICE", "That account has no device yet that could read a folder", 409)
    return PersonOut(
        user_id=person.id,
        name=person.name,
        email=person.email,
        devices=[device_out(d) for d in devices],
    )
