"""Open to everybody: the log is only useful if strangers can check it."""

from typing import Annotated

from fastapi import APIRouter, Query
from sqlalchemy import select

from app.core.schemas import ERROR_RESPONSES, ApiModel
from app.core.wire import DeviceId, Hash, Point, Signature
from app.deps import SessionDep
from app.modules.auth.deps import SettingsDep
from app.modules.keylog import service
from app.modules.keylog.models import KeyLogEntry

router = APIRouter(prefix="/log", tags=["key log"], responses=ERROR_RESPONSES)


class HeadOut(ApiModel):
    size: int
    root: Hash
    at: int
    signature: Signature
    key: Point


class EntryOut(ApiModel):
    index: int
    kind: str
    account: str
    device: DeviceId
    sign_key: Point
    agree_key: Point
    by: DeviceId
    signature: Signature
    at: int


class ProofOut(ApiModel):
    proof: list[Hash]


Size = Annotated[int, Query(ge=0, le=2**40)]


@router.get("/head", response_model=HeadOut)
async def head(session: SessionDep, settings: SettingsDep) -> HeadOut:
    size, root, at, signature = await service.signed_head(session, settings)
    key = service.log_keys(settings.log_secret).sign_key
    return HeadOut(size=size, root=root, at=at, signature=signature, key=key)


@router.get("/entries", response_model=list[EntryOut])
async def entries(
    session: SessionDep,
    start: Size = 0,
    limit: Annotated[int, Query(ge=1, le=256)] = 100,
    account: Annotated[str | None, Query(pattern=r"^[0-9a-f]{64}$")] = None,
) -> list[EntryOut]:
    stmt = select(KeyLogEntry).where(KeyLogEntry.index >= start)
    if account:
        stmt = stmt.where(KeyLogEntry.account == account)
    rows = await session.scalars(stmt.order_by(KeyLogEntry.index).limit(limit))
    return [
        EntryOut(
            index=row.index,
            kind=row.kind,
            account=row.account,
            device=row.device,
            sign_key=row.sign_key,
            agree_key=row.agree_key,
            by=row.by,
            signature=row.signature,
            at=service.milliseconds(row.created_at),
        )
        for row in rows
    ]


@router.get("/consistency", response_model=ProofOut)
async def consistency(session: SessionDep, first: Size, second: Size) -> ProofOut:
    """Proof that the log of size `second` begins with the log of size `first`."""
    return ProofOut(proof=list(await service.consistency(session, first, second)))


@router.get("/inclusion", response_model=ProofOut)
async def inclusion(session: SessionDep, index: Size, size: Size) -> ProofOut:
    """Proof that entry `index` is in the log of size `size`."""
    return ProofOut(proof=list(await service.inclusion(session, index, size)))
