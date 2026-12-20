import uuid
from typing import Annotated

from fastapi import APIRouter, Path, Query, Request, Response

from app.core.errors import AppError
from app.core.schemas import ERROR_RESPONSES, ApiModel, OkResponse
from app.core.wire import Hash
from app.deps import SessionDep
from app.modules.auth.deps import AuthUser, LimiterDep, SettingsDep
from app.modules.vaults import service
from app.modules.vaults.access import require_vault
from app.modules.vaults.schemas import (
    ChunkIds,
    EpochIn,
    GrantsIn,
    MemberIn,
    OperationOut,
    OperationsIn,
    RawOut,
    StoredOut,
    VaultDetail,
    VaultIn,
    VaultOut,
)
from qanat.encoding import unb64

router = APIRouter(prefix="/vaults", tags=["folders"], responses=ERROR_RESPONSES)

ChunkId = Annotated[str, Path(pattern=r"^[A-Za-z0-9_-]{43}$")]


class LengthOut(ApiModel):
    length: int
    head: Hash


def chunk_id(text: str) -> bytes:
    try:
        return unb64(text, 32)
    except ValueError:
        raise AppError("BAD_CHUNK_ID", "Not the id of a chunk", 422) from None


@router.get("", response_model=list[VaultOut])
async def list_vaults(user: AuthUser, session: SessionDep) -> list[VaultOut]:
    return await service.vaults_of(session, user.id)


@router.post("", response_model=VaultDetail, status_code=201)
async def create_vault(
    data: VaultIn, user: AuthUser, session: SessionDep, settings: SettingsDep, limiter: LimiterDep
) -> VaultDetail:
    """The device chooses the id, because the id is part of what it seals and signs."""
    limiter.hit(f"vault:{user.id}", capacity=20, per_seconds=600)
    async with session.begin():
        return await service.create(session, user, data, settings)


@router.get("/{vault_id}", response_model=VaultDetail)
async def get_vault(vault_id: uuid.UUID, user: AuthUser, session: SessionDep) -> VaultDetail:
    return await service.detail(session, vault_id, user.id)


@router.delete("/{vault_id}", response_model=OkResponse)
async def delete_vault(vault_id: uuid.UUID, user: AuthUser, session: SessionDep) -> OkResponse:
    async with session.begin():
        await service.remove(session, vault_id, user)
    return OkResponse()


@router.get("/{vault_id}/operations", response_model=list[OperationOut])
async def list_operations(
    vault_id: uuid.UUID,
    user: AuthUser,
    session: SessionDep,
    after: Annotated[int, Query(ge=0, le=2**40)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
) -> list[OperationOut]:
    await require_vault(session, vault_id, user.id)
    return await service.operations(session, vault_id, after, limit)


@router.post("/{vault_id}/operations", response_model=LengthOut, status_code=201)
async def add_operations(
    vault_id: uuid.UUID,
    data: OperationsIn,
    user: AuthUser,
    session: SessionDep,
    limiter: LimiterDep,
) -> LengthOut:
    """Either all of them get a number or none."""
    limiter.hit(f"ops:{user.id}", capacity=600, per_seconds=60)
    async with session.begin():
        vault, _ = await require_vault(session, vault_id, user.id, lock=True)
        length = await service.append(session, vault, user.id, data.operations)
        return LengthOut(length=length, head=vault.head)


@router.post("/{vault_id}/grants", response_model=OkResponse)
async def add_grants(
    vault_id: uuid.UUID, data: GrantsIn, user: AuthUser, session: SessionDep
) -> OkResponse:
    """Keys for a device that joined later. Only a device that has them can seal them."""
    async with session.begin():
        vault, _ = await require_vault(session, vault_id, user.id, lock=True)
        people = await service.member_ids(session, vault_id)
        await service.add_grants(session, vault, user.id, data.grants, people)
    return OkResponse()


@router.post("/{vault_id}/members", response_model=VaultDetail, status_code=201)
async def add_member(
    vault_id: uuid.UUID, data: MemberIn, user: AuthUser, session: SessionDep
) -> VaultDetail:
    async with session.begin():
        return await service.add_member(session, vault_id, user, data)


@router.post("/{vault_id}/epoch", response_model=VaultDetail)
async def new_epoch(
    vault_id: uuid.UUID, data: EpochIn, user: AuthUser, session: SessionDep
) -> VaultDetail:
    """A new key for the folder, after a device was lost or to take a person out."""
    async with session.begin():
        return await service.new_epoch(session, vault_id, user, data)


@router.post("/{vault_id}/chunks/missing", response_model=ChunkIds)
async def missing_chunks(
    vault_id: uuid.UUID, data: ChunkIds, user: AuthUser, session: SessionDep
) -> ChunkIds:
    """Which of these chunks the server does not have. The rest need not be sent again."""
    await require_vault(session, vault_id, user.id)
    return ChunkIds(ids=list(await service.missing(session, vault_id, data.ids)))


@router.put("/{vault_id}/chunks/{chunk}", response_model=StoredOut)
async def put_chunk(
    vault_id: uuid.UUID,
    chunk: ChunkId,
    request: Request,
    user: AuthUser,
    session: SessionDep,
    limiter: LimiterDep,
) -> StoredOut:
    """The body is the sealed chunk itself (application/octet-stream)."""
    limiter.hit(f"chunks:{user.id}", capacity=3000, per_seconds=60)
    name = chunk_id(chunk)
    body = bytearray()
    async for part in request.stream():
        body += part
        if len(body) > service.LARGEST_CHUNK:
            raise AppError("CHUNK_SIZE", "The chunk is too large", 413)
    async with session.begin():
        stored, total = await service.store_chunk(session, vault_id, user.id, name, bytes(body))
    return StoredOut(stored=stored, stored_bytes=total)


@router.get("/{vault_id}/chunks/{chunk}", response_class=Response)
async def get_chunk(
    vault_id: uuid.UUID, chunk: ChunkId, user: AuthUser, session: SessionDep
) -> Response:
    await require_vault(session, vault_id, user.id)
    body = await service.read_chunk(session, vault_id, chunk_id(chunk))
    # The name of a chunk depends on its content, so it never changes.
    headers = {"Cache-Control": "private, max-age=31536000, immutable"}
    return Response(body, media_type="application/octet-stream", headers=headers)


@router.get("/{vault_id}/raw", response_model=RawOut)
async def raw_view(
    vault_id: uuid.UUID,
    user: AuthUser,
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=100)] = 40,
) -> RawOut:
    """Everything that this server has of the folder, for people who want to see it themselves."""
    await require_vault(session, vault_id, user.id)
    return await service.raw(session, vault_id, limit)
