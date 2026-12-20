import uuid
from datetime import datetime

from pydantic import Field

from app.core.schemas import ApiModel
from app.core.wire import DeviceId, Hash, Point, SealedText, Signature, SmallBytes
from app.modules.devices.router import DeviceOut
from app.modules.vaults.models import VaultRole

Count = Field(ge=0, le=2**40)
Epoch = Field(ge=1, le=1_000_000)


class OperationIn(ApiModel):
    """A change, sealed and signed by a device. See qanat/oplog.py."""

    device: DeviceId
    epoch: int = Epoch
    counter: int = Field(ge=1, le=2**31 - 1)
    prev: Hash
    at: int = Count
    head: Hash
    ct: SealedText
    signature: Signature


class OperationOut(OperationIn):
    seq: int


class GrantIn(ApiModel):
    """The secret of an epoch, sealed for one device. See qanat/vaults.py."""

    epoch: int = Epoch
    device: DeviceId
    enc: Point
    ct: SmallBytes
    by: DeviceId
    signature: Signature


class VaultIn(ApiModel):
    id: uuid.UUID
    operations: list[OperationIn] = Field(min_length=1, max_length=10)
    grants: list[GrantIn] = Field(min_length=1, max_length=500)


class OperationsIn(ApiModel):
    operations: list[OperationIn] = Field(min_length=1, max_length=100)


class GrantsIn(ApiModel):
    grants: list[GrantIn] = Field(min_length=1, max_length=1000)


class MemberIn(ApiModel):
    user_id: uuid.UUID
    role: VaultRole = VaultRole.EDITOR
    operation: OperationIn
    grants: list[GrantIn] = Field(min_length=1, max_length=1000)


class EpochIn(ApiModel):
    """A new secret for the folder. `remove` takes a person out in the same step."""

    epoch: int = Epoch
    remove: uuid.UUID | None = None
    operation: OperationIn
    grants: list[GrantIn] = Field(min_length=1, max_length=1000)


class VaultOut(ApiModel):
    id: uuid.UUID
    role: VaultRole
    epoch: int
    length: int
    head: Hash
    stored_bytes: int
    quota_bytes: int
    is_demo: bool
    people: int
    created_at: datetime
    updated_at: datetime


class MemberOut(ApiModel):
    user_id: uuid.UUID
    name: str
    email: str
    color: str
    role: VaultRole


class VaultDetail(VaultOut):
    members: list[MemberOut]
    devices: list[DeviceOut]
    """Of the members and of everybody who wrote in the log."""
    grants: list[GrantIn]
    """The ones that were sealed for the devices of the reader."""


class ChunkIds(ApiModel):
    ids: list[Hash] = Field(max_length=5000)


class StoredOut(ApiModel):
    stored: bool
    stored_bytes: int


class RawOperation(ApiModel):
    seq: int
    device: DeviceId
    epoch: int
    size: int
    start: SmallBytes
    at: datetime


class RawChunk(ApiModel):
    id: Hash
    size: int
    start: SmallBytes


class RawOut(ApiModel):
    """Everything that the server has of a folder, as it has it."""

    operations: list[RawOperation]
    chunks: list[RawChunk]
    chunk_count: int
    grants: int
