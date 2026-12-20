import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    BigInteger,
    Boolean,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
    false,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.core.orm import created_at, str_enum, tz_now


class VaultRole(StrEnum):
    OWNER = "owner"
    EDITOR = "editor"


class Vault(Base):
    """A shared folder. Its name is missing here on purpose: it stands in the sealed log."""

    __tablename__ = "vaults"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)  # chosen by the device that made it
    epoch: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    length: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    head: Mapped[bytes] = mapped_column(LargeBinary)
    stored_bytes: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    quota_bytes: Mapped[int] = mapped_column(BigInteger)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    created_at: Mapped[datetime] = created_at()
    updated_at: Mapped[datetime] = tz_now()


class VaultMember(Base):
    """Who may fetch and write sealed data. Who is a member for the others stands in the log."""

    __tablename__ = "vault_members"

    vault_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vaults.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    role: Mapped[VaultRole] = mapped_column(str_enum(VaultRole, "role"))
    created_at: Mapped[datetime] = created_at()


class VaultGrant(Base):
    """The secret of one epoch, sealed for one device. The server cannot open it."""

    __tablename__ = "vault_grants"

    vault_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vaults.id", ondelete="CASCADE"), primary_key=True
    )
    epoch: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    device_id: Mapped[str] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    enc: Mapped[bytes] = mapped_column(LargeBinary)
    ct: Mapped[bytes] = mapped_column(LargeBinary)
    by: Mapped[str] = mapped_column(String(32))
    signature: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = created_at()


class VaultOperation(Base):
    __tablename__ = "vault_operations"

    vault_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vaults.id", ondelete="CASCADE"), primary_key=True
    )
    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    device_id: Mapped[str] = mapped_column(String(32))
    epoch: Mapped[int] = mapped_column(Integer)
    counter: Mapped[int] = mapped_column(Integer)
    prev: Mapped[bytes] = mapped_column(LargeBinary)
    at: Mapped[int] = mapped_column(BigInteger)
    head: Mapped[bytes] = mapped_column(LargeBinary)
    ct: Mapped[bytes] = mapped_column(LargeBinary)
    signature: Mapped[bytes] = mapped_column(LargeBinary)
    hash: Mapped[bytes] = mapped_column(LargeBinary)
    log_head: Mapped[bytes] = mapped_column(LargeBinary)  # hash of the log up to and with this one
    created_at: Mapped[datetime] = created_at()

    __table_args__ = (UniqueConstraint("vault_id", "device_id", "counter"),)


class VaultChunk(Base):
    """A sealed piece of a file. Its id is a keyed hash, so it says nothing about the content."""

    __tablename__ = "vault_chunks"

    vault_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vaults.id", ondelete="CASCADE"), primary_key=True
    )
    id: Mapped[bytes] = mapped_column(LargeBinary, primary_key=True)
    size: Mapped[int] = mapped_column(Integer)
    body: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = created_at()
