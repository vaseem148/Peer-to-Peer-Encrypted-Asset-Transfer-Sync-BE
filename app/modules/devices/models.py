from datetime import datetime
from enum import StrEnum
from uuid import UUID

from sqlalchemy import ForeignKey, LargeBinary, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.core.orm import created_at, str_enum, tz_datetime


class DeviceKind(StrEnum):
    BROWSER = "browser"
    PHONE = "phone"
    TERMINAL = "terminal"
    PHRASE = "phrase"  # the recovery phrase: keys without a machine


class DeviceStatus(StrEnum):
    PENDING = "pending"
    ACTIVE = "active"
    REVOKED = "revoked"


class Device(Base):
    """A device and the signatures that vouch for it. The server checks them so that nobody stores
    nonsense; the other devices check them again, because they do not trust the server."""

    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)  # a hash of both public keys
    user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    kind: Mapped[DeviceKind] = mapped_column(str_enum(DeviceKind, "kind"))
    sign_key: Mapped[bytes] = mapped_column(LargeBinary)
    agree_key: Mapped[bytes] = mapped_column(LargeBinary)
    status: Mapped[DeviceStatus] = mapped_column(
        str_enum(DeviceStatus, "status"), default=DeviceStatus.PENDING
    )
    approved_by: Mapped[str | None] = mapped_column(String(32))
    approval: Mapped[bytes | None] = mapped_column(LargeBinary)
    revoked_by: Mapped[str | None] = mapped_column(String(32))
    revocation: Mapped[bytes | None] = mapped_column(LargeBinary)
    log_index: Mapped[int | None]
    created_at: Mapped[datetime] = created_at()
    approved_at: Mapped[datetime | None] = tz_datetime()
    revoked_at: Mapped[datetime | None] = tz_datetime()
    last_seen_at: Mapped[datetime | None] = tz_datetime()
