from datetime import datetime

from sqlalchemy import BigInteger, Integer, LargeBinary, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.core.orm import created_at


class KeyLogEntry(Base):
    """One line of the public log: a device was approved or revoked. Lines are never changed."""

    __tablename__ = "key_log"

    index: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    kind: Mapped[str] = mapped_column(String(8))  # approve | revoke
    account: Mapped[str] = mapped_column(String(64), index=True)  # a hash, the log is public
    device: Mapped[str] = mapped_column(String(32))
    sign_key: Mapped[bytes] = mapped_column(LargeBinary)
    agree_key: Mapped[bytes] = mapped_column(LargeBinary)
    by: Mapped[str] = mapped_column(String(32))
    signature: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = created_at()


class KeyLogNode(Base):
    """Hashes of complete subtrees. A new entry writes about two of them, a proof reads a few dozen
    however long the log is."""

    __tablename__ = "key_log_nodes"

    level: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    index: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    hash: Mapped[bytes] = mapped_column(LargeBinary)
