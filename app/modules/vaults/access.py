import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import Forbidden, NotFound
from app.modules.vaults.models import Vault, VaultMember, VaultRole


async def require_vault(
    session: AsyncSession,
    vault_id: uuid.UUID,
    user_id: uuid.UUID,
    *,
    owner: bool = False,
    lock: bool = False,
) -> tuple[Vault, VaultRole]:
    """The folder and the role of this person in it. Strangers cannot tell whether it exists."""
    stmt = (
        select(Vault, VaultMember.role)
        .join(VaultMember, VaultMember.vault_id == Vault.id)
        .where(Vault.id == vault_id, VaultMember.user_id == user_id)
    )
    if lock:
        stmt = stmt.with_for_update(of=Vault)
    row = (await session.execute(stmt)).one_or_none()
    if row is None:
        raise NotFound("Folder")
    if owner and row.role is not VaultRole.OWNER:
        raise Forbidden("Only an owner of the folder can do that")
    return row.Vault, row.role
