"""Fills the demo through the front door: three devices sign in, share a folder and work in it.

The seed uses the same client as everybody else, so not even here does the server see what is in the
files.
"""

from datetime import UTC, datetime, timedelta

import httpx
import structlog
from sqlalchemy import delete, func, select

from app.core.db import Database
from app.core.security import hash_password
from app.modules.auth.models import User
from app.modules.auth.service import color_for
from app.modules.devices.models import Device
from app.modules.vaults.models import Vault
from app.seed import content
from app.seed.people import LAYLA, NOOR, OMAR, PEOPLE, DemoPerson
from app.services import Services
from qanat.client import Account
from qanat.keys import DeviceKeys

log = structlog.get_logger("seed")


async def seed_if_empty(services: Services) -> None:
    async with services.db.session() as session:
        there = await session.scalar(select(func.count()).select_from(Vault).where(Vault.is_demo))
    if there:
        services.seed.state, services.seed.percent = "done", 100
        return
    await reset_demo(services)


async def demo_is_old(db: Database, hours: float) -> bool:
    async with db.session() as session:
        oldest = await session.scalar(select(func.min(Vault.created_at)).where(Vault.is_demo))
    return oldest is None or oldest < datetime.now(UTC) - timedelta(hours=hours)


async def reset_demo(services: Services) -> None:
    """Takes away what visitors left and starts again. The people stay, so nobody is signed out; the
    lines in the key log stay too, as they always do."""
    status = services.seed
    status.state, status.step, status.percent = "running", "people", 5
    try:
        await _people(services)
        transport = httpx.ASGITransport(app=services.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://seed") as http:
            await _work(services, http)
    except Exception:
        status.state = "failed"
        raise
    status.state, status.step, status.percent = "done", "", 100
    log.info("demo_ready")


async def _people(services: Services) -> None:
    async with services.db.session() as session, session.begin():
        known = {u.email: u for u in await session.scalars(select(User).where(User.is_demo))}
        for person in PEOPLE:
            if person.email not in known:
                session.add(
                    User(
                        email=person.email,
                        name=person.name,
                        password_hash=hash_password(person.password, services.settings),
                        color=color_for(person.email),
                        is_demo=True,
                    )
                )
        await session.flush()
        people = select(User.id).where(User.is_demo)
        await session.execute(delete(Vault).where(Vault.is_demo))
        await session.execute(delete(Device).where(Device.user_id.in_(people)))


async def _device(http: httpx.AsyncClient, person: DemoPerson, name: str) -> Account:
    """Signs in with the phrase as the first device, then lets a second one in."""
    account = await Account.sign_in(http, person.email, person.password)
    laptop = account.keys
    account.keys = DeviceKeys.from_phrase(person.phrase, account.user_id)
    await account.enter("Recovery phrase", "phrase")
    phrase, account.keys = account.keys, laptop
    await account.enter(name, by=phrase)
    return account


async def _work(services: Services, http: httpx.AsyncClient) -> None:
    status = services.seed
    start = datetime.now(UTC) - timedelta(days=9)

    def at(days: float) -> int:
        return int((start + timedelta(days=days)).timestamp() * 1000)

    layla = await _device(http, LAYLA, "Office laptop")
    omar = await _device(http, OMAR, "Site tablet")
    noor = await _device(http, NOOR, "Home computer")

    status.step, status.percent = "folder", 30
    lead = await layla.create_vault("Harbour Tower")
    await lead.put("Site plan.svg", content.SITE_PLAN.encode(), at=at(0.1))
    await lead.put("Meeting notes.md", content.NOTES[0].encode(), at=at(0.3))
    await lead.invite(OMAR.email)
    await lead.invite(NOOR.email)
    site = (await omar.vaults())[0]
    costs = (await noor.vaults())[0]

    status.step, status.percent = "files", 50
    await site.put("Survey/Level 12 scan.csv", content.scan(), at=at(1.2))
    await costs.pull()
    await costs.put("Budget.csv", content.budget().encode(), at=at(2))
    await costs.put("Contracts/Facade offer.md", content.OFFER.encode(), at=at(2.1))
    await lead.pull()
    await lead.put("Meeting notes.md", content.NOTES[1].encode(), at=at(3))
    await lead.put("محضر الاجتماع.md", content.NOTES_AR.encode(), at=at(3.1))
    await site.pull()
    await site.put("Crane plan draft.txt", content.CRANE.encode(), at=at(4))
    await site.put("Survey/Level 12 scan.csv", content.scan(corrected=True), at=at(5))
    await site.delete("Crane plan draft.txt", at=at(5.1))

    # Both had the same budget in front of them and no network.
    status.step, status.percent = "conflict", 80
    await site.pull()
    await costs.pull()
    await costs.put("Budget.csv", content.budget(facade=2_310_000).encode(), at=at(8.2))
    await site.put("Budget.csv", content.budget(crane=415_000).encode(), at=at(8.3))
    await lead.pull()
    await lead.put("Meeting notes.md", content.NOTES[2].encode(), at=at(8.8))

    own = await layla.create_vault("Reading list")
    await own.put("Books.md", content.BOOKS.encode(), at=at(6))
