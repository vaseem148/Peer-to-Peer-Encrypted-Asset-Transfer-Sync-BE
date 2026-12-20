"""The demo: built through the front door, the same for every visitor, new after some hours."""

from datetime import UTC, datetime, timedelta

import httpx
from fastapi import FastAPI
from sqlalchemy import func, select, update

from app.core.db import Database
from app.core.jobs import Job, JobRunner
from app.modules.auth.models import WsTicket
from app.modules.devices.models import Device
from app.modules.vaults.models import Vault
from app.seed.people import LAYLA, OMAR, PEOPLE
from app.seed.runner import reset_demo, seed_if_empty
from app.services import Services
from app.tasks import register_tasks
from qanat.client import Account
from qanat.keys import DeviceKeys


async def test_a_visitor_opens_the_demo_with_the_public_phrase(
    app: FastAPI, db: Database, client: httpx.AsyncClient
) -> None:
    services: Services = app.state.services
    before = (await client.get("/api/public/demo")).json()
    assert before["ready"] is False
    await seed_if_empty(services)
    demo = (await client.get("/api/public/demo")).json()
    assert demo["ready"] and [a["email"] for a in demo["accounts"]] == [p.email for p in PEOPLE]
    account = demo["accounts"][1]

    visitor = await Account.sign_in(client, account["email"], account["password"])
    phrase = DeviceKeys.from_phrase(account["phrase"], visitor.user_id)
    assert await visitor.enter("A browser", "browser", by=phrase)
    [folder] = await visitor.vaults()
    assert folder.name == "Harbour Tower" and len(folder.reader.members) == 3
    names = [entry.path for entry in folder.entries()]
    assert "Budget.csv" in names and "Crane plan draft.txt" not in names
    budget = folder.entry("Budget.csv")
    assert budget and len(budget.copies) == 1  # two people changed it at the same time
    scan = folder.entry("Survey/Level 12 scan.csv")
    assert scan
    versions = folder.reader.files.history[scan.version.file]
    old, new = ({name for _, name, _ in v.chunks} for v in versions)
    assert len(old) > 8 and 1 <= len(new - old) <= 3

    async with db.session() as session:
        first = await session.scalar(select(func.count()).select_from(Device))
    await seed_if_empty(services)  # nothing to do
    async with db.session() as session:
        assert await session.scalar(select(func.count()).select_from(Device)) == first


async def test_the_demo_starts_again_after_some_hours(
    app: FastAPI, db: Database, client: httpx.AsyncClient
) -> None:
    services: Services = app.state.services
    await reset_demo(services)
    layla = await Account.sign_in(client, LAYLA.email, LAYLA.password)
    layla.keys = DeviceKeys.from_phrase(LAYLA.phrase, layla.user_id)
    old = {vault.id for vault in await layla.vaults()}
    runner = JobRunner(db)
    register_tasks(runner, services)
    looking = next(task for task in runner.periodic if task.name == "demo")

    async def look() -> int:
        services.settings.seed_on_empty = True
        try:
            await looking.run()
            return await runner.drain()
        finally:
            services.settings.seed_on_empty = False

    assert await look() == 0
    async with db.session() as session, session.begin():
        past = datetime.now(UTC) - timedelta(hours=13)
        await session.execute(update(Vault).values(created_at=past))
    assert await look() == 1
    new = {vault.id for vault in await layla.vaults()}  # still signed in, same phrase
    assert len(new) == 2 and not new & old


async def test_the_clean_up_takes_old_tickets_and_forgotten_devices(
    app: FastAPI, db: Database, client: httpx.AsyncClient
) -> None:
    services: Services = app.state.services
    data = {"email": "x@example.com", "password": "Passw0rd!", "name": "Somebody"}
    session_ = (await client.post("/api/auth/register", json=data)).json()
    headers = {"Authorization": f"Bearer {session_['accessToken']}"}
    for _ in range(2):
        await client.post("/api/ws/ticket", headers=headers)
    one = await Account.sign_in(client, data["email"], data["password"])
    await one.enter("Laptop")
    two = await Account.sign_in(client, data["email"], data["password"])
    await two.enter("Old phone")
    async with db.session() as session, session.begin():
        past = datetime.now(UTC) - timedelta(days=31)
        await session.execute(update(WsTicket).values(expires_at=past))
        await session.execute(update(Device).values(created_at=past))
    runner = JobRunner(db)
    register_tasks(runner, services)
    for task in runner.periodic:
        if task.name != "demo":
            await task.run()
    async with db.session() as session:
        assert await session.scalar(select(func.count()).select_from(WsTicket)) == 0
        assert list(await session.scalars(select(Device.name))) == ["Laptop"]
        assert (await session.scalars(select(Job))).all() == []


async def test_strangers_and_the_demo_do_not_mix(app: FastAPI, client: httpx.AsyncClient) -> None:
    import pytest

    from qanat.client import Refused

    from .factories import make_person

    await reset_demo(app.state.services)
    person = await make_person(client)
    folder = await person.account.create_vault("Mine")
    with pytest.raises(Refused) as mixed:
        await folder.invite(OMAR.email)
    assert mixed.value.code == "DEMO_ONLY"
    layla = await Account.sign_in(client, LAYLA.email, LAYLA.password)
    layla.keys = DeviceKeys.from_phrase(LAYLA.phrase, layla.user_id)
    shared = next(vault for vault in await layla.vaults() if len(vault.people) > 1)
    with pytest.raises(Refused) as kept:
        await layla.api.call("DELETE", f"/vaults/{shared.id}")
    assert kept.value.code == "DEMO_ONLY"
    with pytest.raises(Refused) as phrase:
        await layla.revoke(layla.keys.id)
    assert phrase.value.code == "DEMO_ONLY"
