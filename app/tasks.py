"""Background work: a fresh demo every day, and cleaning up."""

from datetime import timedelta

from sqlalchemy import delete, func

from app.core.jobs import (
    ClaimedJob,
    JobRunner,
    enqueue,
    purge_finished,
    requeue_expired_leases,
)
from app.modules.auth.models import RefreshToken, WsTicket
from app.modules.devices.models import Device, DeviceStatus
from app.seed.runner import demo_is_old, reset_demo
from app.services import Services

RESET_JOB = "demo.reset"


def register_tasks(runner: JobRunner, services: Services) -> None:
    db, settings = services.db, services.settings

    @runner.handler(RESET_JOB)
    async def reset(_: ClaimedJob) -> None:
        await reset_demo(services)

    async def look_at_demo() -> None:
        if settings.seed_on_empty and await demo_is_old(db, settings.demo_reset_hours):
            async with db.session() as session, session.begin():
                await enqueue(session, RESET_JOB, dedupe_key=RESET_JOB)

    async def requeue() -> None:
        await requeue_expired_leases(db)

    async def clean() -> None:
        await purge_finished(db, older_than=timedelta(days=2))
        async with db.session() as session, session.begin():
            await session.execute(
                delete(WsTicket).where(WsTicket.expires_at < func.now() - timedelta(hours=1))
            )
            await session.execute(delete(RefreshToken).where(RefreshToken.expires_at < func.now()))
            # Nobody said yes to them within a month.
            await session.execute(
                delete(Device).where(
                    Device.status == DeviceStatus.PENDING,
                    Device.created_at < func.now() - timedelta(days=30),
                )
            )

    runner.every("requeue-expired-leases", 60, requeue)
    runner.every("demo", 300, look_at_demo)
    runner.every("clean-up", 3600, clean)
