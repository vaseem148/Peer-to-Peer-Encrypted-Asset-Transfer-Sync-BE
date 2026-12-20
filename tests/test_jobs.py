"""The job queue."""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, update

from app.core import jobs
from app.core.db import Database
from app.core.jobs import (
    LEASE_SECONDS,
    ClaimedJob,
    Job,
    JobRunner,
    JobStatus,
    claim_next,
    enqueue,
    requeue_expired_leases,
)


def utcnow() -> datetime:
    return datetime.now(UTC)


async def _enqueue(db: Database, kind: str = "demo", **options: object) -> bool:
    async with db.session() as session, session.begin():
        return await enqueue(session, kind, **options)  # type: ignore[arg-type]


async def _job(db: Database) -> Job:
    async with db.session() as session:
        return (await session.scalars(select(Job))).one()


async def _make_due(db: Database) -> None:
    async with db.session() as session, session.begin():
        await session.execute(update(Job).values(run_at=utcnow() - timedelta(seconds=1)))


async def test_parallel_workers_never_claim_the_same_job(db: Database) -> None:
    for _ in range(12):
        await _enqueue(db)
    claimed = await asyncio.gather(*(claim_next(db, f"worker-{i}") for i in range(20)))
    ids = [job.id for job in claimed if job is not None]
    assert len(ids) == len(set(ids)) == 12


async def test_a_failing_job_is_retried_with_backoff_and_then_parked(db: Database) -> None:
    runner = JobRunner(db)
    attempts: list[int] = []

    @runner.handler("demo")
    async def broken(job: ClaimedJob) -> None:
        attempts.append(job.attempts)
        raise RuntimeError("the network is down")

    await _enqueue(db, max_attempts=2)
    assert await runner.drain() == 1  # the retry is scheduled for later, not run at once
    waiting = await _job(db)
    assert waiting.status == JobStatus.QUEUED and waiting.run_at > utcnow()
    await _make_due(db)
    assert await runner.drain() == 1
    parked = await _job(db)
    assert parked.status == JobStatus.DEAD and "the network is down" in (parked.last_error or "")
    assert attempts == [1, 2]


async def test_jobs_of_a_crashed_worker_run_again(db: Database) -> None:
    await _enqueue(db)
    assert await claim_next(db, "crashed") is not None
    assert await requeue_expired_leases(db) == 0  # the lease still holds
    async with db.session() as session, session.begin():
        expired = utcnow() - timedelta(seconds=LEASE_SECONDS + 1)
        await session.execute(update(Job).values(locked_at=expired))
    assert await requeue_expired_leases(db) == 1
    again = await claim_next(db, "healthy")
    assert again is not None and again.attempts == 2


async def test_an_equal_job_is_queued_once_until_it_is_done(db: Database) -> None:
    runner = JobRunner(db)

    @runner.handler("demo")
    async def fine(_: ClaimedJob) -> None:
        return None

    queued = await asyncio.gather(*(_enqueue(db, dedupe_key="weekly") for _ in range(8)))
    assert queued.count(True) == 1
    assert await runner.drain() == 1
    assert await _enqueue(db, dedupe_key="weekly")


async def test_a_long_job_keeps_its_lease(db: Database, monkeypatch: pytest.MonkeyPatch) -> None:
    """On a slow server a job may take longer than the lease. It must not run twice."""
    monkeypatch.setattr(jobs, "LEASE_SECONDS", 1.0)
    runner, runs = JobRunner(db), 0

    @runner.handler("demo")
    async def slow(_: ClaimedJob) -> None:
        nonlocal runs
        runs += 1
        for _step in range(8):
            await asyncio.sleep(0.25)
            assert await requeue_expired_leases(db) == 0

    await _enqueue(db)
    assert await runner.drain() == 1
    assert runs == 1 and (await _job(db)).status == JobStatus.DONE
