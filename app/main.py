"""FastAPI application factory and lifespan.

Startup: resolve the database (embedded Postgres in dev when DATABASE_URL is unset) -> run
migrations (advisory-locked) -> start the realtime listener -> serve. The demo folder is built in the
background, so the port opens at once and health checks pass on slow hosts; the job runner starts
when it is done. Shutdown reverses it.
"""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

import structlog
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import text

from app.core.config import Settings, get_settings
from app.core.db import Database, resolve_database_url
from app.core.errors import install_error_handlers
from app.core.jobs import JobRunner
from app.core.logging import RequestContextMiddleware, configure_logging
from app.core.migrate import upgrade_to_head
from app.core.ratelimit import RateLimiter
from app.core.realtime import RealtimeHub
from app.modules.auth.router import router as auth_router
from app.modules.devices.router import router as devices_router
from app.modules.keylog.router import router as keylog_router
from app.modules.public.router import router as public_router
from app.modules.realtime.router import router as realtime_router
from app.modules.rooms.router import router as rooms_router
from app.modules.rooms.service import Rooms
from app.modules.vaults.router import router as vaults_router
from app.seed.runner import seed_if_empty
from app.services import Services
from app.tasks import register_tasks

log = structlog.get_logger("app")

DESCRIPTION = """
Qanat (Arabic: channel) moves files from one device to another and keeps folders in step, sealed on
the devices. This server introduces them to each other, passes on what it cannot read, and keeps
sealed folders for devices that are asleep.

* **Rooms**: two devices meet with a short code (SPAKE2) and connect directly (WebRTC). If they
  cannot reach each other, sealed frames pass through here.
* **Folders**: a log of signed, sealed operations and a store of sealed chunks.
* **Devices**: approved by each other with signatures; the server only carries them.
* **Key log**: a public Merkle tree of all device keys, with proofs.
* **Realtime**: `GET /api/ws?ticket=...` (WebSocket, ticket from `POST /api/ws/ticket`), fanned out
  with Postgres LISTEN/NOTIFY.
* Errors look like `{"error": {"code", "message", "details"}}`.
"""


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level, json=settings.json_logs)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        urls = await asyncio.to_thread(resolve_database_url, settings)
        await asyncio.to_thread(upgrade_to_head, urls.sqlalchemy)
        db = Database(urls, pool_size=settings.db_pool_size, max_overflow=settings.db_max_overflow)
        hub = RealtimeHub(urls.asyncpg)
        rooms = Rooms(settings)
        services = Services(app=app, settings=settings, db=db, hub=hub, rooms=rooms)
        app.state.db = db
        app.state.hub = hub
        app.state.services = services
        await hub.start()
        runner: JobRunner | None = None
        if settings.run_jobs:
            runner = JobRunner(
                db,
                poll_seconds=settings.worker_poll_seconds,
                tick_seconds=settings.scheduler_interval_seconds,
            )
            register_tasks(runner, services)
        app.state.runner = runner

        async def seed_then_run_jobs() -> None:
            if settings.seed_on_empty:
                try:
                    await seed_if_empty(services)
                except Exception:
                    log.exception("seed_failed")
            if runner is not None:
                await runner.start()

        boot = asyncio.create_task(seed_then_run_jobs())
        sweeper = asyncio.create_task(rooms.run())
        log.info(
            "startup_complete",
            env=settings.env,
            jobs=runner is not None,
            realtime=hub.listening,
        )
        try:
            yield
        finally:
            boot.cancel()
            sweeper.cancel()
            await asyncio.gather(boot, sweeper, return_exceptions=True)
            await rooms.stop()
            if runner is not None:
                await runner.stop()
            await hub.stop()
            await db.dispose()

    app = FastAPI(
        title="Qanat API",
        version=settings.app_version,
        description=DESCRIPTION,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.limiter = RateLimiter(enabled=settings.rate_limit_enabled)
    app.state.runner = None
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        expose_headers=["X-Request-ID", "Retry-After"],
    )
    # Added last = outermost: every response (CORS preflights and errors too) gets a request ID.
    app.add_middleware(RequestContextMiddleware)
    install_error_handlers(app)

    for router in (
        auth_router,
        devices_router,
        keylog_router,
        vaults_router,
        rooms_router,
        public_router,
        realtime_router,
    ):
        app.include_router(router, prefix="/api")

    @app.get("/api/health", tags=["ops"])
    async def health(request: Request) -> JSONResponse:
        """Liveness + readiness: database reachable, migration revision, realtime listener."""
        body: dict[str, Any] = {
            "status": "ok",
            "version": settings.app_version,
            "env": settings.env,
            "serverTime": datetime.now(UTC).isoformat(),
        }
        try:
            db: Database = request.app.state.db
            async with db.session() as session:
                body["migration"] = await session.scalar(
                    text("SELECT version_num FROM alembic_version")
                )
            body["database"] = "ok"
        except Exception as exc:
            body.update(status="degraded", database="unavailable", error=type(exc).__name__)
            return JSONResponse(body, status_code=503)
        hub: RealtimeHub = request.app.state.hub
        body["realtime"] = "listening" if hub.listening else "reconnecting"
        body["jobs"] = request.app.state.runner is not None
        body["seed"] = request.app.state.services.seed.as_dict()
        body["rooms"] = len(request.app.state.services.rooms.open)
        return JSONResponse(body)

    @app.get("/metrics", include_in_schema=False)
    async def metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    @app.get("/", include_in_schema=False)
    async def root() -> dict[str, str]:
        return {"name": "Qanat API", "docs": "/api/docs", "health": "/api/health"}

    return app


app = create_app()
