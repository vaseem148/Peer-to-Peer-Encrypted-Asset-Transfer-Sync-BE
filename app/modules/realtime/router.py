"""WebSocket endpoint: `/api/ws?ticket=...` (single-use ticket from `POST /api/ws/ticket`).

Client -> server:
    {"type": "follow", "vault": "..."}      receive the events of this folder (members only)
    {"type": "unfollow", "vault": "..."}
    {"type": "signal", "vault": "...", "from": "...", "to": "...", "body": "..."}
                                            a sealed note for another device of the folder, or for
                                            all of them ("to": "*"). The server cannot read it.
    {"type": "ping"}

Server -> client: hello, following, pong, error, signal, resync (after the listener reconnects: read
everything again), vault.changed for a folder, vaults.changed and devices.changed for the account.
"""

import json
import re
import time
import uuid
from datetime import UTC, datetime
from typing import Any

import structlog
from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.core.config import Settings
from app.core.db import Database
from app.core.errors import AppError
from app.core.realtime import Client, RealtimeHub, publish_now
from app.modules.auth import service as auth_service
from app.modules.vaults.access import require_vault

router = APIRouter(tags=["realtime"])
log = structlog.get_logger("ws")

MAX_VAULTS_PER_SOCKET = 50
MESSAGES_PER_SECOND = 20
MAX_MESSAGE_BYTES = 7000
DEVICE = re.compile(r"^[0-9a-f]{32}$")


def origin_allowed(origin: str | None, settings: Settings) -> bool:
    """Browsers always send Origin; non-browser clients (tests, scripts) may omit it."""
    return origin is None or origin.rstrip("/") in settings.allowed_origins


class RateWindow:
    def __init__(self, per_second: int = MESSAGES_PER_SECOND) -> None:
        self.start = time.monotonic()
        self.count = 0
        self.per_second = per_second

    def allow(self) -> bool:
        now = time.monotonic()
        if now - self.start >= 1:
            self.start, self.count = now, 0
        self.count += 1
        return self.count <= self.per_second


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket, ticket: str | None = None) -> None:
    app = websocket.app
    settings: Settings = app.state.settings
    db: Database = app.state.db
    hub: RealtimeHub = app.state.hub

    if not origin_allowed(websocket.headers.get("origin"), settings):
        await websocket.close(code=4403, reason="Origin not allowed")
        return
    user = await auth_service.consume_ws_ticket(db, ticket) if ticket else None
    if user is None:
        await websocket.close(code=4401, reason="Invalid or expired ticket")
        return

    await websocket.accept()
    client = hub.register(websocket, user.id)
    hub.join(client, user.id)
    window = RateWindow()
    client.send(
        {"type": "hello", "serverTime": datetime.now(UTC).isoformat(), "userId": str(user.id)}
    )
    try:
        while True:
            raw = await websocket.receive_text()
            if not window.allow():
                client.send({"type": "error", "code": "RATE_LIMITED", "message": "Slow down"})
                continue
            message = _parse(raw)
            if message is None:
                client.send({"type": "error", "code": "BAD_MESSAGE", "message": "Invalid JSON"})
                continue
            await handle_message(message, client, hub, db)
    except WebSocketDisconnect:
        pass
    except Exception:
        log.exception("ws_error")
    finally:
        hub.unregister(client)


def _parse(raw: str) -> dict[str, Any] | None:
    if len(raw.encode()) > MAX_MESSAGE_BYTES:
        return None
    try:
        value = json.loads(raw)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _uuid(value: object) -> uuid.UUID | None:
    if not isinstance(value, str):
        return None
    try:
        return uuid.UUID(value)
    except ValueError:
        return None


async def handle_message(
    message: dict[str, Any], client: Client, hub: RealtimeHub, db: Database
) -> None:
    kind = message.get("type")
    if kind == "ping":
        client.send({"type": "pong", "serverTime": datetime.now(UTC).isoformat()})
        return
    vault = _uuid(message.get("vault"))
    if kind not in ("follow", "unfollow", "signal") or vault is None:
        client.send({"type": "error", "code": "BAD_MESSAGE", "message": "Unknown message"})
        return
    if kind == "signal":
        await _signal(message, vault, client, db)
        return
    if kind == "unfollow":
        hub.leave(client, vault)
        return
    if vault not in client.topics:
        if len(client.topics) > MAX_VAULTS_PER_SOCKET:
            client.send({"type": "error", "code": "TOO_MANY", "message": "Too many folders"})
            return
        try:
            async with db.session() as session:
                await require_vault(session, vault, client.user_id)
        except AppError as exc:
            client.send({"type": "error", "code": exc.code, "message": exc.message})
            return
        hub.join(client, vault)
    client.send({"type": "following", "vault": str(vault)})


async def _signal(message: dict[str, Any], vault: uuid.UUID, client: Client, db: Database) -> None:
    sender, to, body = message.get("from"), message.get("to"), message.get("body")
    if (
        vault not in client.topics
        or not (isinstance(sender, str) and DEVICE.match(sender))
        or not (isinstance(to, str) and (to == "*" or DEVICE.match(to)))
        or not isinstance(body, str)
    ):
        client.send({"type": "error", "code": "BAD_MESSAGE", "message": "Not a signal"})
        return
    await publish_now(db, vault, {"type": "signal", "from": sender, "to": to, "body": body})
