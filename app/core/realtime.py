"""Realtime fan-out over Postgres LISTEN/NOTIFY.

Services call `publish(session, topic, event)` *inside* their transaction. A topic is the id of a
folder or of a person. NOTIFY is transactional: listeners only receive it if the transaction
commits, so a change can never be announced and then rolled back.

Every API instance holds one LISTEN connection and forwards each message to the WebSocket clients
that follow the topic on *this* instance, so several instances stay in sync with no broker.
Each client has a bounded send queue drained by its own task; one slow client can't stall the rest.
"""

import asyncio
import contextlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import asyncpg
import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.websockets import WebSocket, WebSocketState

from app.core import metrics
from app.core.db import Database

log = structlog.get_logger("realtime")

CHANNEL = "qanat_events"
CLIENT_QUEUE_SIZE = 256
NOTIFY_PAYLOAD_LIMIT = 7900  # Postgres caps NOTIFY payloads at 8000 bytes


def utcnow_iso() -> str:
    return datetime.now(UTC).isoformat()


def dumps(message: dict[str, Any]) -> str:
    return json.dumps(message, separators=(",", ":"), default=str, ensure_ascii=False)


async def publish(session: AsyncSession, topic: uuid.UUID, event: dict[str, Any]) -> None:
    """Queue a NOTIFY in the current transaction (delivered on commit)."""
    payload = dumps({"topic": str(topic), "event": event})
    if len(payload.encode()) > NOTIFY_PAYLOAD_LIMIT:
        raise ValueError("The event is too large for NOTIFY")
    await session.execute(
        text("SELECT pg_notify(:channel, :payload)"), {"channel": CHANNEL, "payload": payload}
    )


async def publish_now(db: Database, topic: uuid.UUID, event: dict[str, Any]) -> None:
    """NOTIFY outside any business transaction (messages between devices)."""
    async with db.session() as session, session.begin():
        await publish(session, topic, event)


@dataclass(eq=False)
class Client:
    websocket: WebSocket
    user_id: uuid.UUID
    conn_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    queue: asyncio.Queue[str] = field(default_factory=lambda: asyncio.Queue(CLIENT_QUEUE_SIZE))
    topics: set[uuid.UUID] = field(default_factory=set)
    sender: asyncio.Task[None] | None = None
    closed: bool = False

    def send(self, message: dict[str, Any]) -> bool:
        if self.closed:
            return False
        try:
            self.queue.put_nowait(dumps(message))
            return True
        except asyncio.QueueFull:
            self.closed = True
            log.warning("ws_slow_consumer_dropped", user_id=str(self.user_id))
            asyncio.get_running_loop().create_task(self.close(4010))
            return False

    async def close(self, code: int) -> None:
        with contextlib.suppress(Exception):
            if self.websocket.application_state == WebSocketState.CONNECTED:
                await self.websocket.close(code=code)

    async def run_sender(self) -> None:
        try:
            while True:
                text_ = await self.queue.get()
                await self.websocket.send_text(text_)
        except asyncio.CancelledError:
            raise
        except Exception:
            self.closed = True


class RealtimeHub:
    def __init__(self, dsn: str, *, keepalive_seconds: float = 20.0) -> None:
        self.dsn = dsn
        self.keepalive_seconds = keepalive_seconds
        self.topics: dict[uuid.UUID, set[Client]] = {}
        self.clients: set[Client] = set()
        self._tasks: list[asyncio.Task[None]] = []
        self._connected = asyncio.Event()
        self._stopping = False

    async def start(self) -> None:
        self._stopping = False
        self._tasks = [asyncio.create_task(self._listen_forever(), name="realtime-listener")]
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(self._connected.wait(), timeout=10)

    async def stop(self) -> None:
        self._stopping = True
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        self._tasks.clear()
        for client in list(self.clients):
            await client.close(1001)
            self.unregister(client)

    @property
    def listening(self) -> bool:
        return self._connected.is_set()

    async def _listen_forever(self) -> None:
        delay = 0.5
        first = True
        while not self._stopping:
            conn: asyncpg.Connection | None = None
            try:
                conn = await asyncpg.connect(self.dsn)
                await conn.add_listener(CHANNEL, self._on_notify)
                self._connected.set()
                delay = 0.5
                log.info("realtime_listening", channel=CHANNEL)
                if not first:
                    # Events may have been missed while disconnected: everyone refetches.
                    self.broadcast_all({"type": "resync", "serverTime": utcnow_iso()})
                first = False
                while not self._stopping:
                    await asyncio.sleep(self.keepalive_seconds)
                    await conn.fetchval("SELECT 1")
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._connected.clear()
                log.warning("realtime_listener_lost", error=str(exc), retry_in=delay)
                await asyncio.sleep(delay)
                delay = min(delay * 2, 15.0)
            finally:
                if conn is not None:
                    with contextlib.suppress(Exception):
                        await conn.close(timeout=2)

    def register(self, websocket: WebSocket, user_id: uuid.UUID) -> Client:
        client = Client(websocket=websocket, user_id=user_id)
        client.sender = asyncio.create_task(client.run_sender())
        self.clients.add(client)
        metrics.WS_CONNECTIONS.inc()
        return client

    def unregister(self, client: Client) -> None:
        if client not in self.clients:
            return
        self.clients.discard(client)
        client.closed = True
        for topic in list(client.topics):
            self.leave(client, topic)
        if client.sender:
            client.sender.cancel()
        metrics.WS_CONNECTIONS.dec()

    def join(self, client: Client, topic: uuid.UUID) -> None:
        client.topics.add(topic)
        self.topics.setdefault(topic, set()).add(client)

    def leave(self, client: Client, topic: uuid.UUID) -> None:
        client.topics.discard(topic)
        members = self.topics.get(topic)
        if members is not None:
            members.discard(client)
            if not members:
                del self.topics[topic]

    def _on_notify(self, _conn: object, _pid: int, _channel: str, payload: object) -> None:
        try:
            message = json.loads(str(payload))
        except ValueError:
            log.warning("realtime_bad_payload")
            return
        self.dispatch(message)

    def dispatch(self, message: dict[str, Any]) -> None:
        event = message.get("event") or {}
        kind = str(event.get("type", "unknown"))
        metrics.WS_EVENTS.labels(kind).inc()
        try:
            topic = uuid.UUID(str(message.get("topic")))
        except ValueError:
            return
        for client in list(self.topics.get(topic, ())):
            client.send({**event, "topic": str(topic)})

    def broadcast_all(self, event: dict[str, Any]) -> None:
        for client in list(self.clients):
            client.send(event)
