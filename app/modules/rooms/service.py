"""Rooms: where two devices meet, and where sealed bytes pass when they cannot reach each other.

A room has a number and two seats. The server passes on what one side sends to the other and keeps
nothing. It never sees the words of a code, so it cannot take part in the conversation, only end it.

Rooms live in the memory of one instance. Two devices that meet have to reach the same one, so a
setup with several instances needs a load balancer that sends a room number to one of them.
"""

import asyncio
import contextlib
import secrets
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from starlette.websockets import WebSocket, WebSocketState

from app.core import metrics
from app.core.config import Settings
from app.core.errors import AppError, Conflict, NotFound

Side = Literal["a", "b"]
MOST_ROOMS = 2000
LARGEST_NOTE = 24 * 1024
LARGEST_FRAME = 70 * 1024
KEEP_RECORDS = 240
NUMBERS = range(1000, 10_000)


@dataclass(frozen=True)
class Seen:
    """What the server can say about a message: who sent it, how long it is, its first bytes."""

    at: datetime
    side: Side
    kind: Literal["note", "frame"]
    size: int
    start: str


@dataclass(eq=False)
class Room:
    number: int
    ends: float
    tokens: dict[str, Side] = field(default_factory=dict)
    sockets: dict[Side, WebSocket] = field(default_factory=dict)
    relayed: int = 0
    notes: int = 0
    paired: bool = False
    seen: deque[Seen] = field(default_factory=lambda: deque(maxlen=KEEP_RECORDS))

    def seat(self, side: Side) -> str:
        token = secrets.token_urlsafe(24)
        self.tokens[token] = side
        return token

    @property
    def seconds_left(self) -> float:
        return max(0.0, self.ends - time.monotonic())


def other(side: Side) -> Side:
    return "b" if side == "a" else "a"


class Rooms:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.open: dict[int, Room] = {}

    def create(self) -> tuple[Room, str]:
        if len(self.open) >= MOST_ROOMS:
            raise AppError("BUSY", "Too many transfers at the moment, try again soon", 503)
        while (number := secrets.choice(NUMBERS)) in self.open:
            pass
        room = Room(number, time.monotonic() + self.settings.room_ttl_seconds)
        self.open[number] = room
        metrics.ROOMS.set(len(self.open))
        metrics.ROOMS_OPENED.inc()
        return room, room.seat("a")

    def join(self, number: int) -> tuple[Room, str]:
        room = self.get(number)
        if "b" in room.tokens.values():
            raise Conflict("ROOM_TAKEN", "Somebody else has used this code")
        return room, room.seat("b")

    def get(self, number: int) -> Room:
        room = self.open.get(number)
        if room is None or not room.seconds_left:
            raise NotFound("Room")
        return room

    def seat(self, number: int, token: str) -> tuple[Room, Side]:
        room = self.get(number)
        side = room.tokens.get(token)
        if side is None:
            raise NotFound("Room")
        return room, side

    async def enter(self, room: Room, side: Side, socket: WebSocket) -> None:
        """A second connection for the same seat takes the place of the first: a phone that lost its
        network comes back before the server has noticed that it was gone."""
        before = room.sockets.get(side)
        room.sockets[side] = socket
        if before is not None:
            await _close(before, 4409)
        if len(room.sockets) == 2 and not room.paired:
            room.paired = True
            room.ends = time.monotonic() + self.settings.room_max_seconds
            metrics.PAIRED.inc()
        there = room.sockets.get(other(side))
        await send(
            socket,
            {
                "t": "hi",
                "side": side,
                "ice": self.settings.ice,
                "relayLimit": self.settings.relay_limit_bytes,
                "seconds": int(room.seconds_left),
                "peer": there is not None,
            },
        )
        if there is not None:
            await send(there, {"t": "peer", "on": True})

    async def leave(self, room: Room, side: Side, socket: WebSocket) -> None:
        if room.sockets.get(side) is not socket:
            return
        del room.sockets[side]
        if (there := room.sockets.get(other(side))) is not None:
            await send(there, {"t": "peer", "on": False})

    async def note(self, room: Room, side: Side, raw: str, body: Any) -> None:
        """A small JSON message: the handshake, then sealed ones."""
        if len(raw) > LARGEST_NOTE:
            raise AppError("TOO_LARGE", "The message is too large", 413)
        room.notes += 1
        room.seen.append(Seen(datetime.now(UTC), side, "note", len(raw), raw[:160]))
        if (there := room.sockets.get(other(side))) is not None:
            await send(there, {"t": "m", "d": body})

    async def frame(self, room: Room, side: Side, data: bytes) -> None:
        """A sealed piece of a file. Sending waits when the other side is slow, and while it waits
        nothing more is read from this side: the slow network holds the fast one back."""
        if len(data) > LARGEST_FRAME:
            raise AppError("TOO_LARGE", "The frame is too large", 413)
        room.relayed += len(data)
        if room.relayed > self.settings.relay_limit_bytes:
            await self.end(room, "limit")
            return
        metrics.RELAYED.inc(len(data))
        room.seen.append(Seen(datetime.now(UTC), side, "frame", len(data), data[:24].hex()))
        if (there := room.sockets.get(other(side))) is not None:
            with contextlib.suppress(Exception):
                await there.send_bytes(data)

    async def end(self, room: Room, why: str) -> None:
        self.open.pop(room.number, None)
        metrics.ROOMS.set(len(self.open))
        for socket in list(room.sockets.values()):
            await send(socket, {"t": "end", "why": why})
            await _close(socket, 1000)
        room.sockets.clear()

    async def sweep(self) -> None:
        for room in [room for room in self.open.values() if not room.seconds_left]:
            await self.end(room, "expired")

    async def run(self) -> None:
        while True:
            await asyncio.sleep(5)
            await self.sweep()

    async def stop(self) -> None:
        for room in list(self.open.values()):
            await self.end(room, "restart")


async def send(socket: WebSocket, message: dict[str, Any]) -> None:
    with contextlib.suppress(Exception):
        await socket.send_json(message)


async def _close(socket: WebSocket, code: int) -> None:
    with contextlib.suppress(Exception):
        if socket.application_state == WebSocketState.CONNECTED:
            await socket.close(code=code)
