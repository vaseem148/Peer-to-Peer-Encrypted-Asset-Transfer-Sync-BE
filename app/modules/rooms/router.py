"""Rooms for two devices.

1. The sender opens a room (`POST /api/rooms`) and shows its number with three words. The words stay
   on the device.
2. The receiver takes the second seat (`POST /api/rooms/{number}/join`).
3. Both connect to `/api/rooms/{number}/ws?token=...`.

Server -> client: {"t":"hi","side","ice","relayLimit","seconds","peer"}, {"t":"peer","on"},
{"t":"m","d"}, {"t":"end","why"}.
Client -> server: {"t":"m","d"} goes to the other side, {"t":"close"} ends the room. Binary frames go
to the other side as they are and count towards the limit of the relay.
"""

import json
from datetime import datetime
from typing import Annotated, Any, Literal

import structlog
from fastapi import APIRouter, Path, Query, Request, WebSocket, WebSocketDisconnect

from app.core.config import Settings
from app.core.errors import AppError
from app.core.ratelimit import client_ip
from app.core.schemas import ERROR_RESPONSES, ApiModel
from app.deps import ServicesDep
from app.modules.auth.deps import LimiterDep
from app.modules.realtime.router import RateWindow, origin_allowed
from app.modules.rooms.service import Room, Rooms, Side

router = APIRouter(prefix="/rooms", tags=["rooms"], responses=ERROR_RESPONSES)
log = structlog.get_logger("rooms")

NOTES_PER_SECOND = 40
Number = Annotated[int, Path(ge=1000, le=9999)]
Token = Annotated[str, Query(min_length=8, max_length=64)]


class RoomOut(ApiModel):
    number: int
    token: str
    side: Literal["a", "b"]
    seconds: int


class SeenOut(ApiModel):
    at: datetime
    side: Literal["a", "b"]
    kind: Literal["note", "frame"]
    size: int
    start: str


class RecordOut(ApiModel):
    """What the server knows about a room. The panel on the website shows exactly this."""

    number: int
    relayed: int
    notes: int
    seen: list[SeenOut]


def _out(room: Room, token: str, side: Side) -> RoomOut:
    return RoomOut(number=room.number, token=token, side=side, seconds=int(room.seconds_left))


@router.post("", response_model=RoomOut, status_code=201)
async def open_room(request: Request, services: ServicesDep, limiter: LimiterDep) -> RoomOut:
    limiter.hit(f"room:{client_ip(request)}", capacity=30, per_seconds=300)
    room, token = services.rooms.create()
    return _out(room, token, "a")


@router.post("/{number}/join", response_model=RoomOut)
async def join_room(
    number: Number, request: Request, services: ServicesDep, limiter: LimiterDep
) -> RoomOut:
    """Takes the second seat. Slow for one address: there are only 9000 numbers to try."""
    limiter.hit(f"join:{client_ip(request)}", capacity=20, per_seconds=300)
    room, token = services.rooms.join(number)
    return _out(room, token, "b")


@router.get("/{number}/record", response_model=RecordOut)
async def record(number: Number, token: Token, services: ServicesDep) -> RecordOut:
    room, _ = services.rooms.seat(number, token)
    return RecordOut(
        number=room.number,
        relayed=room.relayed,
        notes=room.notes,
        seen=[
            SeenOut(at=s.at, side=s.side, kind=s.kind, size=s.size, start=s.start)
            for s in room.seen
        ],
    )


@router.websocket("/{number}/ws")
async def room_socket(websocket: WebSocket, number: int, token: str = "") -> None:
    settings: Settings = websocket.app.state.settings
    rooms: Rooms = websocket.app.state.services.rooms
    if not origin_allowed(websocket.headers.get("origin"), settings):
        await websocket.close(code=4403, reason="Origin not allowed")
        return
    try:
        room, side = rooms.seat(number, token)
    except AppError:
        await websocket.close(code=4404, reason="No such room")
        return
    await websocket.accept()
    await rooms.enter(room, side, websocket)
    try:
        await _pass_on(websocket, rooms, room, side)
    except WebSocketDisconnect:
        pass
    except AppError:
        await websocket.close(code=1009)
    except RuntimeError:
        pass  # The room ended, or another connection took the seat.
    except Exception:
        log.exception("room_error")
    finally:
        await rooms.leave(room, side, websocket)


async def _pass_on(websocket: WebSocket, rooms: Rooms, room: Room, side: Side) -> None:
    window = RateWindow(NOTES_PER_SECOND)
    while True:
        event = await websocket.receive()
        if event["type"] == "websocket.disconnect" or room.sockets.get(side) is not websocket:
            return  # It left, or a newer connection of the same device took the seat.
        if (data := event.get("bytes")) is not None:
            await rooms.frame(room, side, data)
            continue
        raw = event.get("text") or ""
        message = _parse(raw)
        if message is None or not window.allow():
            continue
        if message.get("t") == "close":
            await rooms.end(room, "closed")
            return
        if message.get("t") == "m":
            await rooms.note(room, side, raw, message.get("d"))


def _parse(raw: str) -> dict[str, Any] | None:
    try:
        value = json.loads(raw)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None
