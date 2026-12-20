"""WebSocket: single-use tickets, origin check, membership, and events arriving via LISTEN/NOTIFY.

A tiny in-process ASGI WebSocket client keeps everything on the test event loop."""

import asyncio
import json
from types import TracebackType
from typing import Any, Self

import httpx
from fastapi import FastAPI

from app.core.db import Database

from .conftest import WEB_ORIGIN
from .factories import make_person


class Socket:
    def __init__(self, app: FastAPI, ticket: str | None, origin: str | None = WEB_ORIGIN) -> None:
        headers = [(b"host", b"testserver")] + ([(b"origin", origin.encode())] if origin else [])
        self.scope: dict[str, Any] = {
            "type": "websocket",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "scheme": "ws",
            "path": "/api/ws",
            "raw_path": b"/api/ws",
            "root_path": "",
            "headers": headers,
            "subprotocols": [],
            "query_string": f"ticket={ticket}".encode() if ticket else b"",
            "client": ("127.0.0.1", 5000),
            "server": ("testserver", 80),
        }
        self.app = app
        self.incoming: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self.outgoing: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self.close_code: int | None = None

    async def __aenter__(self) -> Self:
        await self.incoming.put({"type": "websocket.connect"})
        self.task = asyncio.create_task(self.app(self.scope, self.incoming.get, self.outgoing.put))  # type: ignore[arg-type]
        first = await asyncio.wait_for(self.outgoing.get(), 5)
        if first["type"] == "websocket.close":
            self.close_code = first.get("code")
        return self

    async def __aexit__(
        self, kind: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        await self.incoming.put({"type": "websocket.disconnect", "code": 1000})
        await asyncio.wait_for(asyncio.gather(self.task, return_exceptions=True), 5)

    async def send(self, **message: Any) -> None:
        await self.incoming.put({"type": "websocket.receive", "text": json.dumps(message)})

    async def receive(self, kind: str, seconds: float = 5) -> dict[str, Any]:
        """The next message of one type (others are skipped)."""
        async with asyncio.timeout(seconds):
            while True:
                event = await self.outgoing.get()
                if event["type"] == "websocket.send":
                    message: dict[str, Any] = json.loads(event["text"])
                    if message["type"] == kind:
                        return message


async def _ticket(client: httpx.AsyncClient, headers: dict[str, str]) -> str:
    response = await client.post("/api/ws/ticket", headers=headers)
    return str(response.json()["ticket"])


async def test_handshake_rejects_bad_tickets_and_foreign_origins(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    person = await make_person(client)
    async with Socket(app, None) as no_ticket, Socket(app, "nope") as wrong:
        assert no_ticket.close_code == 4401 and wrong.close_code == 4401
    ticket = await _ticket(client, person.headers)
    async with Socket(app, ticket, origin="https://evil.example") as foreign:
        assert foreign.close_code == 4403
    ticket = await _ticket(client, person.headers)
    async with Socket(app, ticket) as first:
        assert (await first.receive("hello"))["userId"] == person.account.user_id
        async with Socket(app, ticket) as replay:
            assert replay.close_code == 4401  # tickets work once


async def test_changes_and_notes_reach_the_members_only(
    app: FastAPI, db: Database, client: httpx.AsyncClient
) -> None:
    layla, omar = await make_person(client), await make_person(client, "Omar Nasser")
    stranger = await make_person(client, "Somebody Else")
    folder = await layla.account.create_vault("Plans")
    async with (
        Socket(app, await _ticket(client, omar.headers)) as his,
        Socket(app, await _ticket(client, stranger.headers)) as theirs,
    ):
        await his.send(type="follow", vault=folder.id)
        assert (await his.receive("error"))["code"] == "NOT_FOUND"
        await folder.invite(omar.email)
        await his.receive("vaults.changed")  # told without asking
        await his.send(type="follow", vault=folder.id)
        assert (await his.receive("following"))["vault"] == folder.id
        await folder.put("a.txt", b"hello")
        event = await his.receive("vault.changed")
        assert event == {"type": "vault.changed", "length": 4, "topic": folder.id}

        me = omar.account.keys.id
        await his.send(type="signal", vault=folder.id, to="*", body="sealed", **{"from": me})
        note = await his.receive("signal")
        assert (note["from"], note["to"], note["body"]) == (me, "*", "sealed")
        await theirs.send(type="signal", vault=folder.id, to="*", body="x", **{"from": me})
        assert (await theirs.receive("error"))["code"] == "BAD_MESSAGE"  # does not follow it
        await his.send(type="unfollow", vault=folder.id)
        await his.send(type="signal", vault=folder.id, to="*", body="x", **{"from": me})
        assert (await his.receive("error"))["code"] == "BAD_MESSAGE"


async def test_devices_hear_about_new_devices(app: FastAPI, client: httpx.AsyncClient) -> None:
    person = await make_person(client)
    async with Socket(app, await _ticket(client, person.headers)) as socket:
        await socket.receive("hello")
        await person.second_device(let_in=False)
        assert (await socket.receive("devices.changed"))["topic"] == person.account.user_id


async def test_socket_handles_bad_messages(app: FastAPI, client: httpx.AsyncClient) -> None:
    person = await make_person(client)
    async with Socket(app, await _ticket(client, person.headers)) as socket:
        await socket.incoming.put({"type": "websocket.receive", "text": "{oops"})
        assert (await socket.receive("error"))["code"] == "BAD_MESSAGE"
        await socket.send(type="follow", vault="not-a-uuid")
        assert (await socket.receive("error"))["code"] == "BAD_MESSAGE"
        await socket.send(type="ping", filler="x" * 8000)
        assert (await socket.receive("error"))["code"] == "BAD_MESSAGE"
        for _ in range(25):
            await socket.send(type="ping")
        assert (await socket.receive("error"))["code"] == "RATE_LIMITED"
