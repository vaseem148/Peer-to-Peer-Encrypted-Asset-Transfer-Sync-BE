"""Transfers between two terminals, through a real server on a real port, with real accidents."""

import asyncio
import contextlib
import json
import random
import socket
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from typing import Any

import httpx
import pytest
import uvicorn
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidStatus
from websockets.typing import Origin

from app.core.config import Settings
from app.main import create_app
from qanat.sealed import Tampered
from qanat.spake2 import WrongCode
from qanat.transfer import Ended, File, receive, send

from .conftest import make_settings


@dataclass
class Server:
    url: str
    app: Any

    @property
    def rooms(self) -> Any:
        return self.app.state.services.rooms


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


@contextlib.asynccontextmanager
async def running(settings: Settings) -> AsyncIterator[Server]:
    app, port = create_app(settings), free_port()
    config = uvicorn.Config(
        app, host="127.0.0.1", port=port, log_level="warning", ws_max_size=2**17
    )
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    while not server.started:  # noqa: ASYNC110 - uvicorn has no event for it
        await asyncio.sleep(0.02)
    try:
        yield Server(f"http://127.0.0.1:{port}", app)
    finally:
        server.should_exit = True
        await task


@pytest.fixture(scope="module")
async def server(database_url: str) -> AsyncIterator[Server]:
    async with running(make_settings(database_url, relay_limit_bytes=6_000_000)) as started:
        yield started


def noise(size: int, seed: int = 1) -> bytes:
    return random.Random(seed).randbytes(size)


@dataclass
class Code:
    """Waits for the sender to show its code."""

    text: asyncio.Future[str]

    @classmethod
    def new(cls) -> "Code":
        return cls(asyncio.get_running_loop().create_future())

    def show(self, code: str) -> None:
        self.text.set_result(code)


async def pass_on(
    server: Server, files: list[File], have: list[bytes] | None = None
) -> tuple[list[File], int]:
    code, got = Code.new(), list[File]()
    sending = asyncio.create_task(send(server.url, files, code.show))
    count = await receive(server.url, await code.text, got.append, have=have or [])
    await sending
    return got, count


async def test_files_arrive_as_they_were(server: Server) -> None:
    files = [
        File("plan.bin", noise(700_000)),
        File("empty.txt", b"", "text/plain"),
        File("محضر.md", "# محضر".encode(), "text/markdown"),
    ]
    got, count = await pass_on(server, files)
    assert got == files and count == sum(len(f.data) for f in files)
    assert server.rooms.open == {}


async def test_a_new_version_sends_only_what_is_new(server: Server) -> None:
    old = noise(1_500_000)
    new = old[:600_000] + b"a few words more" + old[600_000:]
    got, count = await pass_on(server, [File("plan.bin", new)], have=[old])
    assert got[0].data == new and 0 < count < 600_000
    same, none = await pass_on(server, [File("plan.bin", old)], have=[old])
    assert same[0].data == old and none == 0


async def test_the_server_sees_sizes_and_noise(server: Server) -> None:
    code, got = Code.new(), list[File]()
    secret = b"the facade costs 2,310,000 " * 3000
    sending = asyncio.create_task(send(server.url, [File("Offer B.md", secret)], code.show))
    text = await code.text
    number, words = text.split("-", 1)
    room = server.rooms.get(int(number))
    token = next(iter(room.tokens))
    await receive(server.url, text, got.append)
    await sending
    assert got[0].data == secret
    seen = " ".join(entry.start for entry in room.seen) + json.dumps(list(room.tokens.values()))
    assert len(room.seen) > 6 and room.relayed > len(secret)
    for word in (words, *words.split("-"), "Offer", "facade", b"facade".hex()):
        assert word not in seen
    async with httpx.AsyncClient(base_url=server.url) as http:
        gone = await http.get(f"/api/rooms/{number}/record", params={"token": token})
        assert gone.status_code == 404  # the record goes with the room


async def test_wrong_words_can_be_corrected_but_not_for_long(server: Server) -> None:
    code, got, asked = Code.new(), list[File](), list[int]()
    sending = asyncio.create_task(send(server.url, [File("a.txt", b"hello")], code.show))
    right = await code.text
    number, words = right.split("-", 1)

    async def second_try(left: int) -> str | None:
        asked.append(left)
        return words

    await receive(server.url, f"{number}-acorn-acorn-acorn", got.append, second_try)
    await sending
    assert asked == [2] and got[0].data == b"hello"

    code = Code.new()
    sending = asyncio.create_task(send(server.url, [File("a.txt", b"hello")], code.show))
    number = (await code.text).split("-")[0]

    async def never_right(left: int) -> str | None:
        return "agate-agate-agate"

    with pytest.raises((WrongCode, Ended)):
        await receive(server.url, f"{number}-acorn-acorn-acorn", got.append, never_right)
    with pytest.raises(Ended, match="wrong"):
        await sending
    assert int(number) not in server.rooms.open and len(got) == 1


async def test_a_code_works_for_one_person(server: Server) -> None:
    async with httpx.AsyncClient(base_url=server.url) as http:
        room = (await http.post("/api/rooms")).json()
        assert (await http.post(f"/api/rooms/{room['number']}/join")).status_code == 200
        second = await http.post(f"/api/rooms/{room['number']}/join")
        assert second.status_code == 409 and second.json()["error"]["code"] == "ROOM_TAKEN"
        with pytest.raises(Ended, match="Somebody else"):
            await receive(server.url, f"{room['number']}-acorn-acorn-acorn", lambda _: None)
        assert (await http.post("/api/rooms/1000/join")).status_code in (404, 409)
        assert (await http.post("/api/rooms/7/join")).status_code == 422
    url = server.url.replace("http", "ws", 1)
    with pytest.raises(InvalidStatus):
        await connect(f"{url}/api/rooms/{room['number']}/ws?token=guess")
    with pytest.raises(InvalidStatus):
        await connect(
            f"{url}/api/rooms/{room['number']}/ws?token={room['token']}",
            origin=Origin("https://evil.example"),
        )


@pytest.mark.parametrize("side", ["a", "b"])
async def test_a_lost_connection_is_picked_up_where_it_broke(
    server: Server, side: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The server cuts one side off in the middle. Afterwards only the rest is sent."""
    data = noise(2_500_000, 5)
    code, got = Code.new(), list[File]()
    cuts = 0
    frame = server.rooms.frame

    async def cut_in_the_middle(room: Any, who: Any, raw: bytes) -> None:
        nonlocal cuts
        if room.relayed > 1_000_000 * (cuts + 1) and cuts < 2 and who == "a":
            cuts += 1
            await room.sockets[side].close(code=1012)
            return
        await frame(room, who, raw)

    monkeypatch.setattr(server.rooms, "frame", cut_in_the_middle)
    sending = asyncio.create_task(send(server.url, [File("plan.bin", data)], code.show))
    count = await asyncio.wait_for(receive(server.url, await code.text, got.append), 60)
    await asyncio.wait_for(sending, 30)
    assert cuts == 2 and got[0].data == data
    assert len(data) <= count < len(data) + 2 * 256 * 1024  # at most the chunk that was on its way


@pytest.mark.parametrize("side", ["a", "b"])
@pytest.mark.parametrize("lost", [1, 2, 3, 5, 7, 8, 9])
async def test_the_line_may_break_while_the_two_shake_hands(
    server: Server, side: str, lost: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Whichever note is lost, in the first handshake or in the one after a break, the two agree
    again without asking for the code."""
    data = noise(700_000, 6)
    code, got = Code.new(), list[File]()
    frame, note = server.rooms.frame, server.rooms.note
    count, cut = 0, False

    async def cut_once(room: Any, who: Any, raw: bytes) -> None:
        nonlocal cut
        if not cut and room.relayed > 300_000:
            cut = True
            await room.sockets["b"].close(code=1012)
            return
        await frame(room, who, raw)

    async def lose_one(room: Any, who: Any, raw: str, body: Any) -> None:
        nonlocal count
        count += 1
        if count == lost and side in room.sockets:
            await room.sockets[side].close(code=1012)
            return
        await note(room, who, raw, body)

    monkeypatch.setattr(server.rooms, "frame", cut_once)
    monkeypatch.setattr(server.rooms, "note", lose_one)
    sending = asyncio.create_task(send(server.url, [File("plan.bin", data)], code.show))
    await asyncio.wait_for(receive(server.url, await code.text, got.append), 30)
    await asyncio.wait_for(sending, 30)
    assert cut and got[0].data == data


async def test_a_changed_frame_ends_the_transfer(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    code = Code.new()
    frame = server.rooms.frame

    async def change(room: Any, side: Any, raw: bytes) -> None:
        if side == "a" and room.relayed > 200_000:
            raw = raw[:100] + bytes([raw[100] ^ 1]) + raw[101:]
        await frame(room, side, raw)

    monkeypatch.setattr(server.rooms, "frame", change)
    files = [File("plan.bin", noise(600_000))]
    sending = asyncio.create_task(send(server.url, files, code.show, patience=1))
    with pytest.raises(Tampered):
        await receive(server.url, await code.text, lambda _: None, patience=1)
    sending.cancel()
    with contextlib.suppress(asyncio.CancelledError, Ended):
        await sending


async def test_the_relay_has_a_limit(server: Server) -> None:
    code = Code.new()
    files = [File("large.bin", noise(6_500_000))]
    sending = asyncio.create_task(send(server.url, files, code.show))
    with pytest.raises(Ended, match="limit"):
        await receive(server.url, await code.text, lambda _: None)
    with pytest.raises(Ended, match="limit"):
        await sending


async def test_rooms_end_by_themselves(server: Server) -> None:
    async with httpx.AsyncClient(base_url=server.url) as http:
        room = (await http.post("/api/rooms")).json()
        url = f"{server.url.replace('http', 'ws', 1)}/api/rooms/{room['number']}/ws"
        async with connect(f"{url}?token={room['token']}") as ws:
            hi = json.loads(await ws.recv())
            assert hi["side"] == "a" and hi["peer"] is False and hi["seconds"] > 500
            record = await http.get(
                f"/api/rooms/{room['number']}/record", params={"token": room["token"]}
            )
            assert record.json() == {"number": room["number"], "relayed": 0, "notes": 0, "seen": []}
            server.rooms.open[room["number"]].ends = 0
            await server.rooms.sweep()
            assert json.loads(await ws.recv()) == {"t": "end", "why": "expired"}
        assert (await http.post(f"/api/rooms/{room['number']}/join")).status_code == 404


async def test_the_second_connection_of_a_seat_replaces_the_first(server: Server) -> None:
    async with httpx.AsyncClient(base_url=server.url) as http:
        room = (await http.post("/api/rooms")).json()
    url = (
        f"{server.url.replace('http', 'ws', 1)}/api/rooms/{room['number']}/ws?token={room['token']}"
    )
    async with connect(url) as first, connect(url) as second:
        assert json.loads(await first.recv())["t"] == "hi"
        assert json.loads(await second.recv())["t"] == "hi"
        with pytest.raises(ConnectionClosed) as closed:
            await first.recv()
        assert closed.value.rcvd and closed.value.rcvd.code == 4409
        await second.send("{oops")
        await second.send(json.dumps({"t": "something"}))
        await second.send(json.dumps({"t": "close"}))
        assert json.loads(await second.recv()) == {"t": "end", "why": "closed"}


async def test_the_command_line_sends_and_receives(
    server: Server, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    from qanat.cli import parser

    source = tmp_path / "plan.txt"
    source.write_bytes(noise(90_000))
    target = tmp_path / "in"
    run: Callable[[Any], Any] = lambda args: args.run(args)  # noqa: E731
    sending = asyncio.create_task(
        run(parser().parse_args(["--server", server.url, "send", str(source)]))
    )
    shown = ""
    while "Code: " not in shown:
        await asyncio.sleep(0.02)
        shown += capsys.readouterr().out
    code = shown.split("Code: ")[1].split()[0]
    await run(parser().parse_args(["--server", server.url, "receive", code, str(target)]))
    await sending
    assert (target / "plan.txt").read_bytes() == source.read_bytes()
