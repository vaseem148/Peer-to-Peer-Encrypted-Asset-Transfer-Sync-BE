"""Sends files to another device with a short code, from a terminal.

The same protocol as in the browser, without WebRTC: the sealed frames always pass through the relay
of the server. Messages of a room, in order:

    a -> b  {"k":"pake","m":..,"mode":"code"|"resume","n":1}  a is the sender
    b -> a  {"k":"pake","m":..,"c":..,"n":1}                c proves that b has the key
    a -> b  {"k":"ok","c":..} or {"k":"no","left":2}        after three wrong codes a leaves
    both    {"k":"s","d":..}                                sealed: hello, sdp, path

Then frames, sealed: 0x01 a part of a JSON message, 0x02 its last part, 0x10 a piece of a chunk with
the number of the chunk and the offset.

    a -> b  offer   name, size, root, hash and length of every chunk
    b -> a  want    a bit for every chunk that b has already, from an earlier version or before the
                    connection was lost
    a -> b  the missing chunks
    b -> a  got     after every chunk
    b -> a  done    the root is right
    a -> b  bye     nothing more to come
"""

import asyncio
import contextlib
import json
import struct
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import httpx
from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import ConnectionClosed, InvalidStatus

from qanat.chunks import MAX, split
from qanat.codes import parse_code, words
from qanat.encoding import b64, unb64
from qanat.merkle import root_of
from qanat.sealed import Pair, open_path, resume_secret
from qanat.spake2 import Agreement, Spake2, WrongCode, password_scalar

PART = 48 * 1024
JSON_PART, JSON_LAST, CHUNK_PART = 0x01, 0x02, 0x10
WRONG_TRIES = 3
PURPOSE = "qanat transfer v1"
PIECE = struct.Struct(">BII")


class Ended(Exception):
    """The room is closed: the time is over, the relay is used up, or the other side left for good."""


class _Away(Exception):
    """The other side lost its connection. It may come back."""


Progress = Callable[[str, int, int], None]
AskAgain = Callable[[int], Awaitable[str | None]]


def spake(side: Literal["a", "b"], secret: bytes) -> Spake2:
    w = password_scalar(secret, PURPOSE)
    return Spake2(side, w, id_a=b"qanat sender", id_b=b"qanat receiver", aad=PURPOSE.encode())


@dataclass
class File:
    name: str
    data: bytes
    type: str = "application/octet-stream"


@dataclass
class Line:
    """One connection to a room. `peer` is set while the other side is there."""

    ws: ClientConnection
    side: Literal["a", "b"]
    inbox: asyncio.Queue[dict[str, Any] | bytes | Exception] = field(default_factory=asyncio.Queue)
    peer: asyncio.Event = field(default_factory=asyncio.Event)
    ended: str | None = None
    key: bytes = b""
    begun: bool = False
    listening: asyncio.Task[None] | None = None

    async def listen(self) -> None:
        try:
            async for raw in self.ws:
                if isinstance(raw, bytes):
                    self.inbox.put_nowait(raw)
                    continue
                message = json.loads(raw)
                if message["t"] == "m":
                    self.inbox.put_nowait(message["d"])
                elif message["t"] in ("hi", "peer"):
                    self._meet(bool(message["peer" if message["t"] == "hi" else "on"]))
                elif message["t"] == "end":
                    self.ended = message["why"]
        except ConnectionClosed:
            pass
        finally:
            self.inbox.put_nowait(Ended(self.ended) if self.ended else ConnectionResetError("lost"))
            self.peer.set()

    def _meet(self, there: bool) -> None:
        """The other side came, came back, or went: whatever was under way starts again."""
        while not self.inbox.empty():
            self.inbox.get_nowait()
        if self.begun:
            self.inbox.put_nowait(_Away())
        if there:
            self.peer.set()
        else:
            self.peer.clear()

    async def begin(self) -> None:
        """Waits for the other side. From now on it counts when it goes."""
        self.begun = False
        await self.peer.wait()
        self.begun = True

    async def take(self) -> dict[str, Any] | bytes:
        item = await self.inbox.get()
        if isinstance(item, Exception):
            raise item
        return item

    async def note(self) -> dict[str, Any]:
        while isinstance(item := await self.take(), bytes):
            pass  # It was on its way to the connection before this one.
        return item

    async def say(self, body: dict[str, Any]) -> None:
        try:
            await self.ws.send(json.dumps({"t": "m", "d": body}))
        except ConnectionClosed as exc:
            raise ConnectionResetError("lost") from exc

    async def broke(self) -> None:
        """After a failed send: reads what is left, because the server says why it closes."""
        if self.listening:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(asyncio.shield(self.listening), 2)
        if self.ended:
            raise Ended(self.ended)

    async def close(self) -> None:
        with contextlib.suppress(ConnectionClosed):
            await self.ws.send(json.dumps({"t": "close"}))


@dataclass
class Session:
    """The memory of a transfer, which outlives a lost connection."""

    side: Literal["a", "b"]
    words: str
    resume: list[bytes] = field(default_factory=list)
    """Take the place of the words after the first time, the newest first. The receiver can have two:
    when the line breaks it does not know whether its last answer arrived."""
    wrong: int = 0
    count: int = 0

    async def shake(self, line: Line, again: AskAgain | None = None) -> bytes:
        await line.begin()
        key = await (self._as_a(line) if self.side == "a" else self._as_b(line, again))
        line.key = key
        self.resume, self.wrong = [resume_secret(key)], 0
        return key

    async def _as_a(self, line: Line) -> bytes:
        while True:
            self.count += 1
            mode = "resume" if self.resume else "code"
            mine = spake("a", self.resume[0] if self.resume else self.words.encode())
            await line.say({"k": "pake", "m": b64(mine.message), "mode": mode, "n": self.count})
            while (answer := await line.note()).get("n") != self.count:
                pass  # The answer to an earlier try.
            try:
                agreed = mine.finish(unb64(str(answer.get("m"))))
                agreed.check(unb64(str(answer.get("c"))))
            except (WrongCode, ValueError):
                self.wrong += 1
                left = WRONG_TRIES - self.wrong
                await line.say({"k": "no", "left": left})
                if left <= 0:
                    await line.close()
                    raise Ended("wrong") from None
                continue
            await line.say({"k": "ok", "c": b64(agreed.confirm)})
            return agreed.key

    async def _as_b(self, line: Line, again: AskAgain | None) -> bytes:
        hello: dict[str, Any] = {}
        while True:
            while hello.get("k") != "pake":
                hello = await line.note()
            resumes = hello.get("mode") == "resume" and bool(self.resume)
            mine = spake("b", self.resume[0] if resumes else self.words.encode())
            agreed: Agreement = mine.finish(unb64(str(hello.get("m"))))
            # Not proven yet, but if the line breaks now the sender may go on from here.
            known, self.resume = self.resume, [resume_secret(agreed.key), *self.resume[:1]]
            answer = {"m": b64(mine.message), "c": b64(agreed.confirm), "n": hello.get("n")}
            await line.say({"k": "pake", **answer})
            hello = await line.note()
            if hello.get("k") == "ok":
                agreed.check(unb64(str(hello.get("c"))))
                return agreed.key
            if hello.get("k") == "pake":
                continue  # The sender started again.
            self.resume = known[1:] if resumes else known
            left = int(hello.get("left", 0))
            if resumes and self.resume and left > 0:
                continue
            code = await again(left) if again and left > 0 and not resumes else None
            if code is None:
                raise WrongCode("The code is wrong")
            self.words = code


class Sealed:
    """The sealed channel on top of a line: first notes, then frames."""

    def __init__(self, line: Line) -> None:
        self.line = line
        self.signal: Pair = open_path(line.key, "signal", line.side)
        self.relay: Pair = open_path(line.key, "relay", line.side)
        self._json = bytearray()

    async def tell(self, body: dict[str, Any]) -> None:
        sealed = self.signal.out.seal(json.dumps(body).encode())
        await self.line.say({"k": "s", "d": b64(sealed)})

    async def told(self) -> dict[str, Any]:
        note = await self.line.note()
        data: dict[str, Any] = json.loads(self.signal.into.open(unb64(str(note.get("d")))))
        return data

    async def frame(self, data: bytes) -> None:
        try:
            await self.line.ws.send(self.relay.out.seal(data))
        except ConnectionClosed as exc:
            raise ConnectionResetError("lost") from exc

    async def send(self, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode()
        for start in range(0, max(1, len(raw)), PART):
            last = start + PART >= len(raw)
            await self.frame(bytes([JSON_LAST if last else JSON_PART]) + raw[start : start + PART])

    async def receive(self) -> dict[str, Any] | tuple[int, int, bytes]:
        """The next message, or (chunk, offset, bytes)."""
        while True:
            item = await self.line.take()
            if not isinstance(item, bytes):
                continue
            data = self.relay.into.open(item)
            if data[0] == CHUNK_PART:
                _, index, offset = PIECE.unpack_from(data)
                return index, offset, data[PIECE.size :]
            self._json += data[1:]
            if data[0] == JSON_LAST:
                raw, self._json = bytes(self._json), bytearray()
                message: dict[str, Any] = json.loads(raw)
                return message


def _socket_url(server: str, number: int, token: str) -> str:
    return f"{server.rstrip('/').replace('http', 'ws', 1)}/api/rooms/{number}/ws?token={token}"


async def _lines(
    server: str, room: dict[str, Any], side: Literal["a", "b"], patience: float
) -> AsyncIterator[Line]:
    """Connections to the room, a new one whenever the last one broke."""
    loop = asyncio.get_running_loop()
    lost_at = loop.time()
    while loop.time() - lost_at < patience:
        try:
            ws = await connect(_socket_url(server, room["number"], room["token"]), max_size=2**20)
        except InvalidStatus as exc:
            raise Ended("gone") from exc
        except (OSError, TimeoutError):
            await asyncio.sleep(0.5)
            continue
        line = Line(ws, side)
        line.listening = listening = asyncio.create_task(line.listen())
        try:
            yield line
        finally:
            await ws.close()
            listening.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await listening
        lost_at = loop.time()
        await asyncio.sleep(0.3)
    raise Ended("lost")


async def send(
    server: str,
    files: Sequence[File],
    show_code: Callable[[str], None],
    progress: Progress | None = None,
    *,
    patience: float = 60,
) -> None:
    async with httpx.AsyncClient(base_url=server, timeout=20) as http:
        answer = await http.post("/api/rooms")
        answer.raise_for_status()
        room = answer.json()
    session = Session("a", "-".join(words(3)))
    show_code(f"{room['number']}-{session.words}")
    left = list(files)
    async for line in _lines(server, room, "a", patience):
        while left:
            try:
                await session.shake(line)
                sealed = Sealed(line)
                await sealed.told()
                await sealed.tell({"k": "hello", "rtc": False})
                await sealed.tell({"k": "path", "path": "relay"})
                while left:
                    await _send_file(sealed, left[0], progress)
                    del left[0]
                await sealed.send({"k": "bye"})
            except _Away:
                continue
            except ConnectionResetError:
                await line.broke()
                break
        if not left:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(line.take(), 3)  # The other side closes the room.
            return


async def _send_file(sealed: Sealed, file: File, progress: Progress | None) -> None:
    chunks = list(split(file.data))
    offer = {
        "k": "offer", "name": file.name, "type": file.type, "size": len(file.data),
        "root": b64(root_of([c.hash for c in chunks])),
        "chunks": [[b64(c.hash), len(c.data)] for c in chunks],
    }  # fmt: skip
    await sealed.send(offer)
    want = await _message(sealed, "want")
    have = unb64(want["have"])
    missing = [i for i in range(len(chunks)) if not have[i // 8] >> (i % 8) & 1]
    total = sum(len(chunks[i].data) for i in missing)
    sent = 0
    for index in missing:
        data = chunks[index].data
        for offset in range(0, len(data), PART):
            piece = data[offset : offset + PART]
            await sealed.frame(PIECE.pack(CHUNK_PART, index, offset) + piece)
            sent += len(piece)
            if progress:
                progress(file.name, sent, total)
    await _message(sealed, "done")


async def _message(sealed: Sealed, kind: str) -> dict[str, Any]:
    while True:
        message = await sealed.receive()
        if isinstance(message, dict) and message.get("k") == kind:
            return message


async def receive(
    server: str,
    code: str,
    save: Callable[[File], None],
    again: AskAgain | None = None,
    progress: Progress | None = None,
    *,
    have: Sequence[bytes] = (),
    patience: float = 60,
) -> int:
    """Returns how many bytes of files came over the network. `have` are files that are here already,
    for example an older version: their chunks are not sent again."""
    number, secret = parse_code(code)
    async with httpx.AsyncClient(base_url=server, timeout=20) as http:
        answer = await http.post(f"/api/rooms/{number}/join")
        if answer.is_error:
            raise Ended(answer.json()["error"]["message"])
        room = answer.json()
    session = Session("b", secret)
    store = {chunk.hash: chunk.data for data in have for chunk in split(data)}
    counter = [0]
    async for line in _lines(server, room, "b", patience):
        while True:
            try:
                await session.shake(line, again)
                sealed = Sealed(line)
                await sealed.tell({"k": "hello", "rtc": False})
                while (await sealed.told()).get("k") != "path":
                    pass
                while (message := await _message_or(sealed, "offer", "bye"))["k"] == "offer":
                    save(await _receive_file(sealed, message, store, counter, progress))
                await line.close()
                return counter[0]
            except _Away:
                continue
            except ConnectionResetError:
                await line.broke()
                break
    raise Ended("lost")


async def _message_or(sealed: Sealed, *kinds: str) -> dict[str, Any]:
    while True:
        message = await sealed.receive()
        if isinstance(message, dict) and message.get("k") in kinds:
            return message


async def _receive_file(
    sealed: Sealed,
    offer: dict[str, Any],
    store: dict[bytes, bytes],
    counter: list[int],
    progress: Progress | None,
) -> File:
    chunks = [(unb64(h, 32), int(n)) for h, n in offer["chunks"]]
    if any(not 0 < n <= MAX for _, n in chunks) or sum(n for _, n in chunks) != offer["size"]:
        raise ValueError("The list of chunks makes no sense")
    bitmap = bytearray((len(chunks) + 7) // 8)
    asked: set[bytes] = set()
    for index, (digest, _) in enumerate(chunks):
        if digest in store or digest in asked:
            bitmap[index // 8] |= 1 << (index % 8)
        asked.add(digest)
    missing = {i for i in range(len(chunks)) if not bitmap[i // 8] >> (i % 8) & 1}
    total = sum(chunks[i][1] for i in missing)
    await sealed.send({"k": "want", "have": b64(bytes(bitmap))})
    current, done = bytearray(), 0
    while missing:
        piece = await sealed.receive()
        if isinstance(piece, dict):
            continue
        index, offset, data = piece
        if index not in missing or offset != len(current):
            raise ValueError("A piece that nobody asked for")
        current += data
        counter[0] += len(data)
        if len(current) < chunks[index][1]:
            continue
        done += len(current)
        store[chunks[index][0]] = _checked(bytes(current), chunks[index][0])
        missing.discard(index)
        current = bytearray()
        await sealed.send({"k": "got", "index": index})
        if progress:
            progress(str(offer["name"]), done, total)
    if b64(root_of([digest for digest, _ in chunks])) != offer["root"]:
        raise ValueError("The file is not the one that was offered")
    await sealed.send({"k": "done"})
    name = Path(str(offer["name"]).replace("\\", "/")).name or "file"
    return File(name, b"".join(store[digest] for digest, _ in chunks), str(offer["type"]))


def _checked(data: bytes, digest: bytes) -> bytes:
    import hashlib

    if hashlib.sha256(data).digest() != digest:
        raise ValueError("A chunk is not the one that was offered")
    return data
