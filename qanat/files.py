"""What a folder looks like after many devices changed it, in any order and partly without a network.

Every version of a file carries a clock: how many changes of each device its author had seen. A
version that has seen another one replaces it. Two that have not seen each other are both kept: one
is shown under the name, the other one next to it, and nothing is lost. The result does not depend on
the order in which versions arrive, so all devices end up with the same folder without asking each
other.
"""

from dataclasses import dataclass, field
from typing import Any

Clock = dict[str, int]


@dataclass(frozen=True)
class Version:
    file: str
    path: str
    deleted: bool
    clock: Clock
    hash: str
    """Of the signed operation. Decides between equals, in the same way on every device."""
    device: str
    seq: int = 0
    at: int = 0
    size: int = 0
    root: str = ""
    chunks: tuple[tuple[int, str, int], ...] = ()
    """(epoch, id, length) of every chunk."""

    @property
    def rank(self) -> tuple[bool, int, str]:
        """An edit is worth more than a deletion, then whoever has seen more changes."""
        return not self.deleted, sum(self.clock.values()), self.hash


def covers(a: Clock, b: Clock) -> bool:
    return all(a.get(device, 0) >= count for device, count in b.items())


def merged(versions: list[Version]) -> Clock:
    clock: Clock = {}
    for version in versions:
        for device, count in version.clock.items():
            clock[device] = max(clock.get(device, 0), count)
    return clock


def next_clock(versions: list[Version], device: str) -> Clock:
    clock = merged(versions)
    return {**clock, device: clock.get(device, 0) + 1}


@dataclass(frozen=True)
class Entry:
    path: str
    version: Version
    copies: tuple[Version, ...] = ()
    """Versions that were written at the same time by others and wait for a decision."""


@dataclass
class Files:
    current: dict[str, list[Version]] = field(default_factory=dict)
    history: dict[str, list[Version]] = field(default_factory=dict)

    def apply(self, version: Version) -> None:
        self.history.setdefault(version.file, []).append(version)
        known = self.current.setdefault(version.file, [])
        if any(covers(other.clock, version.clock) for other in known):
            return
        known[:] = [other for other in known if not covers(version.clock, other.clock)]
        known.append(version)

    def entry(self, file: str) -> Entry | None:
        ranked = sorted(self.current.get(file, []), key=lambda v: v.rank, reverse=True)
        if not ranked or ranked[0].deleted:
            return None
        best = ranked[0]
        seen = {(best.root, best.path)}
        copies = []
        for other in ranked[1:]:
            if not other.deleted and (other.root, other.path) not in seen:
                seen.add((other.root, other.path))
                copies.append(other)
        return Entry(best.path, best, tuple(copies))

    def view(self) -> list[Entry]:
        """The folder as people see it: by path, and every path once."""
        taken: dict[str, str] = {}
        out = []
        for file in sorted(self.current):
            entry = self.entry(file)
            if entry is None:
                continue
            path = entry.path
            if taken.get(path.lower()) == entry.version.root and not entry.copies:
                continue  # Two devices added the same file.
            number = 2
            while path.lower() in taken:
                path = numbered(entry.path, number)
                number += 1
            taken[path.lower()] = entry.version.root
            out.append(Entry(path, entry.version, entry.copies))
        return sorted(out, key=lambda e: e.path.lower())


def numbered(path: str, number: int) -> str:
    folder, slash, name = path.rpartition("/")
    stem, dot, ending = name.rpartition(".")
    return f"{folder}{slash}{f'{stem} ({number}){dot}{ending}' if stem else f'{name} ({number})'}"


def put(
    file: str,
    path: str,
    clock: Clock,
    *,
    root: str,
    size: int,
    at: int,
    chunks: list[tuple[int, str, int]],
) -> dict[str, Any]:
    return {
        "type": "put", "file": file, "path": path, "clock": clock, "root": root, "size": size,
        "at": at, "chunks": [list(chunk) for chunk in chunks],
    }  # fmt: skip


def delete(file: str, path: str, clock: Clock, at: int) -> dict[str, Any]:
    return {"type": "delete", "file": file, "path": path, "clock": clock, "at": at}


def clean_path(path: str) -> str:
    """Relative, with forward slashes, and never out of the folder."""
    parts = [part for part in path.replace("\\", "/").split("/") if part not in ("", ".")]
    if not parts or ".." in parts or any(ord(ch) < 32 for ch in path) or len(path) > 400:
        raise ValueError("Not a path inside the folder")
    return "/".join(parts)


def version_of(payload: dict[str, Any], *, hash_: str, device: str, seq: int) -> Version:
    """Reads a payload that another device wrote. Whatever is wrong with it raises ValueError. Types
    are checked and never converted, so that every device comes to the same decision."""
    clock, chunks = payload.get("clock"), payload.get("chunks", [])
    texts = [payload.get("file"), payload.get("path"), root := payload.get("root", "")]
    numbers = [at := payload.get("at", 0), size := payload.get("size", 0)]
    if not (
        isinstance(clock, dict)
        and isinstance(chunks, list)
        and all(isinstance(text, str) for text in texts)
        and all(type(number) is int for number in [*numbers, *clock.values()])
        and all(count > 0 for count in clock.values())
        and device in clock
        and all(isinstance(c, list) and [type(x) for x in c] == [int, str, int] for c in chunks)
    ):
        raise ValueError("Not a version of a file")
    return Version(
        file=payload["file"],
        path=clean_path(payload["path"]),
        deleted=payload["type"] == "delete",
        clock=clock,
        hash=hash_,
        device=device,
        seq=seq,
        at=at,
        size=size,
        root=root,
        chunks=tuple((epoch, name, length) for epoch, name, length in chunks),
    )
