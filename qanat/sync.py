"""Keeps a folder on the disk and a folder on the server the same, in both directions.

What was in the folder at the last look stands in `.qanat/state.json`. A file that differs from it was
changed by a person, so it goes up, with the clock of the version that person had in front of them. If
somebody else changed the file meanwhile, both versions stay: nothing is ever overwritten silently.
"""

import asyncio
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from qanat.chunks import split
from qanat.client import Vault
from qanat.encoding import b64
from qanat.files import Entry, Version
from qanat.merkle import root_of

STATE = ".qanat"
PART = ".qanat-part"


def copy_name(path: str, who: str, version: Version) -> str:
    """`budget.csv` of Noor next to another `budget.csv`: `budget (Noor 3f2a).csv`."""
    folder, slash, name = path.rpartition("/")
    stem, dot, ending = name.rpartition(".")
    mark = f" ({who} {version.hash[:4]})"
    return f"{folder}{slash}{f'{stem}{mark}{dot}{ending}' if stem else name + mark}"


@dataclass(frozen=True)
class Known:
    """A file as it was at the last look."""

    file: str
    hash: str
    clock: dict[str, int]
    digest: str
    copy: bool = False

    def to_json(self) -> dict[str, Any]:
        return {**self.__dict__}


@dataclass
class Report:
    sent: list[str]
    written: list[str]
    removed: list[str]

    def __bool__(self) -> bool:
        return bool(self.sent or self.written or self.removed)


class FolderSync:
    def __init__(self, folder: Path, vault: Vault) -> None:
        self.folder = folder.resolve()
        self.vault = vault
        self.state_file = self.folder / STATE / f"{vault.id}.json"
        self.known: dict[str, Known] = {}
        if self.state_file.exists():
            stored = json.loads(self.state_file.read_text(encoding="utf-8"))
            self.known = {path: Known(**entry) for path, entry in stored.items()}

    async def once(self) -> Report:
        report = Report([], [], [])
        on_disk = await asyncio.to_thread(self._scan)
        await self._up(on_disk, report)
        await self.vault.pull()
        await self._down(on_disk, report)
        await asyncio.to_thread(self._save)
        return report

    def _scan(self) -> dict[str, tuple[str, bytes]]:
        found = {}
        for path in sorted(self.folder.rglob("*")):
            name = path.relative_to(self.folder).as_posix()
            hidden = name.split("/")[0] == STATE or path.name.endswith(PART)
            if path.is_file() and not path.is_symlink() and not hidden:
                data = path.read_bytes()
                found[name] = (hashlib.sha256(data).hexdigest(), data)
        return found

    async def _up(self, on_disk: dict[str, tuple[str, bytes]], report: Report) -> None:
        for path, (digest, data) in on_disk.items():
            before = self.known.get(path)
            if before is not None and (before.digest == digest or before.copy):
                continue
            seen = before.clock if before else None
            entry = self.vault.entry(path)
            if before is None and entry is not None:
                if b64(root_of([chunk.hash for chunk in split(data)])) == entry.version.root:
                    continue
                # The folder was not empty at the first look. Nobody has seen both files.
                me = self.vault.account.keys.id
                seen = {me: entry.version.clock.get(me, 0)}
            await self.vault.put(path, data, seen=seen)
            report.sent.append(path)
        for path, before in list(self.known.items()):
            if path in on_disk:
                continue
            if before.copy:
                await self._settle(before)
            elif self.vault.entry(path) is not None:
                await self.vault.delete(path, seen=before.clock)
            report.sent.append(path)
            del self.known[path]

    async def _settle(self, copy: Known) -> None:
        """Whoever deletes the copy of a conflict has decided for the other version."""
        entry = self.vault.reader.files.entry(copy.file)
        for version in entry.copies if entry else ():
            if entry is not None and version.hash == copy.hash:
                await self.vault.settle(entry.version, version)

    async def _down(self, on_disk: dict[str, tuple[str, bytes]], report: Report) -> None:
        wanted: dict[str, tuple[Entry, Version, bool]] = {}
        for entry in self.vault.entries():
            wanted[entry.path] = (entry, entry.version, False)
            for version in entry.copies:
                who = self._author(version)
                wanted[copy_name(entry.path, who, version)] = (entry, version, True)
        for path, (_, version, is_copy) in wanted.items():
            before = self.known.get(path)
            if before is not None and before.hash == version.hash and path in on_disk:
                continue
            data = await self.vault.read(version)
            digest = hashlib.sha256(data).hexdigest()
            if path not in on_disk or on_disk[path][0] != digest:
                await asyncio.to_thread(self._write, path, data)
                report.written.append(path)
            self.known[path] = Known(version.file, version.hash, version.clock, digest, is_copy)
        for path in [path for path in self.known if path not in wanted]:
            if path in on_disk:
                await asyncio.to_thread((self.folder / path).unlink, missing_ok=True)
                report.removed.append(path)
            del self.known[path]

    def _author(self, version: Version) -> str:
        device = self.vault.devices.get(version.device)
        person = self.vault.people.get(device.user_id) if device else None
        return str(person["name"]).split()[0] if person else "copy"

    def _write(self, path: str, data: bytes) -> None:
        """Through a second file, so that nobody ever reads half of it."""
        target = (self.folder / path).resolve()
        if not target.is_relative_to(self.folder):
            raise ValueError("A path that leads out of the folder")
        target.parent.mkdir(parents=True, exist_ok=True)
        part = target.with_name(target.name + PART)
        part.write_bytes(data)
        os.replace(part, target)

    def _save(self) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps({path: known.to_json() for path, known in self.known.items()}, indent=1)
        self.state_file.write_text(text, encoding="utf-8")
