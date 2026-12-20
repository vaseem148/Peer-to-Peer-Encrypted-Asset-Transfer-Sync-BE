"""A device without a browser: signs in, opens folders, reads and writes files.

Everything that leaves this module is sealed, and everything that comes in is checked. The server is
asked for data, never for an opinion.
"""

import time
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

import httpx

from qanat.chunks import split
from qanat.encoding import b64, unb64
from qanat.files import Clock, Entry, Version, clean_path, delete, next_clock, put
from qanat.keys import (
    DeviceKeys,
    DeviceRecord,
    Trusted,
    approval_message,
    revocation_message,
    trusted_devices,
)
from qanat.merkle import root_of
from qanat.oplog import LogAlarm, LogReader, Operation, add_member
from qanat.vaults import Grant, VaultKeys, grants, new_secret, open_grant

TRIES = 8
KEEP_CHUNKS = 256


class Refused(Exception):
    """The server said no, with a code that stays the same."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class Api:
    def __init__(self, http: httpx.AsyncClient) -> None:
        self.http = http
        self.token: str | None = None

    async def call(
        self,
        method: str,
        path: str,
        json: Any = None,
        *,
        content: bytes | None = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        response = await self.http.request(
            method, f"/api{path}", json=json, content=content, params=params, headers=headers
        )
        if response.is_error:
            try:
                error = response.json()["error"]
            except (ValueError, KeyError, TypeError):
                error = {
                    "code": "HTTP_ERROR",
                    "message": f"The server answered {response.status_code}",
                }
            raise Refused(response.status_code, error["code"], error["message"])
        if response.headers.get("content-type", "").startswith("application/json"):
            return response.json()
        return response.content


def record_from(data: dict[str, Any]) -> DeviceRecord:
    def optional(name: str) -> bytes | None:
        return unb64(data[name]) if data.get(name) else None

    return DeviceRecord(
        id=data["id"], user_id=data["userId"], name=data["name"],
        sign_key=unb64(data["signKey"], 65), agree_key=unb64(data["agreeKey"], 65),
        approved_by=data.get("approvedBy"), approval=optional("approval"),
        revoked_by=data.get("revokedBy"), revocation=optional("revocation"),
    )  # fmt: skip


def grant_json(given: Grant) -> dict[str, Any]:
    return {
        "epoch": given.epoch, "device": given.device, "enc": b64(given.enc), "ct": b64(given.ct),
        "by": given.by, "signature": b64(given.signature),
    }  # fmt: skip


@dataclass
class Account:
    api: Api
    user: dict[str, Any]
    keys: DeviceKeys

    @property
    def user_id(self) -> str:
        return str(self.user["id"])

    @classmethod
    async def sign_in(
        cls, http: httpx.AsyncClient, email: str, password: str, keys: DeviceKeys | None = None
    ) -> "Account":
        api = Api(http)
        session = await api.call("POST", "/auth/login", {"email": email, "password": password})
        api.token = session["accessToken"]
        return cls(api, session["user"], keys or DeviceKeys.generate())

    async def devices(self) -> list[DeviceRecord]:
        return [record_from(d) for d in await self.api.call("GET", "/devices")]

    async def trusted(self) -> Trusted:
        return trusted_devices(await self.devices())

    async def enter(self, name: str, kind: str = "terminal", by: DeviceKeys | None = None) -> bool:
        """Makes this machine a device of the account. Returns whether it may open folders: the first
        device of an account always may, a later one when `by` (the recovery phrase, or another
        device) vouches for it."""
        known = {d["id"]: d for d in await self.api.call("GET", "/devices")}
        mine = known.get(self.keys.id)
        if mine is not None and mine["status"] == "active":
            return True
        by = by or (self.keys if not known else None)
        approval = None
        if by is not None:
            message = approval_message(self.user_id, self.keys.id, by.id)
            approval = {"by": by.id, "signature": b64(by.sign(message))}
        data = {
            "name": name, "kind": kind, "signKey": b64(self.keys.sign_key),
            "agreeKey": b64(self.keys.agree_key), "approval": approval,
        }  # fmt: skip
        if mine is None:
            await self.api.call("POST", "/devices", data)
        elif approval is not None:
            await self.api.call("POST", f"/devices/{self.keys.id}/approve", approval)
        if by is not None and by.id != self.keys.id:
            await Account(self.api, self.user, by).share_keys(self.keys.id)
        return by is not None

    async def approve(self, device: str) -> None:
        """Lets another device in and hands it the keys of all folders."""
        signature = self.keys.sign(approval_message(self.user_id, device, self.keys.id))
        data = {"by": self.keys.id, "signature": b64(signature)}
        await self.api.call("POST", f"/devices/{device}/approve", data)
        await self.share_keys(device)

    async def revoke(self, device: str) -> None:
        signature = self.keys.sign(revocation_message(self.user_id, device, self.keys.id))
        data = {"by": self.keys.id, "signature": b64(signature)}
        await self.api.call("POST", f"/devices/{device}/revoke", data)

    async def share_keys(self, device: str) -> None:
        target = next(d for d in (await self.trusted()).active if d.id == device)
        for vault in await self.vaults():
            sealed = [
                grant_json(g)
                for epoch, secret in vault.secrets.items()
                for g in grants(secret, vault.id, epoch, [target], self.keys)
            ]
            if sealed:
                await self.api.call("POST", f"/vaults/{vault.id}/grants", {"grants": sealed})

    async def vaults(self) -> list["Vault"]:
        rows = await self.api.call("GET", "/vaults")
        return [await Vault(self, row["id"]).open() for row in rows]

    async def create_vault(self, name: str) -> "Vault":
        vault = Vault(self, str(uuid.uuid4()))
        trusted = await self.trusted()
        vault.devices = trusted.devices
        vault.learn(1, secret := new_secret())
        found = vault.reader.seal(
            add_member(self.user_id, trusted.root, "owner", self.user["name"]),
            self.keys,
            vault.writing,
        )
        vault.reader.read(1, found, vault.keys, vault.devices)
        named = vault.reader.seal({"type": "name", "name": name}, self.keys, vault.writing)
        sealed = grants(secret, vault.id, 1, trusted.active, self.keys)
        data = {
            "id": vault.id, "operations": [found.to_json(), named.to_json()],
            "grants": [grant_json(g) for g in sealed],
        }  # fmt: skip
        await self.api.call("POST", "/vaults", data)
        return await Vault(self, vault.id).open()


@dataclass
class Vault:
    account: Account
    id: str
    secrets: dict[int, bytes] = field(default_factory=dict)
    keys: dict[int, VaultKeys] = field(default_factory=dict)
    devices: dict[str, DeviceRecord] = field(default_factory=dict)
    people: dict[str, dict[str, Any]] = field(default_factory=dict)
    epoch: int = 1
    cache: dict[bytes, bytes] = field(default_factory=dict)
    """Sealed chunks that are on this device already."""

    def __post_init__(self) -> None:
        self.reader = LogReader(self.id)
        self._givers: dict[int, str] = {}

    @property
    def name(self) -> str:
        return self.reader.name

    @property
    def locked(self) -> bool:
        """This device is not approved yet, so nobody has sealed a key for it."""
        return not self.secrets

    @property
    def writing(self) -> VaultKeys:
        return self.keys[self.epoch]

    def learn(self, epoch: int, secret: bytes) -> None:
        self.secrets[epoch] = secret
        self.keys[epoch] = VaultKeys(secret, self.id, epoch)

    async def open(self) -> "Vault":
        detail = await self.account.api.call("GET", f"/vaults/{self.id}")
        self._take(detail)
        if self.locked:
            return self
        await self._read_on()
        self._check_giver()
        return self

    async def pull(self) -> "Vault":
        """Reads what happened since the last time."""
        return await self.open()

    def _take(self, detail: dict[str, Any]) -> None:
        self.devices = {d["id"]: record_from(d) for d in detail["devices"]}
        self.people = {m["userId"]: m for m in detail["members"]}
        self.epoch = detail["epoch"]
        for row in detail["grants"]:
            if row["device"] != self.account.keys.id or row["epoch"] in self.secrets:
                continue
            given = Grant(
                self.id, row["epoch"], row["device"], unb64(row["enc"]), unb64(row["ct"]),
                row["by"], unb64(row["signature"]),
            )  # fmt: skip
            giver = self.devices.get(given.by)
            if giver is None or not given.signed_by(giver.sign_key):
                raise LogAlarm("stranger", 0)
            self.learn(given.epoch, open_grant(given, self.account.keys))
            self._givers[given.epoch] = given.by

    def _check_giver(self) -> None:
        giver = self._givers.get(self.epoch)
        if giver is not None and not self.reader.vouched(giver, self.devices):
            raise LogAlarm("stranger", self.reader.length)

    async def _read_on(self) -> None:
        while True:
            rows = await self.account.api.call(
                "GET", f"/vaults/{self.id}/operations", params={"after": self.reader.length}
            )
            for row in rows:
                op = Operation.from_json(self.id, row)
                self.reader.read(row["seq"], op, self.keys, self.devices)
            if len(rows) < 200:
                return

    async def write(self, payload: dict[str, Any]) -> None:
        """Signs a change and adds it to the log. If others were faster it reads on and signs again."""
        for _ in range(TRIES):
            op = self.reader.seal(payload, self.account.keys, self.writing)
            try:
                path = f"/vaults/{self.id}/operations"
                await self.account.api.call("POST", path, {"operations": [op.to_json()]})
            except Refused as refused:
                if refused.code not in ("CHAIN", "OLD_EPOCH"):
                    raise
                await self.pull()
                continue
            await self._read_on()
            return
        raise Refused(409, "BUSY", "Too many devices write at the same time")

    # ------------------------------------------------------------------ files

    def entries(self) -> list[Entry]:
        return self.reader.files.view()

    def entry(self, path: str) -> Entry | None:
        return next((e for e in self.entries() if e.path.casefold() == path.casefold()), None)

    async def upload(self, data: bytes) -> tuple[str, list[tuple[int, str, int]]]:
        """Cuts, seals and stores. Returns the root of the content and the list of its chunks."""
        keys = self.writing
        digests, chunks, sealed = [], [], {}
        for chunk in split(data):
            name, blob = keys.seal_chunk(chunk.data)
            digests.append(chunk.hash)
            chunks.append((keys.epoch, b64(name), len(chunk.data)))
            sealed[b64(name)] = blob
        api, names = self.account.api, list(sealed)
        for start in range(0, len(names), 2000):
            part = {"ids": names[start : start + 2000]}
            answer = await api.call("POST", f"/vaults/{self.id}/chunks/missing", part)
            for name_ in answer["ids"]:
                await api.call("PUT", f"/vaults/{self.id}/chunks/{name_}", content=sealed[name_])
        for text, blob in sealed.items():
            self._keep(unb64(text), blob)
        return b64(root_of(digests)), chunks

    def _keep(self, name: bytes, blob: bytes) -> None:
        if len(self.cache) >= KEEP_CHUNKS:
            self.cache.clear()
        self.cache[name] = blob

    async def put(
        self, path: str, data: bytes, *, at: int | None = None, seen: Clock | None = None
    ) -> None:
        """A new file, or a new version of the file at that path. `seen` is what the author had in
        front of them, if that is not the newest version."""
        path = clean_path(path)
        entry = self.entry(path)
        file = entry.version.file if entry else str(uuid.uuid4())
        root, chunks = await self.upload(data)
        clock = self._clock(file) if seen is None else {**seen, self._me: seen.get(self._me, 0) + 1}
        at = at if at is not None else int(time.time() * 1000)
        await self.write(put(file, path, clock, root=root, size=len(data), at=at, chunks=chunks))

    @property
    def _me(self) -> str:
        return self.account.keys.id

    def _clock(self, file: str) -> Clock:
        return next_clock(self.reader.files.current.get(file, []), self._me)

    async def delete(self, path: str, *, at: int | None = None, seen: Clock | None = None) -> None:
        if (entry := self.entry(path)) is None:
            raise FileNotFoundError(path)
        file = entry.version.file
        clock = self._clock(file) if seen is None else {**seen, self._me: seen.get(self._me, 0) + 1}
        await self.write(delete(file, entry.path, clock, at or int(time.time() * 1000)))

    async def rename(self, path: str, new: str) -> None:
        if (entry := self.entry(path)) is None:
            raise FileNotFoundError(path)
        v = entry.version
        now = int(time.time() * 1000)
        clock, chunks = self._clock(v.file), list(v.chunks)
        await self.write(
            put(v.file, clean_path(new), clock, root=v.root, size=v.size, at=now, chunks=chunks)
        )

    async def settle(self, keep: Version, drop: Version) -> None:
        """Ends a conflict. The other version stays in the history."""
        now = int(time.time() * 1000)
        clock, chunks = next_clock([keep, drop], self._me), list(keep.chunks)
        await self.write(
            put(keep.file, keep.path, clock, root=keep.root, size=keep.size, at=now, chunks=chunks)
        )

    async def read(self, version: Version) -> bytes:
        """Fetches the chunks that are missing here, opens them and checks the root."""
        parts = []
        for epoch, name, _ in version.chunks:
            raw = unb64(name, 32)
            blob = self.cache.get(raw)
            if blob is None:
                blob = await self.account.api.call("GET", f"/vaults/{self.id}/chunks/{name}")
            parts.append(self.keys[epoch].open_chunk(raw, blob))
            self._keep(raw, blob)
        data = b"".join(parts)
        if b64(root_of([chunk.hash for chunk in split(data)])) != version.root:
            raise ValueError("The file is not the one that was written")
        return data

    # ------------------------------------------------------------------ people

    async def invite(self, email: str, role: str = "editor") -> str:
        """Adds a person with all their devices. Returns the id of their first device, which both
        sides can compare on the phone."""
        person = await self.account.api.call("GET", "/people", params={"email": email})
        trusted = trusted_devices(record_from(d) for d in person["devices"])
        operation = self.reader.seal(
            add_member(person["userId"], trusted.root, role, person["name"]),
            self.account.keys,
            self.writing,
        )
        sealed = [
            grant_json(g)
            for epoch, secret in self.secrets.items()
            for g in grants(secret, self.id, epoch, trusted.active, self.account.keys)
        ]
        data = {
            "userId": person["userId"], "role": role, "operation": operation.to_json(), "grants": sealed,
        }  # fmt: skip
        await self.account.api.call("POST", f"/vaults/{self.id}/members", data)
        await self.pull()
        return trusted.root

    async def renew(self, remove: str | None = None) -> None:
        """A new key for everybody who stays. Old files stay readable for those who could read them:
        nobody can make a person forget."""
        await self.pull()
        epoch, secret = self.epoch + 1, new_secret()
        payload = {"type": "remove", "user": remove} if remove else {"type": "epoch"}
        operation = self.reader.seal(payload, self.account.keys, VaultKeys(secret, self.id, epoch))
        targets: Iterable[DeviceRecord] = (
            d for d in self.reader.readers(self.devices.values()) if d.user_id != remove
        )
        sealed = [grant_json(g) for g in grants(secret, self.id, epoch, targets, self.account.keys)]
        data = {
            "epoch": epoch, "remove": remove, "operation": operation.to_json(), "grants": sealed,
        }  # fmt: skip
        await self.account.api.call("POST", f"/vaults/{self.id}/epoch", data)
        await self.pull()
