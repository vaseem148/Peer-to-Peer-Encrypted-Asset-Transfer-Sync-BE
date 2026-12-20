"""Shared folders: through the API with the real client, and against a server that cheats."""

import json
import uuid
from dataclasses import replace
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlalchemy import select, text, update

from app.core.db import Database
from app.modules.vaults.models import Vault as VaultRow
from app.modules.vaults.models import VaultChunk, VaultOperation
from qanat.client import Refused, Vault
from qanat.encoding import b64, unb64
from qanat.files import Files, Version, clean_path, next_clock, version_of
from qanat.keys import DeviceKeys, DeviceRecord, approval_message
from qanat.oplog import LogAlarm, LogReader, Operation, add_member
from qanat.vaults import DamagedChunk, VaultKeys, grant, new_secret

from .factories import Person, make_person


async def shared(client: httpx.AsyncClient) -> tuple[Person, Person, Vault, Vault]:
    """Layla owns a folder, Omar is in it."""
    layla, omar = await make_person(client), await make_person(client, "Omar Nasser")
    hers = await layla.account.create_vault("Harbour Tower")
    await hers.invite(omar.email)
    return layla, omar, hers, (await omar.account.vaults())[0]


async def test_two_people_share_a_folder_and_the_server_learns_nothing(
    db: Database, client: httpx.AsyncClient
) -> None:
    secret = "the facade costs 2,310,000"
    layla, _, hers, his = await shared(client)
    await hers.put("Contracts/Facade offer.md", secret.encode() * 4000)
    await his.pull()
    entry = his.entry("Contracts/Facade offer.md")
    assert his.name == "Harbour Tower" and entry
    assert await his.read(entry.version) == secret.encode() * 4000
    await his.rename(entry.path, "Contracts/Offer B.md")
    await hers.pull()
    assert [e.path for e in hers.entries()] == ["Contracts/Offer B.md"]
    await hers.delete("Contracts/Offer B.md")
    await his.pull()
    assert his.entries() == []

    raw = await layla.account.api.call("GET", f"/vaults/{hers.id}/raw")
    assert raw["operations"][0]["seq"] == hers.reader.length == 6
    everything = json.dumps(raw)
    async with db.session() as session:
        for table in ("vaults", "vault_operations", "vault_chunks", "vault_grants"):
            rows = await session.execute(text(f"SELECT t::text FROM {table} t"))
            everything += "".join(str(row[0]) for row in rows)
    for word in ("Harbour", "Facade", "Offer B", secret):
        assert word not in everything and word.encode().hex() not in everything


async def test_a_second_version_stores_only_what_is_new(client: httpx.AsyncClient) -> None:
    person = await make_person(client)
    folder = await person.account.create_vault("Survey")
    data = b"".join(f"{n:08d};{n * 7919 % 10007}\n".encode() for n in range(60_000))
    await folder.put("scan.csv", data)
    first = folder.entry("scan.csv")
    await folder.put("scan.csv", data[:400_000] + b"one more line\n" + data[400_000:])
    second = folder.entry("scan.csv")
    assert first and second and len(first.version.chunks) > 8
    old = {name for _, name, _ in first.version.chunks}
    assert len([1 for _, name, _ in second.version.chunks if name not in old]) <= 2
    assert await folder.read(first.version) == data  # the old version is still there
    detail = await person.account.api.call("GET", f"/vaults/{folder.id}")
    assert detail["storedBytes"] < len(data) * 1.4


async def test_changes_at_the_same_time_are_both_kept(client: httpx.AsyncClient) -> None:
    _, _, hers, his = await shared(client)
    await hers.put("budget.csv", b"facade,100")
    await his.pull()
    await hers.put("budget.csv", b"facade,120")
    await his.put("budget.csv", b"facade,100\ncrane,40")
    await hers.pull()
    mine, theirs = hers.entry("budget.csv"), his.entry("budget.csv")
    assert mine and theirs and mine.version == theirs.version and mine.copies == theirs.copies
    both = {await hers.read(v) for v in (mine.version, *mine.copies)}
    assert both == {b"facade,120", b"facade,100\ncrane,40"}
    await hers.settle(mine.copies[0], mine.version)
    await his.pull()
    settled = his.entry("budget.csv")
    assert settled and not settled.copies and settled.version.root == mine.copies[0].root


async def test_only_members_get_in_and_only_owners_decide(
    db: Database, client: httpx.AsyncClient
) -> None:
    layla, omar, hers, his = await shared(client)
    stranger = await make_person(client, "Somebody Else")
    api = stranger.account.api
    chunk = b64(bytes(32))
    await hers.put("a.txt", b"hello")
    for method, path, body in (
        ("GET", "", None),
        ("DELETE", "", None),
        ("GET", "/operations", None),
        ("POST", "/operations", {"operations": [_junk(stranger)]}),
        ("GET", "/raw", None),
        ("POST", "/chunks/missing", {"ids": [chunk]}),
        ("GET", f"/chunks/{chunk}", None),
        ("POST", "/grants", {"grants": [_junk_grant(stranger)]}),
        ("POST", "/epoch", _epoch(stranger)),
    ):
        with pytest.raises(Refused) as refused:
            await api.call(method, f"/vaults/{hers.id}{path}", body)
        assert refused.value.status == 404, (method, path)
    put = await client.put(
        f"/api/vaults/{hers.id}/chunks/{chunk}", content=b"x" * 40, headers=stranger.headers
    )
    assert put.status_code == 404
    for attempt in (
        his.invite(stranger.email),
        his.renew(remove=layla.account.user_id),
        omar.account.api.call("DELETE", f"/vaults/{hers.id}"),
    ):
        with pytest.raises(Refused) as forbidden:
            await attempt
        assert forbidden.value.code == "FORBIDDEN"
    with pytest.raises(Refused) as itself:
        await hers.renew(remove=layla.account.user_id)
    assert itself.value.code == "LAST_OWNER"
    await layla.account.api.call("DELETE", f"/vaults/{hers.id}")
    assert await omar.account.vaults() == []
    async with db.session() as session:
        assert (await session.scalars(select(VaultChunk))).all() == []


def _junk(person: Person) -> dict[str, Any]:
    return {
        "device": person.account.keys.id, "epoch": 1, "counter": 1, "prev": b64(bytes(32)), "at": 0,
        "head": b64(bytes(32)), "ct": "AAAA", "signature": b64(bytes(64)),
    }  # fmt: skip


def _junk_grant(person: Person) -> dict[str, Any]:
    me = person.account.keys
    return {
        "epoch": 1, "device": me.id, "enc": b64(me.agree_key), "ct": b64(bytes(48)), "by": me.id,
        "signature": b64(bytes(64)),
    }  # fmt: skip


def _epoch(person: Person) -> dict[str, Any]:
    return {"epoch": 2, "operation": _junk(person), "grants": [_junk_grant(person)]}


async def test_whoever_is_taken_out_cannot_read_what_comes_later(client: httpx.AsyncClient) -> None:
    layla, omar, hers, his = await shared(client)
    await hers.put("before.txt", b"he has read this")
    await his.pull()
    await hers.renew(remove=omar.account.user_id)
    await hers.put("after.txt", b"he will not read this")
    assert hers.epoch == 2 and [m.name for m in hers.reader.members.values()] == ["Layla Haddad"]
    with pytest.raises(Refused) as gone:
        await his.pull()
    assert gone.value.status == 404
    # Even with a copy of the sealed log, taken from somewhere else, he has no key for it.
    rows = await layla.account.api.call("GET", f"/vaults/{hers.id}/operations")
    for row in rows[his.reader.length :]:
        his.reader.read(row["seq"], Operation.from_json(hers.id, row), his.keys, his.devices)
    assert his.entry("after.txt") is None and len(his.reader.ignored) == 2
    assert await hers.invite(omar.email)  # he can come back, with all keys
    back = (await omar.account.vaults())[0]
    assert {e.path for e in back.entries()} == {"before.txt", "after.txt"}


async def test_the_server_keeps_the_log_clean(client: httpx.AsyncClient) -> None:
    layla, omar, hers, his = await shared(client)
    api, url = layla.account.api, f"/vaults/{hers.id}/operations"
    good = hers.reader.seal({"type": "epoch"}, layla.account.keys, hers.writing)

    async def offer(op: Operation) -> str:
        with pytest.raises(Refused) as refused:
            await api.call("POST", url, {"operations": [op.to_json()]})
        return refused.value.code

    resign = layla.account.keys.sign
    other_head = replace(good, head=bytes(32))
    later = replace(good, at=good.at + 5)
    skipped = replace(good, counter=good.counter + 1)
    assert await offer(replace(good, ct=good.ct + b"x")) == "BAD_SIGNATURE"
    assert await offer(replace(other_head, signature=resign(other_head.message()))) == "FORK"
    assert await offer(replace(later, signature=resign(later.message()))) == "FORK"
    assert await offer(replace(skipped, signature=resign(skipped.message()))) == "CHAIN"
    new = VaultKeys(new_secret(), hers.id, 2)
    assert await offer(hers.reader.seal({"type": "epoch"}, layla.account.keys, new)) == "OLD_EPOCH"
    his_op = his.reader.seal({"type": "epoch"}, omar.account.keys, his.writing)
    assert await offer(his_op) == "NOT_FOUND"  # somebody else's device
    await api.call("POST", url, {"operations": [good.to_json()]})
    assert await offer(good) == "CHAIN"  # the same one again


async def test_keys_are_only_taken_from_the_right_hands(client: httpx.AsyncClient) -> None:
    layla, omar, hers, _ = await shared(client)
    stranger = await make_person(client, "Somebody Else")
    api, url = layla.account.api, f"/vaults/{hers.id}/grants"
    devices = {p: (await p.account.devices())[0] for p in (layla, omar, stranger)}
    secret = hers.secrets[1]

    async def offer(target: DeviceRecord, epoch: int, by: DeviceKeys, **change: Any) -> str:
        sealed = replace(grant(secret, hers.id, epoch, target, by), **change)
        row = {
            "epoch": sealed.epoch, "device": sealed.device, "enc": b64(sealed.enc),
            "ct": b64(sealed.ct), "by": sealed.by, "signature": b64(sealed.signature),
        }  # fmt: skip
        with pytest.raises(Refused) as refused:
            await api.call("POST", url, {"grants": [row]})
        return refused.value.code

    mine = layla.account.keys
    assert await offer(devices[stranger], 1, mine) == "FORBIDDEN"
    assert await offer(devices[omar], 2, mine) == "OLD_EPOCH"
    assert await offer(devices[omar], 1, omar.account.keys) == "NOT_FOUND"
    assert await offer(devices[omar], 1, mine, ct=bytes(48)) == "BAD_SIGNATURE"


async def test_the_quota_counts_uploads_that_come_together(
    app: FastAPI, db: Database, client: httpx.AsyncClient
) -> None:
    import asyncio

    person = await make_person(client)
    folder = await person.account.create_vault("Small")
    async with db.session() as session, session.begin():
        await session.execute(update(VaultRow).values(quota_bytes=10_000))

    async def upload(number: int) -> int:
        answer = await client.put(
            f"/api/vaults/{folder.id}/chunks/{b64(bytes([number]) * 32)}",
            content=bytes([number]) * 3000,
            headers=person.headers,
        )
        return answer.status_code

    answers = await asyncio.gather(*(upload(number) for number in range(8)))
    assert sorted(answers) == [200] * 3 + [413] * 5
    detail = await person.account.api.call("GET", f"/vaults/{folder.id}")
    assert detail["storedBytes"] == 9000
    url = f"/api/vaults/{folder.id}/chunks"
    for name, body, status in (
        ("x", b"1" * 50, 422),
        (b64(bytes(32))[:-1] + "B", b"1" * 50, 422),  # loose bits
        (b64(b"\x63" * 32), b"short", 422),
        (b64(b"\x63" * 32), b"1" * 300_000, 413),
    ):
        answer = await client.put(f"{url}/{name}", content=body, headers=person.headers)
        assert answer.status_code == status


async def test_writers_at_the_same_time_all_get_a_place(client: httpx.AsyncClient) -> None:
    import asyncio

    _, _, hers, his = await shared(client)
    await asyncio.gather(
        *(v.put(f"{who}.txt", who.encode()) for v, who in ((hers, "layla"), (his, "omar")))
    )
    await hers.pull()
    await his.pull()
    assert (
        [e.path for e in hers.entries()]
        == [e.path for e in his.entries()]
        == ["layla.txt", "omar.txt"]
    )


# ------------------------------------------------------------------ a server that cheats


async def test_a_changed_chunk_does_not_open(db: Database, client: httpx.AsyncClient) -> None:
    person = await make_person(client)
    folder = await person.account.create_vault("Plans")
    await folder.put("a.txt", b"hello")
    async with db.session() as session, session.begin():
        await session.execute(
            text("UPDATE vault_chunks SET body = set_byte(body, 3, (get_byte(body, 3) + 1) % 256)")
        )
    again = (await person.account.vaults())[0]
    entry = again.entry("a.txt")
    assert entry
    with pytest.raises(DamagedChunk):
        await again.read(entry.version)


@pytest.mark.parametrize(
    ("sql", "code"),
    [
        ("DELETE FROM vault_operations WHERE seq = 3", "gap"),
        (
            "UPDATE vault_operations SET ct = set_byte(ct, 20, 0) || '\\x01' WHERE seq = 3",
            "signature",
        ),
        ("UPDATE vault_operations SET seq = 50 - seq WHERE seq > 2", "gap"),
    ],
)
async def test_a_log_that_was_touched_is_noticed(
    db: Database, client: httpx.AsyncClient, sql: str, code: str
) -> None:
    person = await make_person(client)
    folder = await person.account.create_vault("Plans")
    for name in ("a.txt", "b.txt", "c.txt"):
        await folder.put(name, name.encode())
    async with db.session() as session, session.begin():
        await session.execute(text(sql))
    with pytest.raises(LogAlarm) as alarm:
        await person.account.vaults()
    assert alarm.value.code == code


async def test_a_key_from_the_server_is_not_used(client: httpx.AsyncClient, db: Database) -> None:
    """The server makes a device of its own, puts it in the list of the owner and hands out a new
    secret that it knows. Everything that is written from now on would be open to it."""
    person = await make_person(client)
    folder = await person.account.create_vault("Plans")
    spy, secret = DeviceKeys.generate(), new_secret()
    user = person.account.user_id
    mine = (await person.account.devices())[0]
    sealed = grant(secret, folder.id, 2, mine, spy)
    detail = await person.account.api.call("GET", f"/vaults/{folder.id}")
    detail["epoch"] = 2
    detail["devices"].append(
        {
            **detail["devices"][0], "id": spy.id, "signKey": b64(spy.sign_key),
            "agreeKey": b64(spy.agree_key), "approvedBy": spy.id, "userId": user,
            "approval": b64(spy.sign(approval_message(user, spy.id, spy.id))),
        }
    )  # fmt: skip
    detail["grants"].append(
        {
            "epoch": 2, "device": mine.id, "enc": b64(sealed.enc), "ct": b64(sealed.ct), "by": spy.id,
            "signature": b64(sealed.signature),
        }
    )  # fmt: skip
    folder._take(detail)
    with pytest.raises(LogAlarm) as alarm:
        folder._check_giver()
    assert alarm.value.code == "stranger"


def _device(user: str) -> tuple[DeviceKeys, DeviceRecord]:
    keys = DeviceKeys.generate()
    approval = keys.sign(approval_message(user, keys.id, keys.id))
    record = DeviceRecord(keys.id, user, user, keys.sign_key, keys.agree_key, keys.id, approval)
    return keys, record


def test_two_histories_are_found_by_the_next_operation() -> None:
    """The server shows Omar a log without Layla's last change. As soon as one of them writes, the
    other one sees that the histories do not fit."""
    (layla, one), (omar, two) = _device("layla"), _device("omar")
    devices = {one.id: one, two.id: two}
    keys = {1: VaultKeys(new_secret(), "v", 1)}
    hers, his = LogReader("v"), LogReader("v")

    def write(author: LogReader, by: DeviceKeys, payload: dict[str, Any]) -> Operation:
        return author.seal(payload, by, keys[1])

    for payload in (
        add_member("layla", one.id, "owner", "Layla"),
        add_member("omar", two.id, "editor", "Omar"),
    ):
        op = write(hers, layla, payload)
        seq = hers.length + 1
        hers.read(seq, op, keys, devices)
        his.read(seq, op, keys, devices)
    hidden = write(hers, layla, {"type": "name", "name": "New name"})
    hers.read(3, hidden, keys, devices)
    answer = write(his, omar, {"type": "epoch"})  # he has read two operations, as number 3
    his.read(3, answer, keys, devices)
    hers.read(4, answer, keys, devices)  # for her it is number 4: an honest delay looks like this
    after = write(his, omar, {"type": "epoch"})
    with pytest.raises(LogAlarm) as alarm:
        hers.read(5, after, keys, devices)  # now he says that number 3 was his own
    assert alarm.value.code == "fork"


def test_the_first_operation_has_to_come_from_the_founder() -> None:
    (layla, one), (_, two) = _device("layla"), _device("omar")
    devices = {one.id: one, two.id: two}
    keys = {1: VaultKeys(new_secret(), "v", 1)}
    for payload in (
        {"type": "epoch"},
        add_member("omar", two.id, "owner", "Omar"),
        add_member("layla", one.id, "editor", "Layla"),
    ):
        reader = LogReader("v")
        op = reader.seal(payload, layla, keys[1])
        with pytest.raises(LogAlarm) as alarm:
            reader.read(1, op, keys, devices)
        assert alarm.value.code == "stranger"


def test_nonsense_from_a_member_is_skipped_not_believed() -> None:
    (layla, one), (omar, two) = _device("layla"), _device("omar")
    devices = {one.id: one, two.id: two}
    keys = {1: VaultKeys(new_secret(), "v", 1)}
    reader = LogReader("v")

    def add(by: DeviceKeys, payload: dict[str, Any]) -> None:
        reader.read(reader.length + 1, reader.seal(payload, by, keys[1]), keys, devices)

    add(layla, add_member("layla", one.id, "owner", "Layla"))
    add(layla, add_member("omar", two.id, "editor", "Omar"))
    add(omar, {"type": "name", "name": "Mine now"})
    add(omar, {"type": "remove", "user": "layla"})
    add(omar, {"type": "put", "file": "f", "path": "../../etc/passwd", "clock": {omar.id: 1}})
    add(omar, {"type": "put", "file": "f", "path": "a.txt", "clock": {layla.id: 9}})
    add(layla, {"type": "something new"})
    assert reader.ignored == [3, 4, 5, 6, 7] and len(reader.members) == 2 and reader.name == ""


@pytest.mark.parametrize("path", ["", "..", "a/../../b", "/", "a\x00b", "x" * 500])
def test_paths_stay_in_the_folder(path: str) -> None:
    with pytest.raises(ValueError, match="path"):
        clean_path(path)


def test_paths_are_written_one_way() -> None:
    assert clean_path("\\Plans\\.\\level 12.pdf") == clean_path("/Plans//level 12.pdf")
    assert clean_path("/Plans//level 12.pdf") == "Plans/level 12.pdf"


DEVICES = ("a", "b", "c")


@settings(max_examples=150, deadline=None)
@given(st.data())
def test_all_devices_end_up_with_the_same_folder(data: st.DataObject) -> None:
    """Three devices write and sync in any order. When everybody has everything, the folders are
    equal, and no version that nobody had seen was lost."""
    replicas = {device: Files() for device in DEVICES}
    seen: dict[str, set[str]] = {device: set() for device in DEVICES}
    written: list[Version] = []
    for step in range(data.draw(st.integers(1, 14))):
        device = data.draw(st.sampled_from(DEVICES))
        exchange = data.draw(st.booleans())
        if written and exchange:
            version = data.draw(st.sampled_from(written))
            if version.hash not in seen[device]:
                replicas[device].apply(version)
                seen[device].add(version.hash)
            continue
        file = data.draw(st.sampled_from(("one", "two")))
        known = replicas[device].current.get(file, [])
        payload = {
            "type": data.draw(st.sampled_from(("put", "put", "delete"))),
            "file": file,
            "path": data.draw(st.sampled_from(("a.txt", "A.txt", "b.txt"))),
            "clock": next_clock(known, device),
            "root": f"content {step}",
        }
        version = version_of(payload, hash_=f"{step:04d}{device}", device=device, seq=step)
        written.append(version)
        replicas[device].apply(version)
        seen[device].add(version.hash)
    for device, files in replicas.items():
        unseen = [v for v in written if v.hash not in seen[device]]
        order: list[Version] = data.draw(st.permutations(unseen))
        for version in order:
            files.apply(version)
    views = [files.view() for files in replicas.values()]
    assert views[0] == views[1] == views[2]
    assert len({e.path.casefold() for e in views[0]}) == len(views[0])
    for version in written:
        newer = [v for v in written if v.file == version.file and v is not version]
        covered = any(all(v.clock.get(d, 0) >= n for d, n in version.clock.items()) for v in newer)
        current = replicas["a"].current[version.file]
        assert covered or version in current


async def test_a_device_chooses_the_id_once(client: httpx.AsyncClient) -> None:
    person = await make_person(client)
    folder = await person.account.create_vault("One")
    rows = await person.account.api.call("GET", f"/vaults/{folder.id}/operations")
    for row in rows:
        row.pop("seq")
    detail = await person.account.api.call("GET", f"/vaults/{folder.id}")
    data = {"id": folder.id, "operations": rows, "grants": detail["grants"]}
    with pytest.raises(Refused) as exists:
        await person.account.api.call("POST", "/vaults", data)
    assert exists.value.code == "VAULT_EXISTS"
    with pytest.raises(Refused) as other:  # signed for another folder
        await person.account.api.call("POST", "/vaults", {**data, "id": str(uuid.uuid4())})
    assert other.value.status in (409, 422)
    assert unb64(rows[0]["prev"]) == bytes(32)


async def test_the_operations_of_the_server_are_numbered_without_holes(
    db: Database, client: httpx.AsyncClient
) -> None:
    _, _, hers, _ = await shared(client)
    async with db.session() as session:
        numbers = list(
            await session.scalars(select(VaultOperation.seq).order_by(VaultOperation.seq))
        )
    assert numbers == [1, 2, 3] == list(range(1, hers.reader.length + 1))
