"""Sessions, devices that let each other in, and the public log of their keys."""

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select, text, update

from app.core.config import Settings
from app.core.db import Database
from app.modules.auth.models import RefreshToken
from app.modules.keylog.models import KeyLogEntry
from app.modules.keylog.service import head_message, leaf_of
from qanat.client import Account, Refused, record_from
from qanat.encoding import b64, pack, unb64
from qanat.keys import DeviceKeys, approval_message, revocation_message, trusted_devices, verify
from qanat.merkle import verify_consistency, verify_inclusion

from .factories import PASSWORD, make_person

NEW = {"email": "layla@example.com", "password": PASSWORD, "name": "Layla Haddad"}


async def test_register_login_refresh_rotation_and_logout(client: httpx.AsyncClient) -> None:
    registered = await client.post("/api/auth/register", json=NEW)
    assert registered.status_code == 201, registered.text
    assert "qn_refresh" in registered.cookies and "refresh" not in registered.text.lower()
    headers = {"Authorization": f"Bearer {registered.json()['accessToken']}"}
    me = (await client.get("/api/auth/me", headers=headers)).json()
    assert me["name"] == "Layla Haddad" and me["isDemo"] is False
    assert (await client.post("/api/auth/register", json=NEW)).status_code == 409

    for password, email in (("wrong-password1", NEW["email"]), (PASSWORD, "nobody@example.com")):
        bad = await client.post("/api/auth/login", json={"email": email, "password": password})
        assert bad.status_code == 401  # the same answer for both
        assert bad.json()["error"]["code"] == "INVALID_CREDENTIALS"

    old = client.cookies["qn_refresh"]
    refreshed = await client.post("/api/auth/refresh")
    assert refreshed.status_code == 200 and client.cookies["qn_refresh"] != old
    assert (await client.post("/api/auth/logout")).status_code == 200
    signed_out = await client.post("/api/auth/refresh")
    assert signed_out.status_code == 204 and signed_out.content == b""
    client.cookies.set("qn_refresh", old, path="/api/auth")  # revoked by the logout
    assert (await client.post("/api/auth/refresh")).status_code == 401


async def test_a_lost_refresh_answer_keeps_the_session_and_a_stolen_token_ends_it(
    db: Database, client: httpx.AsyncClient
) -> None:
    """A page that is reloaded while it loads never stores the new cookie and sends the old one."""

    async def refresh(token: str) -> httpx.Response:
        client.cookies.clear()
        client.cookies.set("qn_refresh", token, path="/api/auth")
        return await client.post("/api/auth/refresh")

    old = (await client.post("/api/auth/register", json=NEW)).cookies["qn_refresh"]
    lost, kept = await refresh(old), await refresh(old)
    assert lost.status_code == kept.status_code == 200
    newest = await refresh(kept.cookies["qn_refresh"])
    async with db.session() as session, session.begin():
        await session.execute(
            update(RefreshToken)
            .where(RefreshToken.rotated_at.is_not(None))
            .values(rotated_at=datetime.now(UTC) - timedelta(minutes=5))
        )
    replayed = await refresh(old)
    assert replayed.json()["error"]["code"] == "REFRESH_REUSED"
    assert (await refresh(newest.cookies["qn_refresh"])).status_code == 401


async def test_the_second_device_waits_for_the_first(client: httpx.AsyncClient) -> None:
    person = await make_person(client)
    folder = await person.account.create_vault("Plans")
    await folder.put("a.txt", b"from the first device")
    other = await person.second_device(let_in=False)
    assert [vault.locked for vault in await other.vaults()] == [True]
    with pytest.raises(Refused, match="not approved"):
        await other.api.call("POST", f"/vaults/{folder.id}/operations", _any_operation(other))
    with pytest.raises(Refused) as itself:
        await other.enter("Tablet", by=other.keys)
    assert itself.value.code == "FORBIDDEN"

    await person.account.approve(other.keys.id)
    opened = (await other.vaults())[0]
    entry = opened.entry("a.txt")
    assert entry and await opened.read(entry.version) == b"from the first device"


def _any_operation(account: Account) -> dict[str, Any]:
    empty, signature = b64(bytes(32)), b64(bytes(64))
    operation = {
        "device": account.keys.id, "epoch": 1, "counter": 1, "prev": empty, "at": 0, "head": empty,
        "ct": "", "signature": signature,
    }  # fmt: skip
    return {"operations": [operation]}


async def test_an_approval_has_to_be_signed_by_a_device_that_is_in(
    client: httpx.AsyncClient,
) -> None:
    person, stranger = await make_person(client), await make_person(client, "Somebody Else")
    other = await person.second_device(let_in=False)
    user, new = person.account.user_id, other.keys.id
    mine, theirs = person.account.keys, stranger.account.keys
    url = f"/devices/{new}/approve"
    for by, signature, code in (
        (mine.id, mine.sign(approval_message(user, mine.id, mine.id)), "BAD_SIGNATURE"),
        (mine.id, theirs.sign(approval_message(user, new, mine.id)), "BAD_SIGNATURE"),
        (theirs.id, theirs.sign(approval_message(user, new, theirs.id)), "NOT_FOUND"),
    ):
        with pytest.raises(Refused) as refused:
            await person.account.api.call("POST", url, {"by": by, "signature": b64(signature)})
        assert refused.value.code == code
    await person.account.approve(new)
    with pytest.raises(Refused) as twice:
        await person.account.approve(new)
    assert twice.value.code == "NOT_PENDING"


async def test_a_revoked_device_is_out_and_everybody_can_check_it(
    client: httpx.AsyncClient,
) -> None:
    person = await make_person(client)
    with pytest.raises(Refused) as last:
        await person.account.revoke(person.account.keys.id)
    assert last.value.code == "LAST_DEVICE"
    other = await person.second_device()
    folder = await person.account.create_vault("Plans")
    seen = (await other.vaults())[0]
    await person.account.revoke(other.keys.id)
    trusted = trusted_devices(await person.account.devices())
    assert [d.name for d in trusted.active] == ["Laptop"] and other.keys.id in trusted.devices
    with pytest.raises(Refused, match="not approved"):
        await seen.put("late.txt", b"too late")

    await folder.renew()
    await folder.put("new.txt", b"only for those who are left")
    assert folder.epoch == 2
    again = (await other.vaults())[0]
    assert set(again.secrets) == {1} and again.entry("new.txt") is None  # no key, no name


async def test_pending_devices_can_be_taken_back_and_keys_belong_to_one_account(
    client: httpx.AsyncClient,
) -> None:
    person, stranger = await make_person(client), await make_person(client, "Somebody Else")
    other = await person.second_device(let_in=False)
    with pytest.raises(Refused) as foreign:
        await stranger.account.api.call("DELETE", f"/devices/{other.keys.id}")
    assert foreign.value.code == "NOT_FOUND"
    await person.account.api.call("DELETE", f"/devices/{other.keys.id}")
    with pytest.raises(Refused) as active:
        await person.account.api.call("DELETE", f"/devices/{person.account.keys.id}")
    assert active.value.code == "NOT_PENDING"
    stranger.account.keys = person.account.keys
    with pytest.raises(Refused) as taken:
        await stranger.account.enter("Copy")
    assert taken.value.code == "DEVICE_TAKEN"


async def test_people_are_found_with_devices_whose_chain_is_right(
    client: httpx.AsyncClient,
) -> None:
    layla, omar = await make_person(client), await make_person(client, "Omar Nasser")
    tablet = await omar.second_device()
    found = await layla.account.api.call("GET", "/people", params={"email": omar.email.upper()})
    trusted = trusted_devices(record_from(d) for d in found["devices"])
    assert trusted.root == omar.account.keys.id
    assert {d.id for d in trusted.active} == {omar.account.keys.id, tablet.keys.id}
    with pytest.raises(Refused) as nobody:
        await layla.account.api.call("GET", "/people", params={"email": "nobody@example.com"})
    assert nobody.value.code == "USER_NOT_FOUND"


# ------------------------------------------------------------------ the key log


async def test_every_head_of_the_key_log_can_be_checked_by_strangers(
    db: Database, client: httpx.AsyncClient
) -> None:
    heads = []
    for number in range(5):
        person = await make_person(client, f"Person {number}")
        heads.append((await client.get("/api/log/head")).json())
    other = await person.second_device()
    await person.account.revoke(other.keys.id)
    last = (await client.get("/api/log/head")).json()
    heads.append(last)
    assert last["size"] == 7

    message = head_message(last["size"], unb64(last["root"]), last["at"])
    assert verify(unb64(last["key"]), message, unb64(last["signature"]))
    for before in heads:
        params = {"first": before["size"], "second": last["size"]}
        proof = (await client.get("/api/log/consistency", params=params)).json()["proof"]
        first, second = unb64(before["root"]), unb64(last["root"])
        steps = [unb64(step) for step in proof]
        assert verify_consistency(before["size"], last["size"], first, second, steps)

    rows = (await client.get("/api/log/entries")).json()
    assert [row["kind"] for row in rows] == ["approve"] * 6 + ["revoke"]
    for row in rows:
        params = {"index": row["index"], "size": last["size"]}
        proof = (await client.get("/api/log/inclusion", params=params)).json()["proof"]
        leaf = _leaf(row)
        steps = [unb64(step) for step in proof]
        assert verify_inclusion(leaf, row["index"], last["size"], steps, unb64(last["root"]))
    async with db.session() as session:
        entry = await session.get_one(KeyLogEntry, 3)
        assert leaf_of(entry) == _leaf(rows[3])
    account = hashlib.sha256(pack("qanat account v1", person.account.user_id)).hexdigest()
    mine = (await client.get("/api/log/entries", params={"account": account})).json()
    assert [row["kind"] for row in mine] == ["approve", "approve", "revoke"]
    assert mine[2]["device"] == other.keys.id


def _leaf(row: dict[str, Any]) -> bytes:
    """Built from the public answer alone, as a stranger would."""
    return pack(
        "qanat key log v1", row["kind"], row["account"], row["device"], unb64(row["signKey"]),
        unb64(row["agreeKey"]), row["by"], unb64(row["signature"]), row["at"],
    )  # fmt: skip


async def test_a_key_that_is_changed_in_the_database_is_found_out(
    db: Database, client: httpx.AsyncClient
) -> None:
    """Somebody with full access to the server swaps a key. The log does not agree any more."""
    for number in range(3):
        await make_person(client, f"Person {number}")
    size = (await client.get("/api/log/head")).json()["size"]
    async with db.session() as session, session.begin():
        own = DeviceKeys.generate()
        await session.execute(
            text('UPDATE key_log SET agree_key = :key WHERE "index" = 1'), {"key": own.agree_key}
        )
    head = (await client.get("/api/log/head")).json()
    row = (await client.get("/api/log/entries", params={"start": 1, "limit": 1})).json()[0]
    proof = await client.get("/api/log/inclusion", params={"index": 1, "size": size})
    steps = [unb64(step) for step in proof.json()["proof"]]
    assert not verify_inclusion(_leaf(row), 1, size, steps, unb64(head["root"]))


async def test_the_log_refuses_questions_that_make_no_sense(client: httpx.AsyncClient) -> None:
    await make_person(client)
    for path, params, status in (
        ("consistency", {"first": 0, "second": 1}, 422),
        ("consistency", {"first": 1, "second": 9}, 409),
        ("inclusion", {"index": 1, "size": 1}, 404),
        ("inclusion", {"index": -1, "size": 1}, 422),
        ("entries", {"account": "layla"}, 422),
    ):
        assert (await client.get(f"/api/log/{path}", params=params)).status_code == status
    empty = await client.get("/api/log/entries", params={"start": 50})
    assert empty.json() == []


# ------------------------------------------------------------------ settings, health


def test_production_refuses_weak_settings() -> None:
    good = {"env": "production", "jwt_secret": "a" * 40, "log_secret": "b" * 40}
    database = "postgresql://u:p@db/qanat"
    Settings(**good, database_url=database, _env_file=None)  # type: ignore[arg-type]
    for change in ({"jwt_secret": "short"}, {"log_secret": "short"}):
        with pytest.raises(ValueError, match="32"):
            Settings(**{**good, **change}, database_url=database, _env_file=None)  # type: ignore[arg-type]


def test_a_turn_server_is_offered_with_its_password() -> None:
    settings = Settings(turn_url="turn:turn.example:3478", turn_username="u", turn_password="p")
    assert settings.ice[-1] == {
        "urls": "turn:turn.example:3478",
        "username": "u",
        "credential": "p",
    }


async def test_health_metrics_and_errors(app: FastAPI, client: httpx.AsyncClient) -> None:
    health = (await client.get("/api/health")).json()
    assert health["status"] == "ok" and health["migration"] == "0001"
    assert health["realtime"] == "listening"
    assert "qanat_http_requests_total" in (await client.get("/metrics")).text
    missing = await client.get("/api/nothing")
    assert missing.status_code == 404 and missing.json()["error"]["code"] == "NOT_FOUND"
    assert (await client.get("/api/vaults")).status_code == 401
    assert (
        await client.get("/api/vaults", headers={"Authorization": "Bearer x"})
    ).status_code == 401


async def test_signing_a_revocation_for_another_device_does_not_work(
    db: Database, client: httpx.AsyncClient
) -> None:
    person = await make_person(client)
    other = await person.second_device()
    wrong = person.account.keys.sign(
        revocation_message(person.account.user_id, person.account.keys.id, person.account.keys.id)
    )
    data = {"by": person.account.keys.id, "signature": b64(wrong)}
    with pytest.raises(Refused) as refused:
        await person.account.api.call("POST", f"/devices/{other.keys.id}/revoke", data)
    assert refused.value.code == "BAD_SIGNATURE"
    async with db.session() as session:
        kinds = list(await session.scalars(select(KeyLogEntry.kind)))
    assert kinds == ["approve", "approve"]
