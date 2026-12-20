"""`python -m qanat`: send, receive and sync from a terminal."""

import argparse
import asyncio
import getpass
import json
import mimetypes
import os
import sys
from pathlib import Path

import httpx

from qanat.client import Account, Refused, Vault
from qanat.keys import DeviceKeys
from qanat.oplog import LogAlarm
from qanat.spake2 import WrongCode
from qanat.sync import FolderSync
from qanat.transfer import Ended, File, receive, send

HOME = Path(os.environ.get("QANAT_HOME", Path.home() / ".qanat"))
SERVER = os.environ.get("QANAT_SERVER", "http://localhost:4010")


def bar(name: str, done: int, total: int) -> None:
    share = done / total if total else 1
    filled = round(share * 30)
    end = "\n" if done >= total else ""
    print(
        f"\r  {name[:30]:30} [{'=' * filled}{' ' * (30 - filled)}] {share:4.0%}",
        end=end,
        flush=True,
    )


def read_file(path: Path) -> File:
    kind = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
    return File(path.name, path.read_bytes(), kind)


def files_in(folder: Path) -> list[bytes]:
    folder.mkdir(parents=True, exist_ok=True)
    return [path.read_bytes() for path in folder.iterdir() if path.is_file()]


async def do_send(args: argparse.Namespace) -> None:
    files = [read_file(Path(name)) for name in args.files]

    def show(code: str) -> None:
        print(f"Code: {code}\nOn the other device: python -m qanat receive {code}")

    await send(args.server, files, show, bar, patience=600)
    print("Sent.")


async def do_receive(args: argparse.Namespace) -> None:
    folder = Path(args.folder)
    there = files_in(folder)

    def save(file: File) -> None:
        target = folder / file.name
        number = 2
        while target.exists():
            stem, ending = Path(file.name).stem, Path(file.name).suffix
            target = folder / f"{stem} ({number}){ending}"
            number += 1
        target.write_bytes(file.data)
        print(f"Saved {target}")

    async def again(left: int) -> str | None:
        words = await asyncio.to_thread(input, f"Wrong words, {left} tries left. Words: ")
        return "-".join(words.lower().replace("-", " ").split()[-3:]) or None

    await receive(args.server, args.code, save, again, bar, have=there if args.delta else [])


def device_keys(server: str, email: str) -> DeviceKeys:
    """The keys of this machine, made once and kept in the home folder."""
    file = HOME / "devices.json"
    stored = json.loads(file.read_text(encoding="utf-8")) if file.exists() else {}
    name = f"{server} {email}"
    if name not in stored:
        stored[name] = DeviceKeys.generate().to_json()
        HOME.mkdir(parents=True, exist_ok=True)
        file.touch(mode=0o600)
        file.write_text(json.dumps(stored), encoding="utf-8")
    return DeviceKeys.from_json(stored[name])


async def do_sync(args: argparse.Namespace) -> None:
    async with httpx.AsyncClient(base_url=args.server, timeout=60) as http:
        password = args.password or getpass.getpass("Password: ")
        keys = device_keys(args.server, args.email)
        account = await Account.sign_in(http, args.email, password, keys)
        phrase = DeviceKeys.from_phrase(args.phrase, account.user_id) if args.phrase else None
        if not await account.enter(args.name, by=phrase):
            print("Approve this device on another one, or start again with --phrase.")
            return
        vault = await pick(account, args.vault)
        print(f"Keeping {args.folder} and {vault.name!r} the same. Stop with Ctrl+C.")
        sync = FolderSync(Path(args.folder), vault)
        sync.folder.mkdir(parents=True, exist_ok=True)
        while True:
            report = await sync.once()
            for sign, paths in (("^", report.sent), ("v", report.written), ("x", report.removed)):
                for path in paths:
                    print(f"  {sign} {path}")
            if args.once:
                return
            await asyncio.sleep(3)


async def pick(account: Account, wanted: str | None) -> Vault:
    vaults = await account.vaults()
    for vault in vaults:
        if wanted is None or wanted in (vault.name, vault.id):
            return vault
    names = ", ".join(repr(vault.name) for vault in vaults)
    raise SystemExit(f"No such folder. There are: {names or 'none'}")


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="qanat", description=__doc__)
    top.add_argument("--server", default=SERVER, help="address of the API (default: %(default)s)")
    commands = top.add_subparsers(required=True)

    sending = commands.add_parser("send", help="send files with a code")
    sending.add_argument("files", nargs="+")
    sending.set_defaults(run=do_send)

    receiving = commands.add_parser("receive", help="receive files with a code")
    receiving.add_argument("code", help="like 4271-falcon-dune-amber")
    receiving.add_argument("folder", nargs="?", default=".")
    receiving.add_argument(
        "--delta",
        action="store_true",
        help="use chunks of the files that are in the folder already",
    )
    receiving.set_defaults(run=do_receive)

    syncing = commands.add_parser("sync", help="keep a folder in step with a shared one")
    syncing.add_argument("folder")
    syncing.add_argument("--email", required=True)
    syncing.add_argument("--password", help="asked for if it is missing")
    syncing.add_argument("--phrase", help="the recovery phrase, to let this machine in")
    syncing.add_argument("--vault", help="name or id of the shared folder (default: the first one)")
    syncing.add_argument("--name", default="Terminal", help="name of this device")
    syncing.add_argument("--once", action="store_true", help="sync once and stop")
    syncing.set_defaults(run=do_sync)
    return top


def main() -> None:
    args = parser().parse_args()
    try:
        asyncio.run(args.run(args))
    except KeyboardInterrupt:
        pass
    except (Ended, WrongCode, Refused, LogAlarm, httpx.HTTPError, OSError) as problem:
        sys.exit(f"{type(problem).__name__}: {problem}")
