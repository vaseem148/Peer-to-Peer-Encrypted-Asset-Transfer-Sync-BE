"""Writes values that the TypeScript code has to agree with.

`uv run python scripts/vectors.py ../qanat-web/src/lib/qanat/vectors.json`. The website has its own
implementation of every protocol in `qanat/`. Its tests read this file, so a difference between the
two is found before two devices cannot talk to each other.
"""

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.hazmat.primitives.asymmetric import ec

from qanat import hpke
from qanat.chunks import split
from qanat.codes import WORDS, parse_code
from qanat.encoding import b64, pack
from qanat.files import delete, put
from qanat.kdf import hkdf
from qanat.keys import DeviceKeys, DeviceRecord, approval_message, revocation_message, safety_number
from qanat.merkle import root_of, tree_of
from qanat.oplog import LogReader, add_member
from qanat.sealed import open_path, resume_secret
from qanat.spake2 import Spake2, password_scalar
from qanat.transfer import PURPOSE
from qanat.vaults import VaultKeys, grant


def noise(size: int, seed: int) -> bytes:
    """Cheap to repeat in another language: a linear congruential generator, one byte per step."""
    state, out = seed, bytearray()
    for _ in range(size):
        state = (state * 1103515245 + 12345) % 2**31
        out.append(state >> 16 & 255)
    return bytes(out)


def record_json(device: DeviceRecord) -> dict[str, Any]:
    def optional(value: bytes | None) -> str | None:
        return b64(value) if value else None

    return {
        "id": device.id, "userId": device.user_id, "name": device.name,
        "signKey": b64(device.sign_key), "agreeKey": b64(device.agree_key),
        "approvedBy": device.approved_by, "approval": optional(device.approval),
        "revokedBy": device.revoked_by, "revocation": optional(device.revocation),
    }  # fmt: skip


def device(number: int, user: str, name: str, by: DeviceKeys | None = None) -> tuple[Any, Any]:
    scalars = {"sign": b64(bytes([number]) * 32), "agree": b64(bytes([number + 100]) * 32)}
    keys = DeviceKeys.from_json(scalars)
    by = by or keys
    approval = by.sign(approval_message(user, keys.id, by.id))
    record = DeviceRecord(keys.id, user, name, keys.sign_key, keys.agree_key, by.id, approval)
    return keys, record


def spake_vector() -> dict[str, Any]:
    number, words = parse_code("4271 Falcon dune AMBER")
    w = password_scalar(words.encode(), PURPOSE)
    ids = (b"qanat sender", b"qanat receiver")
    a = Spake2("a", w, id_a=ids[0], id_b=ids[1], aad=PURPOSE.encode(), random=12345)
    b = Spake2("b", w, id_a=ids[0], id_b=ids[1], aad=PURPOSE.encode(), random=67890)
    agreed = a.finish(b.message)
    one, two = open_path(agreed.key, "relay", "a"), open_path(agreed.key, "relay", "b")
    return {
        "number": number, "words": words, "w": f"{w:064x}", "randomA": 12345, "randomB": 67890,
        "messageA": b64(a.message), "messageB": b64(b.message), "key": b64(agreed.key),
        "confirmA": b64(agreed.confirm), "confirmB": b64(agreed.expected),
        "resume": b64(resume_secret(agreed.key)),
        "framesA": [b64(one.out.seal(text)) for text in (b"first", b"second", b"")],
        "framesB": [b64(two.out.seal(text)) for text in (b"answer",)],
    }  # fmt: skip


def vault_vector() -> dict[str, Any]:
    vault, secrets = "5f0c7c1e-6f0e-4a53-9d5c-3b1d5c2f8a10", [bytes([7]) * 32, bytes([8]) * 32]
    layla, one = device(1, "layla", "Laptop")
    tablet, two = device(2, "layla", "Tablet", layla)
    omar, three = device(3, "omar", "Phone")
    records = {d.id: d for d in (one, two, three)}
    keys = {n + 1: VaultKeys(secret, vault, n + 1) for n, secret in enumerate(secrets)}
    reader, operations = LogReader(vault), []

    def write(by: DeviceKeys, payload: dict[str, Any], epoch: int = 1) -> None:
        op = reader.seal(payload, by, keys[epoch])
        reader.read(reader.length + 1, op, keys, records)
        operations.append({"seq": reader.length, **op.to_json()})

    def content(text: bytes, epoch: int = 1) -> dict[str, Any]:
        chunks = list(split(text))
        names = [(epoch, b64(keys[epoch].seal_chunk(c.data)[0]), len(c.data)) for c in chunks]
        return {"root": b64(root_of([c.hash for c in chunks])), "size": len(text), "chunks": names}

    write(layla, add_member("layla", one.id, "owner", "Layla Haddad"))
    write(layla, {"type": "name", "name": "برج الميناء"})
    write(layla, add_member("omar", three.id, "editor", "Omar Nasser"))
    write(tablet, put("f1", "Budget.csv", {tablet.id: 1}, at=1000, **content(b"facade,100")))
    write(omar, {"type": "name", "name": "Not his to change"})
    write(layla, put("f1", "Budget.csv", {tablet.id: 1, layla.id: 1}, at=2000, **content(b"f,120")))
    write(omar, put("f1", "Budget.csv", {tablet.id: 1, omar.id: 1}, at=3000, **content(b"f,90")))
    write(omar, put("f2", "a/محضر.md", {omar.id: 1}, at=4000, **content(b"# one")))
    write(layla, put("f3", "a/محضر.md", {layla.id: 1}, at=4500, **content(b"# two")))
    write(omar, put("f4", "old.txt", {omar.id: 1}, at=5000, **content(b"old")))
    write(tablet, delete("f4", "old.txt", {omar.id: 1, tablet.id: 1}, 6000))
    write(layla, {"type": "remove", "user": "omar"}, 2)
    write(layla, put("f5", "new.txt", {layla.id: 1}, at=7000, **content(b"later", 2)), 2)
    given = grant(secrets[0], vault, 1, two, layla)
    name, blob = keys[1].seal_chunk(b"facade,100")
    view = [
        {
            "path": entry.path, "root": entry.version.root, "device": entry.version.device,
            "copies": [copy.root for copy in entry.copies],
        }
        for entry in reader.files.view()
    ]  # fmt: skip
    return {
        "vault": vault, "secrets": [b64(secret) for secret in secrets],
        "devices": [record_json(d) for d in (one, two, three)], "operations": operations,
        "name": reader.name, "head": b64(reader.heads[-1]), "ignored": reader.ignored, "view": view,
        "members": list(reader.members), "history": len(reader.files.history["f1"]),
        "grant": {
            "epoch": 1, "device": given.device, "enc": b64(given.enc), "ct": b64(given.ct),
            "by": given.by, "signature": b64(given.signature),
        },
        "chunk": {"name": b64(name), "blob": b64(blob), "text": "facade,100"},
    }  # fmt: skip


def vectors() -> dict[str, Any]:
    recipient = ec.derive_private_key(424242, ec.SECP256R1())
    public = hpke.public_bytes(recipient.public_key())
    enc, ct = hpke.seal(
        public, b"info", b"a secret", b"aad", ec.derive_private_key(99, ec.SECP256R1())
    )
    data = noise(900_000, 7)
    chunks = list(split(data))
    leaves = [bytes([n]) * 3 for n in range(13)]
    tree = tree_of(leaves)
    phrase = " ".join(WORDS[n] for n in noise(12, 5))
    recovery = DeviceKeys.from_phrase(phrase.upper().replace(" ", "  "), "layla")
    laptop, first = device(1, "layla", "Laptop")
    _, second = device(2, "layla", "Tablet", laptop)
    revocation = laptop.sign(revocation_message("layla", second.id, laptop.id))
    revoked = DeviceRecord(**{**second.__dict__, "revoked_by": laptop.id, "revocation": revocation})
    return {
        "pack": b64(pack("falcon", 4271, b"\x00\xff", "")),
        "hkdf": b64(hkdf(b"key", b"salt", b"info", 48)),
        "words": b64(hkdf(" ".join(WORDS).encode(), b"", b"words")),
        "spake2": spake_vector(),
        "hpke": {
            "private": 424242, "public": b64(public), "ephemeral": 99, "enc": b64(enc), "ct": b64(ct),
        },
        "chunks": {
            "size": len(data), "seed": 7, "lengths": [len(c.data) for c in chunks],
            "first": b64(chunks[0].hash), "root": b64(root_of([c.hash for c in chunks])),
        },
        "merkle": {
            "root": b64(tree.root()), "rootOfFive": b64(tree.root(5)),
            "inclusion": [b64(h) for h in tree.inclusion(6)],
            "consistency": [b64(h) for h in tree.consistency(5)],
        },
        "phrase": {"words": phrase, "user": "layla", "id": recovery.id},
        "devices": {
            "records": [record_json(first), record_json(revoked)], "root": first.id,
            "active": [first.id], "safety": safety_number(first.id, recovery.id),
        },
        "vault": vault_vector(),
    }  # fmt: skip


async def main() -> None:
    target = Path(sys.argv[1])
    text = json.dumps(vectors(), indent=2, ensure_ascii=False) + "\n"
    await asyncio.to_thread(target.write_text, text, "utf-8", None, "\n")
    print(f"Wrote {target} ({len(text)} bytes)")


if __name__ == "__main__":
    asyncio.run(main())
