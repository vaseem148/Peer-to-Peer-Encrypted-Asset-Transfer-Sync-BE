"""The log of a vault: every change, sealed and signed, in one order for everybody.

The server gives the numbers, and it is not trusted with them. Every device chains its own
operations, so none can be dropped. Every operation also says how long the log was for its author and
which hash it had, so if the server shows two people two different histories, the next operation that
passes between them gives it away.
"""

import hashlib
import json
import secrets
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from qanat.encoding import b64, pack, unb64
from qanat.files import Files, version_of
from qanat.keys import DeviceKeys, DeviceRecord, Trusted, trusted_devices, verify
from qanat.vaults import VaultKeys

START = bytes(32)

Trouble = Literal["gap", "device", "signature", "chain", "fork", "epoch", "stranger"]


class LogAlarm(Exception):
    """The log is not the one that the devices wrote. Reading stops here."""

    def __init__(self, code: Trouble, seq: int) -> None:
        super().__init__(f"Operation {seq}: {code}")
        self.code: Trouble = code
        self.seq = seq


@dataclass(frozen=True)
class Operation:
    vault: str
    device: str
    epoch: int
    counter: int
    """Number of this operation among those of its device, from 1."""
    prev: bytes
    """Hash of the one before it, of the same device."""
    at: int
    """How many operations of the vault its author had read."""
    head: bytes
    """Hash of those operations, see `next_head`."""
    ct: bytes
    signature: bytes

    def header(self) -> bytes:
        return pack(
            "qanat op v1", self.vault, self.device, self.epoch, self.counter, self.prev, self.at,
            self.head,
        )  # fmt: skip

    def message(self) -> bytes:
        return self.header() + pack(self.ct)

    def hash(self) -> bytes:
        return hashlib.sha256(self.message()).digest()

    def to_json(self) -> dict[str, Any]:
        return {
            "device": self.device, "epoch": self.epoch, "counter": self.counter, "prev": b64(self.prev),
            "at": self.at, "head": b64(self.head), "ct": b64(self.ct), "signature": b64(self.signature),
        }  # fmt: skip

    @classmethod
    def from_json(cls, vault: str, data: Mapping[str, Any]) -> "Operation":
        return cls(
            vault=vault,
            device=str(data["device"]),
            epoch=int(data["epoch"]),
            counter=int(data["counter"]),
            prev=unb64(data["prev"], 32),
            at=int(data["at"]),
            head=unb64(data["head"], 32),
            ct=unb64(data["ct"]),
            signature=unb64(data["signature"], 64),
        )


def first_head(vault: str) -> bytes:
    return hashlib.sha256(pack("qanat log v1", vault)).digest()


def next_head(head: bytes, operation_hash: bytes) -> bytes:
    return hashlib.sha256(head + operation_hash).digest()


@dataclass(frozen=True)
class Member:
    user: str
    root: str
    role: Literal["owner", "editor"]
    name: str


@dataclass
class LogReader:
    """Reads the log from its start and believes nothing that a device did not sign."""

    vault: str
    heads: list[bytes] = field(default_factory=list)
    chains: dict[str, tuple[int, bytes]] = field(default_factory=dict)
    epoch: int = 1
    name: str = ""
    members: dict[str, Member] = field(default_factory=dict)
    files: Files = field(default_factory=Files)
    ignored: list[int] = field(default_factory=list)
    """Operations of members that nobody can use: their author is out of order, not the server."""
    _trust: dict[str, tuple[object, Trusted]] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        self.heads = self.heads or [first_head(self.vault)]

    @property
    def length(self) -> int:
        return len(self.heads) - 1

    def seal(self, payload: dict[str, Any], keys: DeviceKeys, vault_keys: VaultKeys) -> Operation:
        """The next operation of this device, after everything that this reader has read."""
        counter, prev = self.chains.get(keys.id, (0, START))
        unsigned = Operation(
            vault=self.vault, device=keys.id, epoch=vault_keys.epoch, counter=counter + 1, prev=prev,
            at=self.length, head=self.heads[-1], ct=b"", signature=b"",
        )  # fmt: skip
        nonce = secrets.token_bytes(12)
        text = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        ct = nonce + AESGCM(vault_keys.operations).encrypt(nonce, text, unsigned.header())
        sealed = Operation(**{**unsigned.__dict__, "ct": ct})
        return Operation(**{**sealed.__dict__, "signature": keys.sign(sealed.message())})

    def read(
        self,
        seq: int,
        op: Operation,
        vault_keys: Mapping[int, VaultKeys],
        devices: Mapping[str, DeviceRecord],
    ) -> dict[str, Any] | None:
        """Checks operation `seq` and applies it. Returns what it says, or None if it was ignored."""
        self.check(seq, op, devices)
        payload = decrypt(op, vault_keys)
        author = devices[op.device]
        if seq == 1:
            self._found(payload, author, devices)
        member = self.members.get(author.user_id)
        if member is None or op.device not in self._trusted(member, devices).devices:
            raise LogAlarm("stranger", seq)
        digest = op.hash()
        self.chains[op.device] = (op.counter, digest)
        self.heads.append(next_head(self.heads[-1], digest))
        self.epoch = op.epoch
        if payload is None or not self._apply(payload, member, op, seq, digest.hex()):
            self.ignored.append(seq)
            return None
        return payload

    def check(self, seq: int, op: Operation, devices: Mapping[str, DeviceRecord]) -> None:
        """Everything that can be checked without the keys of the vault."""
        if seq != self.length + 1:
            raise LogAlarm("gap", seq)
        author = devices.get(op.device)
        if author is None or not author.keys_match:
            raise LogAlarm("device", seq)
        if not verify(author.sign_key, op.message(), op.signature):
            raise LogAlarm("signature", seq)
        counter, prev = self.chains.get(op.device, (0, START))
        if op.counter != counter + 1 or op.prev != prev:
            raise LogAlarm("chain", seq)
        if op.at > self.length or op.head != self.heads[op.at]:
            raise LogAlarm("fork", seq)
        if op.epoch < self.epoch:
            raise LogAlarm("epoch", seq)

    def _found(
        self,
        payload: dict[str, Any] | None,
        author: DeviceRecord,
        devices: Mapping[str, DeviceRecord],
    ) -> None:
        """The first operation names the founder, and only the founder can have written it."""
        founder = member_of(payload or {})
        if founder is None or founder.user != author.user_id or founder.role != "owner":
            raise LogAlarm("stranger", 1)
        self.members[founder.user] = founder

    def _trusted(self, member: Member, devices: Mapping[str, DeviceRecord]) -> Trusted:
        """Checked once for every list of devices, not once for every operation."""
        mine = [d for d in devices.values() if d.user_id == member.user]
        state = (member.root, *mine)
        known = self._trust.get(member.user)
        if known is None or known[0] != state:
            known = (state, trusted_devices(mine, member.root))
            self._trust[member.user] = known
        return known[1]

    def _apply(
        self, payload: dict[str, Any], author: Member, op: Operation, seq: int, digest: str
    ) -> bool:
        kind = payload.get("type")
        if kind in ("put", "delete"):
            try:
                version = version_of(payload, hash_=digest, device=op.device, seq=seq)
            except ValueError:
                return False
            self.files.apply(version)
            return True
        if kind == "epoch":
            return True  # Only says that a new key is in use.
        if author.role != "owner":
            return False
        if kind == "name":
            self.name = str(payload.get("name", ""))[:120]
        elif kind == "member" and (member := member_of(payload)) is not None:
            self.members[member.user] = member
        elif kind == "remove":
            self.members.pop(str(payload.get("user")), None)
        else:
            return False
        return True

    def readers(self, devices: Iterable[DeviceRecord]) -> list[DeviceRecord]:
        """The devices that get the next key: those of members, with an unbroken chain, not revoked.
        Taken from the log, so the server cannot slip in a member of its own."""
        known = {d.id: d for d in devices}
        return [d for m in self.members.values() for d in self._trusted(m, known).active]

    def vouched(self, device: str, devices: Mapping[str, DeviceRecord]) -> bool:
        """Whether this device belongs to somebody who is in the folder. A key for writing is only
        taken from such a device: otherwise the server could hand out one that it knows."""
        return any(device in self._trusted(m, devices).devices for m in self.members.values())


def decrypt(op: Operation, vault_keys: Mapping[int, VaultKeys]) -> dict[str, Any] | None:
    keys = vault_keys.get(op.epoch)
    if keys is None:
        return None
    try:
        text = AESGCM(keys.operations).decrypt(op.ct[:12], op.ct[12:], op.header())
        payload = json.loads(text)
    except (InvalidTag, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def member_of(payload: Mapping[str, Any]) -> Member | None:
    role = payload.get("role")
    if payload.get("type") != "member" or role not in ("owner", "editor"):
        return None
    return Member(
        str(payload["user"]), str(payload["root"]), role, str(payload.get("name", ""))[:120]
    )


def add_member(user: str, root: str, role: str, name: str) -> dict[str, Any]:
    return {"type": "member", "user": user, "root": root, "role": role, "name": name}
