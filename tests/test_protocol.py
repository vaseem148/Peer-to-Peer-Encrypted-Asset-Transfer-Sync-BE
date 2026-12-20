"""The protocol against the official test values of its standards, and against damage."""

import hashlib
import random

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from hypothesis import given, settings
from hypothesis import strategies as st

from qanat import chunks, codes, hpke, keys, merkle, p256, sealed
from qanat.encoding import b64, pack, unb64
from qanat.spake2 import Spake2, WrongCode, password_scalar

# RFC 9382, appendix B: identities, w, x, y, pA, pB, Ke, confirmation of A, confirmation of B.
SPAKE2 = [
    (
        "server", "client",
        "2ee57912099d31560b3a44b1184b9b4866e904c49d12ac5042c97dca461b1a5f",
        "43dd0fd7215bdcb482879fca3220c6a968e66d70b1356cac18bb26c84a78d729",
        "dcb60106f276b02606d8ef0a328c02e4b629f84f89786af5befb0bc75b6e66be",
        "04a56fa807caaa53a4d28dbb9853b9815c61a411118a6fe516a8798434751470f9010153ac33d0d5f2047ffdb1a3e42c9b4e6be662766e1eeb4116988ede5f912c",
        "0406557e482bd03097ad0cbaa5df82115460d951e3451962f1eaf4367a420676d09857ccbc522686c83d1852abfa8ed6e4a1155cf8f1543ceca528afb591a1e0b7",
        "0e0672dc86f8e45565d338b0540abe69",
        "58ad4aa88e0b60d5061eb6b5dd93e80d9c4f00d127c65b3b35b1b5281fee38f0",
        "d3e2e547f1ae04f2dbdbf0fc4b79f8ecff2dff314b5d32fe9fcef2fb26dc459b",
    ),
    (
        "", "client",
        "0548d8729f730589e579b0475a582c1608138ddf7054b73b5381c7e883e2efae",
        "403abbe3b1b4b9ba17e3032849759d723939a27a27b9d921c500edde18ed654b",
        "903023b6598908936ea7c929bd761af6039577a9c3f9581064187c3049d87065",
        "04a897b769e681c62ac1c2357319a3d363f610839c4477720d24cbe32f5fd85f44fb92ba966578c1b712be6962498834078262caa5b441ecfa9d4a9485720e918a",
        "04e0f816fd1c35e22065d5556215c097e799390d16661c386e0ecc84593974a61b881a8c82327687d0501862970c64565560cb5671f696048050ca66ca5f8cc7fc",
        "642f05c473c2cd79909f9a841e2f30a7",
        "47d29e6666af1b7dd450d571233085d7a9866e4d49d2645e2df975489521232b",
        "3313c5cefc361d27fb16847a91c2a73b766ffa90a4839122a9b70a2f6bd1d6df",
    ),
    (
        "server", "",
        "626e0cdc7b14c9db3e52a0b1b3a768c98e37852d5db30febe0497b14eae8c254",
        "07adb3db6bc623d3399726bfdbfd3d15a58ea776ab8a308b00392621291f9633",
        "b6a4fc8dbb629d4ba51d6f91ed1532cf87adec98f25dd153a75accafafedec16",
        "04f88fb71c99bfffaea370966b7eb99cd4be0ff1a7d335caac4211c4afd855e2e15a873b298503ad8ba1d9cbb9a392d2ba309b48bfd7879aefd0f2cea6009763b0",
        "040c269d6be017dccb15182ac6bfcd9e2a14de019dd587eaf4bdfd353f031101e7cca177f8eb362a6e83e7d5e729c0732e1b528879c086f39ba0f31a9661bd34db",
        "005184ff460da2ce59062c87733c299c",
        "bc9f9bbe99f26d0b2260e6456e05a86196a3307ec6663a18bf6ac825736533b2",
        "c2370e1bf813b086dff0d834e74425a06e6390f48f5411900276dcccc5a297ec",
    ),
    (
        "", "",
        "7bf46c454b4c1b25799527d896508afd5fc62ef4ec59db1efb49113063d70cca",
        "8cef65df64bb2d0f83540c53632de911b5b24b3eab6cc74a97609fd659e95473",
        "d7a66f64074a84652d8d623a92e20c9675c61cb5b4f6a0063e4648a2fdc02d53",
        "04a65b367a3f613cf9f0654b1b28a1e3a8a40387956c8ba6063e8658563890f46ca1ef6a676598889fc28de2950ab8120b79a5ef1ea4c9f44bc98f585634b46d66",
        "04589f13218822710d98d8b2123a079041052d9941b9cf88c6617ddb2fcc0494662eea8ba6b64692dc318250030c6af045cb738bc81ba35b043c3dcb46adf6f58d",
        "fc6374762ba5cf11f4b2caa08b2cd1b9",
        "dfb4db8d48ae5a675963ea5e6c19d98d4ea028d8e898dad96ea19a80ade95dca",
        "d0f0609d1613138d354f7e95f19fb556bf52d751947241e8c7118df5ef0ae175",
    ),
]  # fmt: skip


@pytest.mark.parametrize("vector", SPAKE2, ids=["both names", "no A", "no B", "no names"])
def test_spake2_gives_the_values_of_the_standard(vector: tuple[str, ...]) -> None:
    id_a, id_b, w, x, y, message_a, message_b, key, confirm_a, confirm_b = vector
    one, two = id_a.encode(), id_b.encode()
    a = Spake2("a", int(w, 16), id_a=one, id_b=two, random=int(x, 16))
    b = Spake2("b", int(w, 16), id_a=one, id_b=two, random=int(y, 16))
    assert (a.message.hex(), b.message.hex()) == (message_a, message_b)
    at_a, at_b = a.finish(b.message), b.finish(a.message)
    assert at_a.key.hex() == at_b.key.hex() == key
    assert (at_a.confirm.hex(), at_b.confirm.hex()) == (confirm_a, confirm_b)
    at_a.check(at_b.confirm)
    at_b.check(at_a.confirm)


def test_another_word_gives_another_key_and_no_confirmation() -> None:
    right = password_scalar(b"falcon-dune-amber", "4271")
    wrong = password_scalar(b"falcon-dune-agate", "4271")
    a = Spake2("a", right, id_a=b"sender", id_b=b"receiver")
    b = Spake2("b", wrong, id_a=b"sender", id_b=b"receiver")
    at_a, at_b = a.finish(b.message), b.finish(a.message)
    assert at_a.key != at_b.key
    with pytest.raises(WrongCode):
        at_a.check(at_b.confirm)
    for nonsense in (b"", b"\x04" + bytes(64), p256.encode(p256.G)[:-1] + b"\x00"):
        with pytest.raises(WrongCode):
            a.finish(nonsense)


# RFC 9180, appendix A.3.1: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, base mode.
HPKE_INFO = bytes.fromhex("4f6465206f6e2061204772656369616e2055726e")
HPKE_EPHEMERAL = 0x4995788EF4B9D6132B249CE59A77281493EB39AF373D236A1FE415CB0C2D7BEB
HPKE_RECIPIENT = 0xF3CE7FDAE57E1A310D87F1EBBDE6F328BE0A99CDBCADF4D6589CF29DE4B8FFD2
HPKE_ENC = "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4"
HPKE_SEALED = (
    "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434"
)


def test_hpke_gives_the_values_of_the_standard() -> None:
    curve = ec.SECP256R1()
    recipient = ec.derive_private_key(HPKE_RECIPIENT, curve)
    plaintext, aad = b"Beauty is truth, truth beauty", b"Count-0"
    enc, ct = hpke.seal(
        hpke.public_bytes(recipient.public_key()),
        HPKE_INFO,
        plaintext,
        aad,
        ephemeral=ec.derive_private_key(HPKE_EPHEMERAL, curve),
    )
    assert enc.hex() == HPKE_ENC
    assert ct.hex() == HPKE_SEALED
    assert hpke.open_(recipient, enc, HPKE_INFO, ct, aad) == plaintext
    stranger = ec.generate_private_key(curve)
    for wrong in (
        (stranger, enc, HPKE_INFO, ct, aad),
        (recipient, enc, b"another purpose", ct, aad),
        (recipient, enc, HPKE_INFO, ct[:-1] + b"\x00", aad),
        (recipient, b"\x04" + bytes(64), HPKE_INFO, ct, aad),
    ):
        with pytest.raises(hpke.CannotOpen):
            hpke.open_(*wrong)


# The leaves and roots that implementations of Certificate Transparency use to check themselves.
CT_LEAVES = [
    "",
    "00",
    "10",
    "2021",
    "3031",
    "40414243",
    "5051525354555657",
    "606162636465666768696a6b6c6d6e6f",
]
CT_ROOTS = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]


def test_merkle_roots_are_those_of_certificate_transparency() -> None:
    leaves = [bytes.fromhex(leaf) for leaf in CT_LEAVES]
    assert [merkle.root_of(leaves[: n + 1]).hex() for n in range(8)] == CT_ROOTS
    assert merkle.root_of([]) == hashlib.sha256().digest()


def test_every_proof_of_every_small_log_is_right_and_no_other_is() -> None:
    leaves = [bytes([n]) * 3 for n in range(35)]
    tree = merkle.tree_of(leaves)
    for size in range(1, len(leaves) + 1):
        root = tree.root(size)
        for index in range(size):
            proof = tree.inclusion(index, size)
            assert merkle.verify_inclusion(leaves[index], index, size, proof, root)
            assert not merkle.verify_inclusion(b"another entry", index, size, proof, root)
            assert not merkle.verify_inclusion(leaves[index], index, size, [*proof, root], root)
            if size > 1:
                other = (index + 1) % size
                assert not merkle.verify_inclusion(leaves[index], other, size, proof, root)
        for first in range(1, size + 1):
            proof = tree.consistency(first, size)
            old = tree.root(first)
            assert merkle.verify_consistency(first, size, old, root, proof)
            assert not merkle.verify_consistency(first, size, merkle.leaf_hash(b"?"), root, proof)
            if proof:
                assert not merkle.verify_consistency(first, size, old, root, proof[:-1])


@given(st.binary(max_size=80))
def test_base64_has_one_spelling(data: bytes) -> None:
    assert unb64(b64(data)) == data


@pytest.mark.parametrize("text", ["AB", "A", "AAA=", "AA+A", "AA/A", "AA A", "AAAA\n", "ÄAAA"])
def test_other_spellings_are_refused(text: str) -> None:
    with pytest.raises(ValueError):  # noqa: PT011 - the reason differs
        unb64(text)


def test_packed_fields_cannot_be_confused() -> None:
    assert pack("ab", "c") != pack("a", "bc")
    assert pack("a", b"") != pack("a")
    assert pack(1) != pack(b"\x01")


def rolling(data: bytes) -> int:
    """The definition of the cut, byte by byte, as the browser computes it."""
    gear = [int(value) for value in chunks.gear()]
    size = min(len(data), chunks.MAX)
    if size <= chunks.MIN:
        return size
    value = 0
    for at in range(chunks.MIN - chunks.WINDOW, size):
        value = (value << 1) + gear[data[at]] & 0xFFFFFFFF
        if at < chunks.MIN:
            continue
        shift = chunks.EARLY_SHIFT if at < chunks.NORMAL else chunks.LATE_SHIFT
        if value >> shift == 0:
            return at + 1
    return size


@settings(max_examples=12, deadline=None)
@given(st.integers(0, 2**32), st.integers(0, 600_000))
def test_the_fast_cut_is_the_slow_cut(seed: int, size: int) -> None:
    data = random.Random(seed).randbytes(size)
    parts = [chunk.data for chunk in chunks.split(data)]
    assert b"".join(parts) == data
    assert all(chunks.MIN < len(part) <= chunks.MAX for part in parts[:-1])
    if data:
        assert len(parts[0]) == rolling(data)


def test_an_insertion_at_the_front_changes_one_or_two_chunks() -> None:
    data = random.Random(7).randbytes(6_000_000)
    before = {chunk.hash for chunk in chunks.split(data)}
    after = [chunk.hash for chunk in chunks.split(b"a few new words" + data)]
    assert len(before) > 60
    assert len([h for h in after if h not in before]) <= 2


def test_the_channel_notices_every_change_of_order() -> None:
    key = bytes(range(16))
    a, b = sealed.open_path(key, "direct", "a"), sealed.open_path(key, "direct", "b")
    first, second, third = (a.out.seal(text) for text in (b"one", b"two", b"three"))
    assert b.into.open(first) == b"one"
    for wrong in (first, third, second[:-1] + b"\x00", b""):  # repeated, skipped, changed, empty
        with pytest.raises(sealed.Tampered):
            b.into.open(wrong)
    assert b.into.open(second) == b"two"
    with pytest.raises(sealed.Tampered):  # what A said cannot be played back to A
        a.into.open(first)
    with pytest.raises(sealed.Tampered):  # nor on the other path
        sealed.open_path(key, "relay", "b").into.open(first)


def record(
    device: keys.DeviceKeys, user: str, by: keys.DeviceKeys | None, **more: object
) -> keys.DeviceRecord:
    approver = by or device
    return keys.DeviceRecord(
        id=device.id,
        user_id=user,
        name="Device",
        sign_key=device.sign_key,
        agree_key=device.agree_key,
        approved_by=approver.id,
        approval=approver.sign(keys.approval_message(user, device.id, approver.id)),
        **more,  # type: ignore[arg-type]
    )


def test_only_devices_with_an_unbroken_chain_are_trusted() -> None:
    laptop, phone, tablet, eve = (keys.DeviceKeys.generate() for _ in range(4))
    chain = [record(tablet, "u1", phone), record(phone, "u1", laptop), record(laptop, "u1", None)]
    trusted = keys.trusted_devices(chain, laptop.id)
    assert set(trusted.devices) == {laptop.id, phone.id, tablet.id}

    # The server adds a device of its own: it vouches for itself, or claims that the laptop did.
    forged = keys.DeviceRecord(
        id=eve.id, user_id="u1", name="Laptop", sign_key=eve.sign_key, agree_key=eve.agree_key,
        approved_by=laptop.id, approval=eve.sign(keys.approval_message("u1", eve.id, laptop.id)),
    )  # fmt: skip
    for intruder in (record(eve, "u1", None), forged):
        assert eve.id not in keys.trusted_devices([*chain, intruder], laptop.id).devices
    # It puts its own keys under the name of a known device.
    swapped = keys.DeviceRecord(**{**chain[1].__dict__, "agree_key": eve.agree_key})
    assert phone.id not in keys.trusted_devices([swapped, chain[2]], laptop.id).devices
    # An approval for one person is worth nothing for another.
    other = keys.DeviceRecord(**{**chain[1].__dict__, "user_id": "u2"})
    assert phone.id not in keys.trusted_devices([other, chain[2]], laptop.id).devices

    revocation = laptop.sign(keys.revocation_message("u1", phone.id, laptop.id))
    gone = keys.DeviceRecord(
        **{**chain[1].__dict__, "revoked_by": laptop.id, "revocation": revocation}
    )
    after = keys.trusted_devices([chain[0], gone, chain[2]], laptop.id)
    assert after.revoked == {phone.id}
    assert {d.id for d in after.active} == {laptop.id, tablet.id}


def test_a_phrase_always_gives_the_same_device() -> None:
    phrase = codes.new_phrase()
    one = keys.DeviceKeys.from_phrase(phrase, "user-1")
    two = keys.DeviceKeys.from_phrase(f"  {phrase.upper()} ", "user-1")
    assert one.id == two.id == keys.DeviceKeys.from_json(one.to_json()).id
    assert one.id != keys.DeviceKeys.from_phrase(phrase, "user-2").id
    assert keys.verify(two.sign_key, b"hello", one.sign(b"hello"))
    assert not keys.verify(two.sign_key, b"hallo", one.sign(b"hello"))
    assert not keys.verify(two.sign_key, b"hello", b"")


def test_codes_take_what_people_type() -> None:
    assert len(set(codes.WORDS)) == 256
    number, words = codes.parse_code(" 4271 Falcon, dune.AMBER ")
    assert (number, words) == (4271, "falcon-dune-amber")
    assert codes.parse_code(codes.new_code(12))[0] == 12
    for wrong in (
        "",
        "4271",
        "falcon-dune-amber-4271",
        "4271-falcon-dune",
        "4271-falcon-dune-sand",
    ):
        with pytest.raises(ValueError, match="A code is"):
            codes.parse_code(wrong)


def test_safety_numbers_do_not_depend_on_the_order() -> None:
    a, b = keys.DeviceKeys.generate().id, keys.DeviceKeys.generate().id
    number = keys.safety_number(a, b)
    assert number == keys.safety_number(b, a)
    assert len(number.split()) == 6
    assert number != keys.safety_number(a, a)
