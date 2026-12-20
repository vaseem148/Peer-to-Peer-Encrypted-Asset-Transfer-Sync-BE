"""Two folders on two machines, kept the same through the server."""

from pathlib import Path

import httpx

from qanat.sync import FolderSync

from .factories import make_person


async def two_folders(client: httpx.AsyncClient, tmp_path: Path) -> tuple[FolderSync, FolderSync]:
    layla, omar = await make_person(client), await make_person(client, "Omar Nasser")
    hers = await layla.account.create_vault("Plans")
    await hers.invite(omar.email)
    his = (await omar.account.vaults())[0]
    one, two = tmp_path / "one", tmp_path / "two"
    one.mkdir()
    two.mkdir()
    return FolderSync(one, hers), FolderSync(two, his)


def files(sync: FolderSync) -> dict[str, bytes]:
    found = sync.folder.rglob("*")
    return {
        path.relative_to(sync.folder).as_posix(): path.read_bytes()
        for path in found
        if path.is_file() and ".qanat" not in path.parts
    }


async def test_changes_travel_in_both_directions(client: httpx.AsyncClient, tmp_path: Path) -> None:
    one, two = await two_folders(client, tmp_path)
    (one.folder / "Survey").mkdir()
    (one.folder / "Survey" / "level 12.csv").write_bytes(b"x,y,z\n" * 40_000)
    (one.folder / "محضر.md").write_text("# محضر", encoding="utf-8")
    assert sorted((await one.once()).sent) == ["Survey/level 12.csv", "محضر.md"]
    assert len((await two.once()).written) == 2
    assert files(one) == files(two) and len(files(two)) == 2

    (two.folder / "محضر.md").write_text("# محضر 2", encoding="utf-8")
    (two.folder / "Survey" / "level 12.csv").unlink()
    assert len((await two.once()).sent) == 2
    report = await one.once()
    assert report.written == ["محضر.md"] and report.removed == ["Survey/level 12.csv"]
    assert files(one) == files(two) == {"محضر.md": "# محضر 2".encode()}
    assert not await one.once() and not await two.once()  # nothing left to do

    again = FolderSync(one.folder, one.vault)  # started again: the state is on the disk
    assert not await again.once()


async def test_both_changed_the_same_file(client: httpx.AsyncClient, tmp_path: Path) -> None:
    one, two = await two_folders(client, tmp_path)
    (one.folder / "budget.csv").write_bytes(b"facade,100")
    await one.once()
    await two.once()
    (one.folder / "budget.csv").write_bytes(b"facade,120")
    (two.folder / "budget.csv").write_bytes(b"facade,90")
    for sync in (one, two, one, two):
        await sync.once()
    assert files(one) == files(two) and len(files(one)) == 2
    assert set(files(one).values()) == {b"facade,120", b"facade,90"}

    copy = next(name for name in files(two) if name != "budget.csv")
    assert copy.startswith(("budget (Layla", "budget (Omar"))
    kept = files(two)["budget.csv"]
    (two.folder / copy).unlink()  # the decision
    for sync in (two, one, two):
        await sync.once()
    assert files(one) == files(two) == {"budget.csv": kept}


async def test_a_file_that_one_changed_and_the_other_deleted_stays(
    client: httpx.AsyncClient, tmp_path: Path
) -> None:
    one, two = await two_folders(client, tmp_path)
    (one.folder / "plan.txt").write_bytes(b"first")
    await one.once()
    await two.once()
    (one.folder / "plan.txt").unlink()
    (two.folder / "plan.txt").write_bytes(b"second")
    for sync in (one, two, one, two):
        await sync.once()
    assert files(one) == files(two) == {"plan.txt": b"second"}


async def test_a_folder_that_is_not_empty_at_the_start_loses_nothing(
    client: httpx.AsyncClient, tmp_path: Path
) -> None:
    one, two = await two_folders(client, tmp_path)
    for name, content in (("same.txt", b"same"), ("other.txt", b"hers")):
        (one.folder / name).write_bytes(content)
    (two.folder / "same.txt").write_bytes(b"same")
    (two.folder / "other.txt").write_bytes(b"his")
    await one.once()
    await two.vault.pull()
    for sync in (two, one, two):
        await sync.once()
    assert files(one) == files(two)
    assert sorted(files(one).values()) == [b"hers", b"his", b"same"]
