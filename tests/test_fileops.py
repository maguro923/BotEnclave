"""Path-confinement suite for the file manager (PLAN 2.8 / 3.4).

The fixture tree includes escape attempts a hostile bot could plant:
symlinks inside current/ pointing outside, and a symlink in place of a file.
Every one must be refused, while normal operations keep working.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from botmgr import fileops
from botmgr.fileops import FileOpError


@pytest.fixture()
def bot_root(tmp_path: Path) -> Path:
    root = tmp_path / "bots" / "alpha"
    (root / "current" / "sub").mkdir(parents=True)
    (root / "logs").mkdir()
    (root / "releases" / "r1").mkdir(parents=True)
    (root / "current" / "config.json").write_text('{"a": 1}', encoding="utf-8")
    (root / "current" / "sub" / "note.txt").write_text("hello", encoding="utf-8")
    (root / "logs" / "console.log").write_text("log line", encoding="utf-8")
    (root / "releases" / "r1" / "bot.py").write_text("print(1)", encoding="utf-8")
    # Escape attempts planted by the "bot".
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("top secret", encoding="utf-8")
    (root / "current" / "escape_dir").symlink_to(outside, target_is_directory=True)
    (root / "current" / "escape_file").symlink_to(outside / "secret.txt")
    (root / "current" / "sub" / "escape_up").symlink_to(
        tmp_path / "bots", target_is_directory=True
    )
    return root


def test_list_and_read_happy_path(bot_root: Path) -> None:
    entries = fileops.list_dir(bot_root, "current", "")
    names = {e.name: e for e in entries}
    assert names["config.json"].kind == "file"
    assert names["escape_dir"].kind == "symlink"
    result = fileops.read_file(bot_root, "current", "sub/note.txt")
    assert result == {"kind": "text", "content": "hello", "size": 5}
    result = fileops.read_file(bot_root, "logs", "console.log")
    assert result["content"] == "log line"


def test_traversal_rejected(bot_root: Path) -> None:
    for bad in ("../outside/secret.txt", "sub/../../outside", "/etc/passwd", ".."):
        with pytest.raises(FileOpError):
            fileops.read_file(bot_root, "current", bad)
        with pytest.raises(FileOpError):
            fileops.list_dir(bot_root, "current", bad)


def test_symlinks_never_followed(bot_root: Path) -> None:
    with pytest.raises(FileOpError) as exc:
        fileops.read_file(bot_root, "current", "escape_file")
    assert exc.value.code == "symlink"
    with pytest.raises(FileOpError):
        fileops.read_file(bot_root, "current", "escape_dir/secret.txt")
    with pytest.raises(FileOpError):
        fileops.list_dir(bot_root, "current", "escape_dir")
    with pytest.raises(FileOpError):
        fileops.read_file(bot_root, "current", "sub/escape_up/alpha/data/config.json")
    # Writing through a symlinked directory is refused too.
    with pytest.raises(FileOpError):
        fileops.write_file(bot_root, "current", "escape_dir/planted.txt", "x")
    with pytest.raises(FileOpError):
        fileops.delete_path(bot_root, "current", "escape_file")


def test_zone_rules(bot_root: Path) -> None:
    # data and edit are gone; unknown zones are refused outright.
    for gone in ("data", "edit", "venvs"):
        with pytest.raises(FileOpError):
            fileops.list_dir(bot_root, gone, "")
    # logs and releases are read-only.
    assert fileops.read_file(bot_root, "releases", "r1/bot.py")["kind"] == "text"
    with pytest.raises(FileOpError) as exc:
        fileops.write_file(bot_root, "releases", "r1/bot.py", "hacked")
    assert exc.value.code == "read_only"
    with pytest.raises(FileOpError):
        fileops.write_file(bot_root, "logs", "console.log", "x")
    with pytest.raises(FileOpError):
        fileops.delete_path(bot_root, "logs", "console.log")
    with pytest.raises(FileOpError):
        fileops.rename_path(bot_root, "releases", "r1/bot.py", "r1/x.py")
    # current/.venv is protected against file operations: the
    # environment is rebuilt by deploys, never edited by hand.
    venv = bot_root / "current" / ".venv" / "bin"
    venv.mkdir(parents=True)
    (venv / "python").write_text("", encoding="utf-8")
    with pytest.raises(FileOpError) as exc:
        fileops.write_file(bot_root, "current", ".venv/bin/python", "hacked")
    assert exc.value.code == "protected"
    with pytest.raises(FileOpError):
        fileops.write_file(bot_root, "current", ".venv/new.py", "x")
    with pytest.raises(FileOpError):
        fileops.delete_path(bot_root, "current", ".venv/bin/python")
    with pytest.raises(FileOpError):
        fileops.rename_path(bot_root, "current", ".venv", "moved")
    with pytest.raises(FileOpError):
        fileops.make_dir(bot_root, "current", ".venv/sub")
    # Reading the venv is fine.
    entries = fileops.list_dir(bot_root, "current", ".venv/bin")
    assert {e.name for e in entries} == {"python"}


def test_write_is_atomic_and_bounded(bot_root: Path) -> None:
    fileops.write_file(bot_root, "current", "new.txt", "content")
    assert (bot_root / "current" / "new.txt").read_text(encoding="utf-8") == "content"
    # No temp files are left behind.
    leftovers = [p.name for p in (bot_root / "current").iterdir() if ".tmp-" in p.name]
    assert leftovers == []


def test_write_preserves_the_replaced_files_mode(bot_root: Path) -> None:
    target = bot_root / "current" / "config.json"
    os.chmod(target, 0o640)
    fileops.write_file(bot_root, "current", "config.json", '{"a": 2}')
    # The replacement starts life 0600; without preservation the edit
    # would silently tighten the file's permissions for its owner.
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o640
    assert target.read_text(encoding="utf-8") == '{"a": 2}'
    fileops.write_file(bot_root, "current", "config.json", "{}")
    assert (bot_root / "current" / "config.json").read_text(encoding="utf-8") == "{}"
    with pytest.raises(FileOpError) as exc:
        fileops.write_file(bot_root, "current", "big.txt", "x" * (fileops.MAX_EDIT_BYTES + 1))
    assert exc.value.code == "too_large"
    # Writing into a missing directory fails instead of creating a path.
    with pytest.raises(FileOpError):
        fileops.write_file(bot_root, "current", "nope/x.txt", "x")


def test_mkdir_delete_rename(bot_root: Path) -> None:
    fileops.make_dir(bot_root, "current", "made")
    assert (bot_root / "current" / "made").is_dir()
    with pytest.raises(FileOpError):
        fileops.make_dir(bot_root, "current", "made")
    fileops.rename_path(bot_root, "current", "sub/note.txt", "sub/renamed.txt")
    assert (bot_root / "current" / "sub" / "renamed.txt").exists()
    with pytest.raises(FileOpError):
        fileops.rename_path(bot_root, "current", "sub/renamed.txt", "config.json")
    fileops.delete_path(bot_root, "current", "sub/renamed.txt")
    assert not (bot_root / "current" / "sub" / "renamed.txt").exists()
    # Non-empty directories cannot be deleted.
    with pytest.raises(OSError):
        fileops.delete_path(bot_root, "current", "sub")


def test_read_cap_applies_to_a_file_growing_past_fstat(
    bot_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A running bot appending to the file must not defeat the cap: the
    # fstat size passes, but the bytes actually read are counted too.
    target = bot_root / "current" / "growing.log"
    target.write_bytes(b"x" * 64)
    real_fstat = os.fstat

    def lying_fstat(fd: int) -> os.stat_result:
        result = real_fstat(fd)
        return os.stat_result((result.st_mode, result.st_ino, result.st_dev,
                               result.st_nlink, result.st_uid, result.st_gid,
                               4, result.st_atime, result.st_mtime, result.st_ctime))

    monkeypatch.setattr(fileops, "MAX_READ_BYTES", 8)
    monkeypatch.setattr(os, "fstat", lying_fstat)
    with pytest.raises(FileOpError) as excinfo:
        fileops.read_file(bot_root, "current", "growing.log")
    assert excinfo.value.code == "too_large"


def test_list_dir_reports_mtime(bot_root: Path) -> None:
    import time

    target = bot_root / "current" / "config.json"
    known = 1_700_000_000
    os.utime(target, (known, known))
    entries = fileops.list_dir(bot_root, "current", "")
    entry = {e.name: e for e in entries}["config.json"]
    assert entry.mtime == known
    assert entry.to_json()["mtime"] == known
    # Symlinks report their own timestamp and never break the listing.
    link = {e.name: e for e in entries}["escape_file"]
    assert link.kind == "symlink"
    assert link.mtime is not None and link.mtime <= int(time.time())
