"""Content-addressed release storage: dedup, verified rebuilds,
and the one-off migration of full-copy archives."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from botmgr import relstore
from botmgr.store import StateStore


def _tree(base: Path) -> Path:
    tree = base / "tree"
    (tree / "sub").mkdir(parents=True)
    (tree / "empty").mkdir()
    (tree / "bot.py").write_text("print('hi')\n", encoding="utf-8")
    (tree / "sub" / "data.txt").write_text("shared\n", encoding="utf-8")
    (tree / "same.txt").write_text("shared\n", encoding="utf-8")
    (tree / "link.py").symlink_to("bot.py")
    return tree


def test_archive_dedups_and_materialize_roundtrips(tmp_path: Path) -> None:
    tree = _tree(tmp_path)
    blobs = tmp_path / "blobs"
    entries, tree_hash, _new = relstore.archive_tree(tree, blobs)
    # bot.py, and the two identical files stored once: two blobs.
    assert len(list(blobs.iterdir())) == 2
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    relstore.write_manifest(release_dir, entries, tree_hash)
    dest = tmp_path / "rebuilt"
    relstore.materialize(release_dir, blobs, dest)
    _entries, rebuilt_hash = relstore.scan_tree(dest, archive=False)
    assert rebuilt_hash == tree_hash
    assert (dest / "bot.py").read_text(encoding="utf-8") == "print('hi')\n"
    assert (dest / "empty").is_dir()
    assert (dest / "link.py").is_symlink()
    assert (dest / "link.py").readlink() == Path("bot.py")
    # A second archive of an edited tree stores only the new bytes.
    (tree / "bot.py").write_text("print('v2')\n", encoding="utf-8")
    relstore.archive_tree(tree, blobs)
    assert len(list(blobs.iterdir())) == 3


def test_materialize_rejects_a_corrupt_blob(tmp_path: Path) -> None:
    tree = _tree(tmp_path)
    blobs = tmp_path / "blobs"
    entries, tree_hash, _new = relstore.archive_tree(tree, blobs)
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    relstore.write_manifest(release_dir, entries, tree_hash)
    digest = hashlib.sha256(b"print('hi')\n").hexdigest()
    blob = blobs / digest
    blob.write_bytes(b"print('evil')\n")
    with pytest.raises(ValueError, match="verification"):
        relstore.materialize(release_dir, blobs, tmp_path / "rebuilt")


def test_materialize_rejects_traversal_and_bad_entries(tmp_path: Path) -> None:
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    payload = {
        "version": 1,
        "tree_hash": "x",
        "entries": [{"path": "../evil.py", "kind": "file", "sha256": "0" * 64}],
    }
    (release_dir / "manifest.json").write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="unsafe"):
        relstore.materialize(release_dir, tmp_path / "blobs", tmp_path / "out")
    assert not (tmp_path / "evil.py").exists()


def test_derive_release_id_is_a_stable_hash() -> None:
    first = relstore.derive_release_id("a" * 64, 1700000000.0, "salt-one")
    assert first == relstore.derive_release_id("a" * 64, 1700000000.0, "salt-one")
    assert len(first) == 16
    assert all(c in "0123456789abcdef" for c in first)
    assert first != relstore.derive_release_id("a" * 64, 1700000000.0, "salt-two")


def _load_migration():
    path = (
        Path(__file__).resolve().parent.parent
        / "scripts"
        / "migrate_release_storage.py"
    )
    spec = importlib.util.spec_from_file_location("migrate_release_storage", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_migration_converts_archives_and_renames_records(tmp_path: Path) -> None:
    root = tmp_path
    store = StateStore(root / "botmgr.db")
    old_archive = "20261127T010203-ab12"
    old_active = "20261127T020304-cd34"
    bot_dir = root / "bots" / "alpha"
    archive = bot_dir / "releases" / old_archive
    archive.mkdir(parents=True)
    (archive / "bot.py").write_text("VALUE = 1\n", encoding="utf-8")
    (archive / "packages.txt").write_text("", encoding="utf-8")
    (archive / "release.json").write_text('{"entry": "bot.py"}', encoding="utf-8")
    current = bot_dir / "current"
    current.mkdir(parents=True)
    (current / "bot.py").write_text("VALUE = 2\n", encoding="utf-8")
    logs = bot_dir / "logs"
    logs.mkdir()
    (logs / f"{old_archive}.deploy.log").write_text("log\n", encoding="utf-8")
    store.record_release("alpha", old_archive, "zip upload")
    store.record_release("alpha", old_active, "zip upload")
    store.set_active_release("alpha", old_active)
    store.close()

    migration = _load_migration()
    assert migration.main([str(root)]) == 0

    store = StateStore(root / "botmgr.db")
    records = store.list_releases("alpha")
    assert len(records) == 2
    for record in records:
        assert len(record.release_id) == 16
        assert record.release_id not in (old_archive, old_active)
    archived = next(r for r in records if not r.active)
    converted = bot_dir / "releases" / archived.release_id
    assert (converted / "manifest.json").is_file()
    assert (converted / "packages.txt").is_file()
    assert not (converted / "bot.py").exists()
    digest = hashlib.sha256(b"VALUE = 1\n").hexdigest()
    assert (bot_dir / "blobs" / digest).is_file()
    assert (logs / f"{archived.release_id}.deploy.log").is_file()
    assert list(root.glob("botmgr.db.bak-migration-*"))
    store.close()

    # Re-running changes nothing.
    assert migration.main([str(root)]) == 0
    store = StateStore(root / "botmgr.db")
    assert [r.release_id for r in store.list_releases("alpha")] == [
        r.release_id for r in records
    ]
    store.close()
