#!/usr/bin/env python3
"""Migrate release storage to manifests + content-addressed blobs.

Releases written by older versions are full copies of the bot's
tree under ``releases/<timestamp-id>/``. This one-off migration
converts each archive in place: the tree's files move into the
bot's ``blobs/`` store under their SHA-256 (identical contents are
kept once), the archive keeps a ``manifest.json`` next to its
``packages.txt``/``release.json``, and every release record is
renamed to the hash-based id the current code derives (creation
time stays as data on the record). Deploy logs follow the rename.

Each converted archive is verified before its files are removed:
the manifest is materialized into a scratch tree and the rebuilt
tree's hash must equal the original's.

Run it with the manager stopped, as a user who can read every bot
file (root on a standard install):

    systemctl stop botenclave
    python3 scripts/migrate_release_storage.py /srv/botenclave
    systemctl start botenclave

The store database is copied to ``botmgr.db.bak-migration-<time>``
first. ``--dry-run`` reports what would happen without writing.
Re-running is safe: converted archives and renamed records are
recognized and skipped.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from botmgr import relstore

_HEX = set("0123456789abcdef")


def _is_hash_id(release_id: str) -> bool:
    return len(release_id) == 16 and all(c in _HEX for c in release_id)


def _tree_bytes(directory: Path) -> int:
    total = 0
    for path in directory.rglob("*"):
        if path.is_file() and not path.is_symlink():
            total += path.stat().st_size
    return total


def convert_archive(bot_dir: Path, release_id: str, *, dry_run: bool) -> str:
    """Convert one full-copy archive to a manifest. Returns the
    archive's tree hash."""
    release_dir = bot_dir / "releases" / release_id
    blobs_dir = bot_dir / "blobs"
    entries, tree_hash = relstore.scan_tree(release_dir, archive=True)
    if dry_run:
        return tree_hash
    blobs_dir.mkdir(parents=True, exist_ok=True)
    for entry in entries:
        if entry["kind"] == "file":
            relstore.store_blob(
                blobs_dir, release_dir / str(entry["path"]), str(entry["sha256"])
            )
    relstore.write_manifest(release_dir, entries, tree_hash)
    # Verify before deleting anything: rebuild the tree from the
    # manifest and blobs and compare hashes.
    with tempfile.TemporaryDirectory(dir=bot_dir) as scratch:
        rebuilt = Path(scratch) / "tree"
        relstore.materialize(release_dir, blobs_dir, rebuilt)
        _entries, rebuilt_hash = relstore.scan_tree(rebuilt, archive=False)
    if rebuilt_hash != tree_hash:
        raise RuntimeError(
            f"verification failed for {release_id}: rebuilt tree differs"
        )
    for entry in sorted(entries, key=lambda e: -str(e["path"]).count("/")):
        path = release_dir / str(entry["path"])
        if entry["kind"] in ("file", "link"):
            path.unlink(missing_ok=True)
        elif entry["kind"] == "dir":
            try:
                path.rmdir()
            except OSError:
                pass
    return tree_hash


def migrate_bot(root: Path, conn: sqlite3.Connection, bot: str, *, dry_run: bool) -> None:
    bot_dir = root / "bots" / bot
    releases_dir = bot_dir / "releases"
    rows = conn.execute(
        "SELECT release_id, created_at, active FROM releases WHERE bot_id = ?",
        (bot,),
    ).fetchall()
    if not rows:
        return
    before = _tree_bytes(releases_dir) if releases_dir.is_dir() else 0
    converted = 0
    renamed = 0
    tree_hashes: dict[str, str] = {}
    for release_id, created_at, active in rows:
        release_dir = releases_dir / release_id
        if active:
            current = bot_dir / "current"
            if current.is_dir():
                _e, tree_hashes[release_id] = relstore.scan_tree(
                    current, archive=False
                )
            else:
                tree_hashes[release_id] = hashlib.sha256(
                    release_id.encode()
                ).hexdigest()
            continue
        if not release_dir.is_dir():
            print(f"  {bot}/{release_id}: archive files missing, record kept")
            tree_hashes[release_id] = hashlib.sha256(release_id.encode()).hexdigest()
            continue
        stored = relstore.manifest_tree_hash(release_dir)
        if stored is not None:
            tree_hashes[release_id] = stored
        else:
            tree_hashes[release_id] = convert_archive(
                bot_dir, release_id, dry_run=dry_run
            )
            converted += 1
    for release_id, created_at, _active in rows:
        if _is_hash_id(release_id):
            continue
        new_id = relstore.derive_release_id(
            tree_hashes[release_id], float(created_at), release_id
        )
        renamed += 1
        if dry_run:
            print(f"  {bot}: {release_id} -> {new_id}")
            continue
        conn.execute(
            "UPDATE releases SET release_id = ? WHERE bot_id = ? AND release_id = ?",
            (new_id, bot, release_id),
        )
        old_dir = releases_dir / release_id
        if old_dir.is_dir():
            old_dir.replace(releases_dir / new_id)
        for log_path in (
            bot_dir / "logs" / f"{release_id}.deploy.log",
            releases_dir / f"{release_id}.deploy.log",
        ):
            if log_path.is_file():
                log_path.replace(log_path.with_name(f"{new_id}.deploy.log"))
    if not dry_run:
        conn.commit()
    after = 0
    if releases_dir.is_dir():
        after += _tree_bytes(releases_dir)
    blobs_dir = bot_dir / "blobs"
    if blobs_dir.is_dir():
        after += _tree_bytes(blobs_dir)
    print(
        f"  {bot}: {converted} archive(s) converted, {renamed} record(s) "
        f"renamed, release storage {before} -> {after} bytes"
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="the manager's data root")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    root: Path = args.root
    db_path = root / "botmgr.db"
    if not db_path.is_file():
        print(f"no store database at {db_path}", file=sys.stderr)
        return 2
    if not args.dry_run:
        backup = root / f"botmgr.db.bak-migration-{int(time.time())}"
        shutil.copy2(db_path, backup)
        print(f"database backup: {backup}")
    conn = sqlite3.connect(db_path)
    try:
        bots = [
            row[0]
            for row in conn.execute("SELECT DISTINCT bot_id FROM releases")
        ]
        for bot in bots:
            migrate_bot(root, conn, bot, dry_run=args.dry_run)
    finally:
        conn.close()
    print("done" if not args.dry_run else "dry run done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
