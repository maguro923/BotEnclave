"""Content-addressed release storage.

An archived release is a manifest plus a per-bot blob store, not a
copy of the tree: the manifest (``releases/<id>/manifest.json``)
lists every file, directory and symlink of the tree with each
file's SHA-256, and the file contents live once in ``blobs/``,
named by their hash. A new archive therefore costs only the bytes
of the files that actually changed since the previous one, and a
release stays independently reconstructible — its manifest is
complete, never a delta against a parent that could be lost.
Materializing verifies every blob against the manifest, so a
corrupted or tampered blob fails the rollback loudly instead of
deploying damaged code.

Trees are scanned with the same exclusions everywhere (the venv,
the dotenv secrets file and bytecode caches never take part), and
the tree hash uses the canonical form the fingerprint check has
always used, so a manifest's hash compares equal to a live tree's
fingerprint exactly when their contents match.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from pathlib import Path

SKIP_NAMES = frozenset({".venv", ".env", "__pycache__"})
BOOKKEEPING = frozenset({"packages.txt", "release.json", "manifest.json"})
MANIFEST_NAME = "manifest.json"
_CHUNK = 65536


def _file_digest(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _describe(entry: dict[str, object]) -> str:
    kind = entry["kind"]
    if kind == "dir":
        return "D"
    if kind == "link":
        return f"L:{entry['target']}"
    return f"F:{entry['size']}:{entry['sha256']}"


def tree_hash_of(entries: list[dict[str, object]]) -> str:
    outer = hashlib.sha256()
    for entry in entries:
        outer.update(str(entry["path"]).encode())
        outer.update(b"\0")
        outer.update(_describe(entry).encode())
        outer.update(b"\n")
    return outer.hexdigest()


def scan_tree(tree: Path, *, archive: bool) -> tuple[list[dict[str, object]], str]:
    """List a tree's entries (in canonical walk order) and its tree
    hash. ``archive`` additionally skips the release bookkeeping
    files at the tree's root."""
    entries: list[dict[str, object]] = []

    def walk(directory: Path, rel: str) -> None:
        for entry in sorted(os.scandir(directory), key=lambda e: e.name):
            if entry.name in SKIP_NAMES:
                continue
            if archive and not rel and entry.name in BOOKKEEPING:
                continue
            path = f"{rel}/{entry.name}" if rel else entry.name
            if entry.is_symlink():
                entries.append(
                    {"path": path, "kind": "link", "target": os.readlink(entry.path)}
                )
            elif entry.is_dir(follow_symlinks=False):
                entries.append({"path": path, "kind": "dir"})
                walk(Path(entry.path), path)
            elif entry.is_file(follow_symlinks=False):
                digest, size = _file_digest(Path(entry.path))
                entries.append(
                    {"path": path, "kind": "file", "sha256": digest, "size": size}
                )

    walk(tree, "")
    return entries, tree_hash_of(entries)


def store_blob(blobs_dir: Path, source: Path, digest: str) -> Path:
    """Copy ``source`` into the blob store under its hash, unless it
    is already there. The copy goes through a temporary name and an
    atomic rename, and its content is re-hashed on the way in: the
    blob only lands under a name its bytes actually hash to."""
    target = blobs_dir / digest
    if target.exists():
        return target
    blobs_dir.mkdir(parents=True, exist_ok=True)
    tmp = blobs_dir / f".tmp-{os.urandom(6).hex()}"
    try:
        actual = hashlib.sha256()
        with open(source, "rb") as fh, open(tmp, "wb") as out:
            for chunk in iter(lambda: fh.read(_CHUNK), b""):
                actual.update(chunk)
                out.write(chunk)
        if actual.hexdigest() != digest:
            raise ValueError(f"file changed while being archived: {source}")
        os.replace(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return target


def archive_tree(
    tree: Path, blobs_dir: Path
) -> tuple[list[dict[str, object]], str, list[Path]]:
    """Scan a live tree and store every file's content in the blob
    store. Returns the manifest entries, their tree hash, and the
    blob paths that were newly written (for ownership fixups)."""
    entries, _ = scan_tree(tree, archive=False)
    new_blobs: list[Path] = []
    for entry in entries:
        if entry["kind"] != "file":
            continue
        digest = str(entry["sha256"])
        if not (blobs_dir / digest).exists():
            new_blobs.append(
                store_blob(blobs_dir, tree / str(entry["path"]), digest)
            )
    return entries, tree_hash_of(entries), new_blobs


def write_manifest(
    release_dir: Path, entries: list[dict[str, object]], tree_hash: str
) -> None:
    payload = {"version": 1, "tree_hash": tree_hash, "entries": entries}
    (release_dir / MANIFEST_NAME).write_text(
        json.dumps(payload, indent=1, sort_keys=True), encoding="utf-8"
    )


def read_manifest(release_dir: Path) -> dict[str, object] | None:
    path = release_dir / MANIFEST_NAME
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        return None
    return data


def manifest_tree_hash(release_dir: Path) -> str | None:
    data = read_manifest(release_dir)
    if data is None:
        return None
    value = data.get("tree_hash")
    return value if isinstance(value, str) else None


def _check_entry_path(path: object) -> str:
    if not isinstance(path, str) or not path or path.startswith("/"):
        raise ValueError(f"unsafe manifest path: {path!r}")
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"unsafe manifest path: {path!r}")
    return path


def materialize(release_dir: Path, blobs_dir: Path, dest: Path) -> None:
    """Rebuild the tree a manifest describes into ``dest`` (created
    fresh). Every file's blob is hash-verified as it is copied."""
    data = read_manifest(release_dir)
    if data is None:
        raise ValueError(f"no manifest in {release_dir}")
    entries = data["entries"]
    assert isinstance(entries, list)
    dest.mkdir(parents=True, exist_ok=False)
    for entry in entries:
        if not isinstance(entry, dict):
            raise TypeError("malformed manifest entry")
        path = _check_entry_path(entry.get("path"))
        target = dest / path
        kind = entry.get("kind")
        if kind == "dir":
            target.mkdir(parents=True, exist_ok=True)
        elif kind == "link":
            link_target = entry.get("target")
            if not isinstance(link_target, str):
                raise ValueError(f"malformed link entry: {path}")
            target.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(link_target, target)
        elif kind == "file":
            digest = entry.get("sha256")
            if not isinstance(digest, str):
                raise ValueError(f"malformed file entry: {path}")
            blob = blobs_dir / digest
            if not blob.is_file():
                raise ValueError(f"missing blob {digest} for {path}")
            target.parent.mkdir(parents=True, exist_ok=True)
            actual = hashlib.sha256()
            with open(blob, "rb") as fh, open(target, "wb") as out:
                for chunk in iter(lambda: fh.read(_CHUNK), b""):
                    actual.update(chunk)
                    out.write(chunk)
            if actual.hexdigest() != digest:
                raise ValueError(f"blob {digest} failed verification for {path}")
            size = entry.get("size")
            if isinstance(size, int) and target.stat().st_size != size:
                raise ValueError(f"blob {digest} has the wrong size for {path}")
        else:
            raise ValueError(f"unknown manifest entry kind: {kind!r}")


def derive_release_id(tree_hash: str, created_at: float, salt: str) -> str:
    """A release's public name: a hash, with the creation time kept
    as separate data on the record. The salt keeps two releases of
    identical content (a redeploy of the same tree) distinct."""
    material = f"{tree_hash}:{created_at:.6f}:{salt}"
    return hashlib.sha256(material.encode()).hexdigest()[:16]


def copy_legacy_archive(source: Path, dest: Path) -> None:
    """Fallback for archives written before manifests existed (a
    full tree copy): copy the tree, skipping bookkeeping files."""
    def ignore(_dir: str, names: list[str]) -> set[str]:
        skipped = {name for name in names if name == "__pycache__"}
        if Path(_dir) == source:
            skipped |= {"packages.txt", "release.json"} & set(names)
        return skipped

    shutil.copytree(source, dest, symlinks=True, ignore=ignore)
