"""Content-addressed store for system-package files.

A bot's sysroot (see syspackages.py) duplicates the dependency
closure of its packages: two bots that install the same tool carry
byte-identical copies of the same libraries. This store keeps one
physical copy of each distinct file content under
``<root>/pkgstore/<sha256>`` and turns the per-bot copies into
hardlinks to it, so a sysroot's layout is unchanged and only its
disk cost drops.

Sharing is decided per file by content hash, at the moment a bot's
own rebuild has extracted the file from a package that bot declared.
A file therefore only ever enters a sysroot through that bot's own
package list; the store supplies capacity, never content. The store
is owned by the manager and is not traversable by any bot (0700);
the shared inodes are manager-owned without bot write permission,
so no bot can alter a file another bot uses. Entries whose link
count falls back to the store's own name are swept after rebuilds.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

_CHUNK = 1024 * 1024
_LOCK_NAME = ".lock"


def store_dir(root: Path) -> Path:
    return root / "pkgstore"


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _shared_mode(mode: int) -> int:
    """The mode a shared inode carries: no privilege bits, and no
    group/other write — a shared file is read/execute-only for
    everyone but its manager owner."""
    return stat.S_IMODE(mode) & ~0o6000 & ~0o022


@contextmanager
def _locked(root: Path) -> Iterator[Path]:
    store = store_dir(root)
    store.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(store / _LOCK_NAME, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield store
    finally:
        os.close(fd)


def _replace_with_link(entry: Path, path: Path) -> bool:
    """Swap the regular file at *path* for a hardlink to *entry*.

    Links via a temporary name in the same directory and renames it
    over the original, so a failure never loses the original file.
    Returns False when the two paths live on different filesystems
    (the caller then simply keeps the private copy)."""
    tmp = path.with_name(f"{path.name}.pkgstore-tmp-{os.getpid()}")
    try:
        os.link(entry, tmp)
    except OSError as exc:
        if exc.errno == errno.EXDEV:
            return False
        raise
    os.replace(tmp, path)
    return True


def intern_tree(root: Path, tree: Path) -> tuple[int, int]:
    """Move a tree's file contents into the store, leaving hardlinks.

    Walks *tree* (a freshly extracted sysroot staging tree, owned by
    the manager) and, for each regular file, publishes its content
    under its SHA-256 if new, or replaces the copy with a link to
    the existing entry when the modes agree. Symlinks and special
    files are left alone. Returns (files interned, bytes of copies
    dropped because the content already existed)."""
    interned = 0
    reused_bytes = 0
    with _locked(root) as store:
        for dirpath, _dirnames, filenames in os.walk(tree, followlinks=False):
            for name in filenames:
                path = Path(dirpath) / name
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    continue
                mode = _shared_mode(info.st_mode)
                if stat.S_IMODE(info.st_mode) != mode:
                    path.chmod(mode)
                digest = _hash_file(path)
                entry = store / digest
                try:
                    entry_info = entry.lstat()
                except FileNotFoundError:
                    entry_info = None
                if entry_info is None:
                    try:
                        os.link(path, entry)
                        interned += 1
                        continue
                    except FileExistsError:
                        entry_info = entry.lstat()
                    except OSError as exc:
                        if exc.errno == errno.EXDEV:
                            continue
                        raise
                if (entry_info.st_dev, entry_info.st_ino) == (
                    info.st_dev,
                    info.st_ino,
                ):
                    interned += 1
                    continue
                if stat.S_IMODE(entry_info.st_mode) != mode:
                    continue  # same bytes, different mode: keep the copy
                if _replace_with_link(entry, path):
                    interned += 1
                    reused_bytes += info.st_size
    return interned, reused_bytes


def sweep(root: Path) -> int:
    """Remove store entries no sysroot links to any more.

    An entry still in use has a link count above one (the store's
    own name plus at least one sysroot name). Runs under the same
    lock as publishing, so an entry being interned is never swept
    from under a rebuild. Returns the number of entries removed."""
    removed = 0
    with _locked(root) as store:
        for entry in store.iterdir():
            if entry.name == _LOCK_NAME:
                continue
            try:
                info = entry.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                entry.unlink()
                removed += 1
    return removed


def store_inodes(root: Path) -> set[tuple[int, int]]:
    """The (device, inode) set of the store's entries, for
    dedup-aware disk accounting."""
    inodes: set[tuple[int, int]] = set()
    try:
        names = os.listdir(store_dir(root))
    except OSError:
        return inodes
    for name in names:
        if name == _LOCK_NAME:
            continue
        try:
            info = os.lstat(store_dir(root) / name)
        except OSError:
            continue
        inodes.add((info.st_dev, info.st_ino))
    return inodes
