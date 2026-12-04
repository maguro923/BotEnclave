"""The shared system-package store: content-addressed interning,
hardlink sharing between bots' sysroots, sweeping, and
dedup-aware disk accounting."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from botmgr import pkgstore
from botmgr.helperd import SystemExecutor


def _tree(base: Path, files: dict[str, tuple[bytes, int]]) -> Path:
    tree = base / "tree"
    for rel, (content, mode) in files.items():
        path = tree / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        path.chmod(mode)
    return tree


def _inode(path: Path) -> tuple[int, int]:
    info = path.lstat()
    return info.st_dev, info.st_ino


def test_intern_shares_identical_files_between_trees(tmp_path: Path) -> None:
    shared = b"library-bytes" * 100
    a = _tree(tmp_path / "a", {"usr/lib/libx.so": (shared, 0o644),
                               "usr/bin/only-a": (b"a", 0o755)})
    b = _tree(tmp_path / "b", {"usr/lib/libx.so": (shared, 0o644),
                               "usr/bin/only-b": (b"b", 0o755)})
    _interned_a, reused_a = pkgstore.intern_tree(tmp_path, a)
    interned_b, reused_b = pkgstore.intern_tree(tmp_path, b)
    assert reused_a == 0  # everything was new to the store
    assert interned_b == 2 and reused_b == len(shared)
    # The shared file is one inode, reachable from both trees and
    # from the store; the unique files stay unique.
    assert _inode(a / "usr/lib/libx.so") == _inode(b / "usr/lib/libx.so")
    assert (a / "usr/lib/libx.so").lstat().st_nlink == 3
    assert _inode(a / "usr/bin/only-a") != _inode(b / "usr/bin/only-b")
    assert (a / "usr/lib/libx.so").read_bytes() == shared


def test_intern_never_merges_different_content_or_modes(tmp_path: Path) -> None:
    a = _tree(tmp_path / "a", {"f": (b"same", 0o644)})
    pkgstore.intern_tree(tmp_path, a)
    # Same bytes but a different mode: not linked to the 0644 entry.
    b = _tree(tmp_path / "b", {"f": (b"same", 0o600)})
    pkgstore.intern_tree(tmp_path, b)
    assert _inode(a / "f") != _inode(b / "f")
    # Different bytes: never the same inode, whatever the mode.
    c = _tree(tmp_path / "c", {"f": (b"different", 0o644)})
    pkgstore.intern_tree(tmp_path, c)
    assert _inode(a / "f") != _inode(c / "f")


def test_intern_normalizes_modes_and_leaves_symlinks_alone(
    tmp_path: Path,
) -> None:
    tree = _tree(tmp_path / "a", {"w": (b"writable", 0o664),
                                  "suid": (b"s", 0o4755)})
    (tree / "link").symlink_to("w")
    pkgstore.intern_tree(tmp_path, tree)
    # Group write and setuid bits are gone from the shared inodes.
    for name in ("w", "suid"):
        mode = stat.S_IMODE((tree / name).lstat().st_mode)
        assert mode & 0o6022 == 0, oct(mode)
    assert (tree / "link").is_symlink()
    assert os.readlink(tree / "link") == "w"


def test_store_is_manager_only(tmp_path: Path) -> None:
    tree = _tree(tmp_path / "a", {"f": (b"x", 0o644)})
    pkgstore.intern_tree(tmp_path, tree)
    store = pkgstore.store_dir(tmp_path)
    assert stat.S_IMODE(store.lstat().st_mode) == 0o700


def test_sweep_removes_only_unreferenced_entries(tmp_path: Path) -> None:
    tree = _tree(tmp_path / "a", {"f": (b"data", 0o644)})
    pkgstore.intern_tree(tmp_path, tree)
    assert pkgstore.sweep(tmp_path) == 0  # still linked from the tree
    (tree / "f").unlink()
    assert pkgstore.sweep(tmp_path) == 1
    assert pkgstore.sweep(tmp_path) == 0  # idempotent


def test_disk_usage_attributes_shared_files_to_no_single_bot(
    tmp_path: Path,
) -> None:
    alpha = _tree(tmp_path / "bots" / "alpha" / "sysroot",
                  {"shared": (b"s" * 100, 0o644), "own": (b"o" * 10, 0o644)})
    beta = _tree(tmp_path / "bots" / "beta" / "sysroot",
                 {"shared": (b"s" * 100, 0o644)})
    pkgstore.intern_tree(tmp_path, alpha)
    executor = SystemExecutor(tmp_path)
    # Sole user so far: alpha carries the shared file's bytes too.
    assert executor.disk_usage("alpha") == 110
    pkgstore.intern_tree(tmp_path, beta)
    # Now the content is shared: it counts toward neither bot, and
    # each bot's figure is what deleting it would actually free.
    assert executor.disk_usage("alpha") == 10
    assert executor.disk_usage("beta") == 0
