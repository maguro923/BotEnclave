"""Per-bot system packages: Debian packages extracted into a bot-local
sysroot (SYSTEM-PACKAGES-PROPOSAL-2026-11-30, method B).

Isolation model: the panel declares a list of package names per bot.
``rebuild`` resolves the full dependency closure against an empty
dpkg status (so the sysroot is self-contained and host package
changes can never break a bot), downloads the .deb files as the
manager user (no root, no maintainer scripts ever run — that is the
point of the method), extracts them into ``bots/<bot>/sysroot/``, and
the launcher shim prepends the sysroot to PATH / LD_LIBRARY_PATH /
XDG_DATA_DIRS when the bot starts. One bot's sysroot is invisible to
every other bot, and different bots may hold different versions of
the same tool.

Packages whose data files live at compiled-in absolute paths may
need a per-application environment variable (the classic example is
cowsay's COWPATH); that is a known limit of extraction-based
installs, shared with Heroku's apt buildpack (which uses the same
empty-status closure), and the reason the proposal keeps a
bubblewrap mode as a future escalation.

The sysroot is rebuilt from the declared list on every change, so
removing a name really removes its files. A failed rebuild leaves the
previous sysroot untouched.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

from botmgr import pkgstore

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]*[a-z0-9+]$|^[a-z0-9]$")
MAX_NAME_LENGTH = 64
# A first-run update fetches the full index set; on a slow mirror
# that alone can take several minutes (observed on a real install),
# so the update gets the same budget as the download.
UPDATE_TIMEOUT_SECONDS = 900
DOWNLOAD_TIMEOUT_SECONDS = 900
LISTS_MAX_AGE_SECONDS = 3600

MANIFEST_NAME = "manifest.json"


class SyspackageError(Exception):
    """Raised when a system package name is not acceptable."""


def validate_name(name: str) -> str:
    cleaned = name.strip()
    if len(cleaned) > MAX_NAME_LENGTH or _NAME_RE.match(cleaned) is None:
        raise SyspackageError(f"invalid system package name: {name!r}")
    return cleaned


def split_names(text: str) -> list[str]:
    parts = re.split(r"[\s,、，]+", text.strip())
    return [part for part in parts if part]


def bot_dir(root: Path, bot: str) -> Path:
    return root / "bots" / bot


def sysroot_dir(root: Path, bot: str) -> Path:
    """The manager-owned sysroot base (created by the helper's
    ensure_layout, like releases/: the bot folder itself is bot-owned
    and the manager cannot create directories in it)."""
    return bot_dir(root, bot) / "sysroot"


def tree_dir(root: Path, bot: str) -> Path:
    """The extracted package tree inside the sysroot base; this is
    what PATH / LD_LIBRARY_PATH point into."""
    return sysroot_dir(root, bot) / "tree"


def manifest_path(root: Path, bot: str) -> Path:
    return sysroot_dir(root, bot) / MANIFEST_NAME


def list_installed(root: Path, bot: str) -> list[dict[str, str]]:
    try:
        data = json.loads(manifest_path(root, bot).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    packages = data.get("packages") if isinstance(data, dict) else None
    if not isinstance(packages, list):
        return []
    return [
        {"name": str(item.get("name", "")), "version": str(item.get("version", ""))}
        for item in packages
        if isinstance(item, dict)
    ]


def _apt_dirs(root: Path) -> tuple[Path, Path]:
    state = root / ".apt-state"
    (state / "lists" / "partial").mkdir(parents=True, exist_ok=True)
    return state, state / "status"


def _apt_options(root: Path, cache: Path, *, force_ipv4: bool = False) -> list[str]:
    state, status = _apt_dirs(root)
    user = os.environ.get("USER") or Path.home().name
    options = [
        "-o", f"Dir::State={state}",
        "-o", f"Dir::State::status={status}",
        "-o", f"Dir::Cache={cache}",
        "-o", f"APT::Sandbox::User={user}",
        # Resolving a .deb closure needs only the Packages indexes.
        # Translations, AppStream data (DEP-11) and the
        # command-not-found index roughly double a first update's
        # fetch volume without contributing anything here.
        "-o", "Acquire::Languages=none",
        *(
            opt
            for target in _SKIPPED_INDEX_TARGETS
            for opt in (
                "-o",
                f"Acquire::IndexTargets::deb::{target}::DefaultEnabled=false",
            )
        ),
        # A stalled source should give up within a minute, not after
        # apt's default 120 seconds per attempt (times 3 retries,
        # serialized per host).
        "-o", "Acquire::http::Timeout=60",
        "-o", "Acquire::https::Timeout=60",
    ]
    if force_ipv4:
        # Set by _maybe_update when the default address family did
        # not complete: apt's happy-eyeballs fallback covers connect
        # failures but not stalls after connect, and a host with a
        # degraded IPv6 path can otherwise lose every source.
        options += ["-o", "Acquire::ForceIPv4=true"]
    return options


Emit = Callable[[str], None]

_SKIPPED_INDEX_TARGETS = (
    "DEP-11",
    "DEP-11-icons",
    "DEP-11-icons-small",
    "DEP-11-icons-large",
    "DEP-11-icons-hidpi",
    "DEP-11-icons-large-hidpi",
    "CNF",
)


def _run(
    args: list[str],
    timeout: int,
    env: dict[str, str],
    emit: Emit | None = None,
) -> subprocess.CompletedProcess[str]:
    if emit is None:
        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=env,
        )
    proc = subprocess.Popen(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
    )
    lines: list[str] = []
    started = time.monotonic()
    assert proc.stdout is not None
    for line in proc.stdout:
        lines.append(line)
        emit(line)
        if time.monotonic() - started > timeout:
            proc.kill()
            proc.wait()
            raise subprocess.TimeoutExpired(args, timeout)
    proc.wait()
    return subprocess.CompletedProcess(args, proc.returncode, "".join(lines), "")


def _prepare_status(root: Path) -> None:
    """Ensure the private apt state dir holds an (empty) dpkg status
    file. Pointing apt at it keeps every lock and write inside the
    data root (the host's /var/lib/dpkg is never touched) and makes
    the closure self-contained: apt resolves as if nothing were
    installed, so the sysroot carries the full dependency set."""
    _state, status = _apt_dirs(root)
    status.touch(exist_ok=True)


def _indexes_present(root: Path) -> bool:
    """Whether the private lists hold at least one Packages index.

    apt-get update exits 0 even when some sources failed (warnings
    only), so its exit code cannot prove the indexes are usable; the
    files themselves are the evidence."""
    state, _status = _apt_dirs(root)
    lists = state / "lists"
    if not lists.is_dir():
        return False
    return any(
        child.is_file() and "_binary-" in child.name and "_Packages" in child.name
        for child in lists.iterdir()
    )


def _update_once(
    root: Path,
    cache: Path,
    env: dict[str, str],
    *,
    force_ipv4: bool,
    emit: Emit | None,
) -> bool:
    try:
        proc = _run(
            ["apt-get", *_apt_options(root, cache, force_ipv4=force_ipv4), "update"],
            UPDATE_TIMEOUT_SECONDS,
            env,
            emit,
        )
    except subprocess.TimeoutExpired:
        return False
    return proc.returncode == 0 and _indexes_present(root)


def _maybe_update(
    root: Path, env: dict[str, str], notes: list[str], emit: Emit | None = None
) -> bool:
    """Refresh the private package lists when stale.

    Returns True when the download step should also pin IPv4: the
    first update attempt did not complete (the adaptive fallback —
    see _apt_options). A failed update is not fatal by itself: the
    cached lists, if any, still serve the rebuild, so failures are
    recorded in notes and the caller carries on."""
    state, _status = _apt_dirs(root)
    lists = state / "lists"
    newest = 0.0
    if lists.is_dir():
        for child in lists.iterdir():
            if child.is_file():
                newest = max(newest, child.stat().st_mtime)
    if (
        newest
        and time.time() - newest < LISTS_MAX_AGE_SECONDS
        and _indexes_present(root)
    ):
        return False
    cache = root / ".apt-work" / "update-cache"
    (cache / "archives" / "partial").mkdir(parents=True, exist_ok=True)
    if _update_once(root, cache, env, force_ipv4=False, emit=emit):
        return False
    notes.append("apt-get update did not complete; retrying over IPv4")
    if emit is not None:
        emit("apt-get update did not complete; retrying over IPv4\n")
    if _update_once(root, cache, env, force_ipv4=True, emit=emit):
        return True
    notes.append("apt-get update failed; using cached package lists")
    return True


def _deb_field(deb: Path, field: str) -> str:
    proc = subprocess.run(
        ["dpkg-deb", "-f", str(deb), field],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return proc.stdout.strip()


def _strip_privilege_bits(tree: Path) -> None:
    """Extracted files are manager-owned and only ever read/executed
    by the bot, but drop setuid/setgid bits anyway: nothing in a
    sysroot may gain privilege from them."""
    for dirpath, _dirnames, filenames in os.walk(tree):
        for name in filenames:
            path = Path(dirpath) / name
            try:
                mode = path.lstat().st_mode
                if mode & 0o6000 and not path.is_symlink():
                    path.chmod(mode & ~0o6000)
            except OSError:
                continue


def rebuild(
    root: Path, bot: str, names: list[str], emit: Emit | None = None
) -> tuple[bool, str]:
    """Rebuild the bot's sysroot from the declared package names.

    Returns (ok, output). On failure the previous sysroot and
    manifest are left exactly as they were. When emit is given, the
    apt output is streamed to it line by line as it happens (the
    panel's live install log)."""
    names = sorted({validate_name(name) for name in names})
    base = sysroot_dir(root, bot)
    target = tree_dir(root, bot)
    manifest = manifest_path(root, bot)
    if not names:
        shutil.rmtree(target, ignore_errors=True)
        manifest.unlink(missing_ok=True)
        return True, "system packages cleared"
    if not base.is_dir():
        return False, "the sysroot directory has not been prepared for this bot"
    env = dict(os.environ)
    notes: list[str] = []
    _prepare_status(root)
    force_ipv4 = _maybe_update(root, env, notes, emit)
    work = root / ".apt-work" / f"{bot}-{os.getpid()}"
    cache = work / "cache"
    (cache / "archives" / "partial").mkdir(parents=True, exist_ok=True)
    staging = base / ".staging"
    try:
        try:
            proc = _run(
                [
                    "apt-get",
                    *_apt_options(root, cache, force_ipv4=force_ipv4),
                    "install",
                    "--download-only",
                    "-y",
                    "--no-install-recommends",
                    *names,
                ],
                DOWNLOAD_TIMEOUT_SECONDS,
                env,
                emit,
            )
        except subprocess.TimeoutExpired:
            return False, f"apt-get timed out after {DOWNLOAD_TIMEOUT_SECONDS}s"
        if proc.returncode != 0:
            detail = (proc.stderr + proc.stdout).strip()
            return False, detail[-4000:] or "apt-get download failed"
        debs = sorted((cache / "archives").glob("*.deb"))
        if not debs:
            return False, "apt-get reported success but downloaded nothing"
        packages: list[dict[str, str]] = []
        if emit is not None:
            emit(f"extracting {len(debs)} packages into the sysroot\n")
        shutil.rmtree(staging, ignore_errors=True)
        staging.mkdir(parents=True)
        for deb in debs:
            extracted = subprocess.run(
                ["dpkg-deb", "-x", str(deb), str(staging)],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            if extracted.returncode != 0:
                return False, f"dpkg-deb -x {deb.name}: {extracted.stderr.strip()}"
            packages.append(
                {
                    "name": _deb_field(deb, "Package"),
                    "version": _deb_field(deb, "Version"),
                }
            )
        _strip_privilege_bits(staging)
        # Identical files across bots share one physical copy in
        # the content-addressed store; the tree keeps hardlinks, so
        # its layout (and the launcher's view of it) is unchanged.
        try:
            pkgstore.intern_tree(root, staging)
        except OSError as exc:
            return False, f"could not intern the sysroot files: {exc}"
        old = base / ".old"
        shutil.rmtree(old, ignore_errors=True)
        if target.exists():
            target.rename(old)
        staging.rename(target)
        shutil.rmtree(old, ignore_errors=True)
        manifest.write_text(
            json.dumps(
                {"requested": names, "packages": packages, "built_at": time.time()},
                indent=1,
            )
            + "\n",
            encoding="utf-8",
        )
        output = "\n".join(
            notes + [f"installed {len(packages)} packages into the sysroot"]
        )
        # Reclaim store entries the swap just orphaned. A sweep
        # failure never fails the rebuild that already succeeded.
        try:
            pkgstore.sweep(root)
        except OSError:
            pass
        return True, output
    finally:
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(staging, ignore_errors=True)


def _multiarch() -> str:
    machine = os.uname().machine
    return f"{machine}-linux-gnu"


def env_for(sysroot: Path) -> dict[str, str]:
    """PATH / library / data prefixes a sysroot contributes, as
    separate values the caller merges into the process environment.
    Only directories that exist are included."""
    if not sysroot.is_dir():
        return {}
    result: dict[str, str] = {}
    path_dirs = [
        sysroot / "usr" / "bin",
        sysroot / "usr" / "games",
        sysroot / "bin",
    ]
    paths = [str(d) for d in path_dirs if d.is_dir()]
    if paths:
        result["PATH"] = ":".join(paths)
    lib_dirs = [
        sysroot / "usr" / "lib" / _multiarch(),
        sysroot / "usr" / "lib",
        sysroot / "lib" / _multiarch(),
        sysroot / "lib",
    ]
    libs = [str(d) for d in lib_dirs if d.is_dir()]
    if libs:
        result["LD_LIBRARY_PATH"] = ":".join(libs)
    share = sysroot / "usr" / "share"
    if share.is_dir():
        result["XDG_DATA_DIRS"] = str(share)
    return result


def sysroot_env(bot_home: Path) -> dict[str, str]:
    """The raw sysroot prefixes for a bot home (bots/<bot>); see
    merge_env for applying them to a process environment."""
    return env_for(bot_home / "sysroot" / "tree")


def merge_env(base: dict[str, str], bot_home: Path) -> dict[str, str]:
    """Return a copy of base with the bot's sysroot prefixes applied:
    PATH and XDG_DATA_DIRS are prepended to their current values (with
    the conventional defaults when unset), LD_LIBRARY_PATH is set to
    the sysroot's library dirs plus any existing value."""
    extra = sysroot_env(bot_home)
    if not extra:
        return dict(base)
    merged = dict(base)
    if "PATH" in extra:
        path_base = merged.get("PATH") or os.defpath
        merged["PATH"] = f"{extra['PATH']}:{path_base}"
    if "LD_LIBRARY_PATH" in extra:
        lib_base = merged.get("LD_LIBRARY_PATH")
        merged["LD_LIBRARY_PATH"] = (
            f"{extra['LD_LIBRARY_PATH']}:{lib_base}"
            if lib_base
            else extra["LD_LIBRARY_PATH"]
        )
    if "XDG_DATA_DIRS" in extra:
        xdg_base = merged.get("XDG_DATA_DIRS") or "/usr/local/share:/usr/share"
        merged["XDG_DATA_DIRS"] = f"{extra['XDG_DATA_DIRS']}:{xdg_base}"
    return merged
