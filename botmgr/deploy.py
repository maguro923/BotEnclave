"""Deploy pipeline (PLAN sections 2.6, 3.4): fetch, verify, build the
new state in a staging tree with its own ``.venv``, archive the outgoing
``current/``, swap the trees.

A bot's live state is the real directory ``current/``; ``releases/``
holds the archived previous states, each a manifest over the bot's
content-addressed blob store (plus a ``packages.txt`` freeze), which
is what makes a rollback possible: a rollback is a deploy whose
source is an archive. Archives are never deleted. The heavy work
runs in a worker subprocess (``python -m botmgr.deploy``) so a hung
clone cannot stall the manager; the worker streams its output to
the state's deploy log and reports back through a result JSON. The
pip installs themselves run as the bot's OS user through the
privileged helper (pip builds sdists by executing their setup code,
which must never happen with the manager's privileges). The manager
side does the bookkeeping and the swap: store records, archiving,
the supervisor's launch config, restarts.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

from botmgr import relstore
from botmgr.helper import HelperClient
from botmgr.launcher import LaunchConfig, expand_command
from botmgr.pythons import managed_dir, resolve_interpreter
from botmgr.store import ReleaseRecord, StateStore
from botmgr.supervisor import Supervisor

ENTRY_CANDIDATES = ("main.py", "bot.py", "app.py", "run.py")
MAX_ZIP_MEMBERS = 10_000
MAX_ZIP_TOTAL_BYTES = 200 * 1024 * 1024
# Longer than the sum of the worker's stage budgets (clone 600s +
# compile 60s + venv 300s), or a slow-but-legitimate deploy would be
# killed mid-build. (The pip phase runs afterwards, through the
# helper, under its own timeout.)
WORKER_TIMEOUT_SECONDS = 2000
_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")


class DeployError(Exception):
    """A deploy or rollback failed; the previous release stays active."""


def validate_git_url(url: str) -> str:
    """Scheme allowlist + option-injection guard (PLAN 3.4). Credentials
    embedded in https URLs are accepted here and are the caller's job to
    store encrypted and keep out of logs and audit details."""
    if not isinstance(url, str) or not url or len(url) > 2048:
        raise DeployError("invalid git URL")
    if any(ch.isspace() or ord(ch) < 0x20 for ch in url):
        raise DeployError("invalid git URL")
    if url.startswith("-"):
        raise DeployError("invalid git URL")
    if url.startswith(("https://", "ssh://")):
        return url
    if url.startswith("git@") and ":" in url[4:]:
        return url
    raise DeployError("git URL scheme must be https, ssh, or git@")


def validate_branch(branch: str | None) -> str | None:
    if branch is None:
        return None
    if (
        not _BRANCH_RE.match(branch)
        or ".." in branch
        or branch.endswith(("/", ".lock"))
    ):
        raise DeployError(f"invalid branch name: {branch!r}")
    return branch


def new_release_id() -> str:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    return f"{stamp}-{os.urandom(2).hex()}"


def detect_entry(release_dir: Path) -> str:
    for candidate in ENTRY_CANDIDATES:
        if (release_dir / candidate).is_file():
            return candidate
    scripts = sorted(p.name for p in release_dir.glob("*.py") if p.is_file())
    if len(scripts) == 1:
        return scripts[0]
    raise DeployError(
        "no entry file found (looked for main.py, bot.py, app.py, run.py)"
    )


# ---------------------------------------------------------------------------
# Worker side (runs as a subprocess; functions take an open log stream)
# ---------------------------------------------------------------------------


def _redact_url(url: str) -> str:
    from urllib.parse import urlparse, urlunparse

    parsed = urlparse(url)
    if parsed.username or parsed.password:
        host = parsed.hostname or ""
        if parsed.port:
            host = f"{host}:{parsed.port}"
        return urlunparse(parsed._replace(netloc=host))
    return url


def _child_env() -> dict[str, str]:
    # Children (git, the venv creation) must not inherit the manager's
    # PYTHONPATH: a child python would resolve the manager's own
    # packages instead of its own, leaving a bot venv silently
    # incomplete. (The helper applies the same rule to the pip runs
    # it performs as the bot user.)
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    # ssh must fail fast, never prompt: an unresponsive endpoint would
    # otherwise hold the deploy slot until the command timeout.
    env.setdefault(
        "GIT_SSH_COMMAND", "ssh -o BatchMode=yes -o ConnectTimeout=15"
    )
    return env


def _run_logged(
    argv: list[str],
    log: TextIO,
    timeout: int,
    cwd: Path | None = None,
    display: list[str] | None = None,
) -> None:
    log.write(f"$ {' '.join(display or argv)}\n")
    log.flush()
    proc = subprocess.Popen(
        argv,
        cwd=cwd,
        stdout=log,
        stderr=subprocess.STDOUT,
        env=_child_env(),
        start_new_session=True,
    )
    try:
        returncode = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        # Kill the whole process group: a surviving grandchild (an ssh
        # spawned by git, say) would outlive the deploy that owns it.
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        proc.wait()
        raise DeployError(f"command timed out after {timeout}s: {argv[0]}") from None
    if returncode != 0:
        raise DeployError(f"command failed ({returncode}): {argv[0]}")


def fetch_git(url: str, branch: str | None, dest: Path, log: TextIO) -> None:
    argv = ["git", "-c", "protocol.file.allow=never", "clone", "--depth", "1"]
    if branch:
        argv += ["--branch", branch]
    argv += [url, str(dest)]
    # The deploy log must never carry URL credentials (PLAN 3.4).
    display = [_redact_url(part) if part == url else part for part in argv]
    _run_logged(argv, log, timeout=600, display=display)
    redacted = _redact_url(url)
    if redacted != url:
        # git clone stores the full URL as remote.origin.url in
        # .git/config, and the release tree becomes readable by the
        # bot's group once published — the bot must never see the
        # owner's credentials. Rewrite the stored remote without them.
        _run_logged(
            ["git", "-C", str(dest), "remote", "set-url", "origin", redacted],
            log,
            timeout=60,
        )


def fetch_zip(zip_path: Path, dest: Path, log: TextIO) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    total = 0
    with zipfile.ZipFile(zip_path) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_MEMBERS:
            raise DeployError("zip has too many members")
        for info in infos:
            name = info.filename
            parts = [p for p in name.split("/") if p not in ("", ".")]
            if name.startswith("/") or ".." in parts:
                raise DeployError(f"unsafe path in zip: {name!r}")
            if not parts:
                continue
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                raise DeployError(f"zip contains a symlink: {name!r}")
            if info.is_dir():
                continue
            total += info.file_size
            if total > MAX_ZIP_TOTAL_BYTES:
                raise DeployError("zip expands beyond the size limit")
            target = dest.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out, length=65536)
    log.write(f"extracted zip into {dest}\n")


def _unwrap_single_dir(dest: Path) -> None:
    """Bot zips often wrap everything in one top folder; if the release
    root has no entry file but exactly one directory, promote its
    contents so entry detection sees the real root."""
    entries = list(dest.iterdir())
    if any((dest / name).is_file() for name in ENTRY_CANDIDATES):
        return
    dirs = [e for e in entries if e.is_dir()]
    files = [e for e in entries if e.is_file()]
    if len(dirs) == 1 and not files:
        inner = dirs[0]
        for child in list(inner.iterdir()):
            shutil.move(str(child), str(dest / child.name))
        inner.rmdir()


def _copy_archive_tree(source: Path, dest: Path) -> None:
    """Copy an archived state's files into a build tree. The archive's
    bookkeeping files (packages.txt, release.json) are not part of the
    live tree, and bytecode caches are not carried over. Symlinks are
    recreated as-is: the archive is never executed from, and the build
    tree is published with the same no-follow rules as any deploy."""

    def ignore(_dir: str, names: list[str]) -> set[str]:
        skipped = {name for name in names if name == "__pycache__"}
        if Path(_dir) == source:
            skipped |= {"packages.txt", "release.json"} & set(names)
        return skipped

    shutil.copytree(source, dest, symlinks=True, ignore=ignore)


def build_release(job: dict[str, object]) -> dict[str, object]:
    root = Path(str(job["root"]))
    bot = str(job["bot"])
    release_id = str(job["release_id"])
    bot_dir = root / "bots" / bot
    build_dir = bot_dir / "releases" / f".build-{release_id}"
    venv_dir = build_dir / ".venv"
    log_path = bot_dir / "releases" / f"{release_id}.deploy.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "a", encoding="utf-8") as log:
        kind = job["kind"]
        if kind == "git":
            branch = job.get("branch")
            fetch_git(str(job["url"]), branch if isinstance(branch, str) else None, build_dir, log)
        elif kind == "zip":
            fetch_zip(Path(str(job["zip_path"])), build_dir, log)
        elif kind == "release":
            # A rollback: the source is an archived state. Its tree
            # is rebuilt from its manifest over the blob store (each
            # blob hash-verified on the way in) and its environment
            # is rebuilt from the freeze taken when the state was
            # archived.
            source = bot_dir / "releases" / str(job["source_id"])
            if not source.is_dir():
                raise DeployError(f"archived release missing: {source}")
            if (source / "manifest.json").is_file():
                try:
                    relstore.materialize(source, bot_dir / "blobs", build_dir)
                except (TypeError, ValueError) as exc:
                    raise DeployError(f"archived release is damaged: {exc}") from None
                log.write(f"materialized archived release from {source}\n")
            else:
                # An archive written before manifests existed.
                _copy_archive_tree(source, build_dir)
                log.write(f"copied archived release from {source}\n")
        else:
            raise DeployError(f"unknown deploy kind: {kind!r}")
        if kind != "release":
            _unwrap_single_dir(build_dir)
        try:
            entry = detect_entry(build_dir)
        except DeployError:
            meta_entry = job.get("entry")
            if kind != "release" or not isinstance(meta_entry, str) or not meta_entry:
                raise
            entry = meta_entry
        log.write(f"entry: {entry}\n")
        # The bot's pinned interpreter (resolved by the manager from
        # the stored version) compiles the entry and builds the venv;
        # without a pin both use the manager's own Python.
        builder = str(job.get("python_path") or sys.executable)
        # Syntax check in its own process, per PLAN 2.6 step 2.
        _run_logged(
            [builder, "-m", "py_compile", str(build_dir / entry)],
            log,
            timeout=60,
        )
        _run_logged([builder, "-m", "venv", str(venv_dir)], log, timeout=300)
        # The pip installs are NOT done here: they run afterwards as
        # the bot's OS user through the helper (DeployService calls
        # build_pip), because pip executes sdist setup code while
        # building, and that must never run as the manager.
    return {"release_id": release_id, "entry": entry}


def worker_main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python -m botmgr.deploy <job.json>", file=sys.stderr)
        return 2
    job = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    result_path = Path(str(job["result_path"]))
    try:
        result = build_release(job)
        result["ok"] = True
    except Exception as exc:  # noqa: BLE001 - report, never crash silently
        result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    result_path.write_text(json.dumps(result), encoding="utf-8")
    return 0 if result["ok"] else 1


# ---------------------------------------------------------------------------
# Manager side
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DeployResult:
    release_id: str
    entry: str
    state: str


class DeployService:
    def __init__(
        self,
        root: Path,
        store: StateStore,
        supervisor: Supervisor,
        client: HelperClient,
    ) -> None:
        self._root = root
        self._store = store
        self._supervisor = supervisor
        self._client = client
        self._locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()

    def _lock_for(self, bot: str) -> threading.Lock:
        with self._locks_guard:
            return self._locks.setdefault(bot, threading.Lock())

    def _bot_dir(self, bot: str) -> Path:
        return self._root / "bots" / bot

    def _move_deploy_log(self, bot: str, release_id: str) -> None:
        """Best-effort: file a finished deploy's log under logs/.

        The worker writes the log into releases/ (the manager-owned
        area it can write); logs/ is bot-owned, so the move goes
        through the helper. A failure leaves the log where it is —
        deploy_log() reads both places — and never fails a deploy."""
        try:
            self._client.store_deploy_log(bot, release_id)
        except Exception:  # noqa: BLE001, S110 - the log stays readable in releases/
            pass

    def _remove_build(self, bot: str, release_id: str) -> None:
        """Best-effort removal of a build tree (after the pip phase
        it holds bot-owned files the manager cannot fully delete)."""
        try:
            self._client.remove_build(bot, release_id)
        except Exception:  # noqa: BLE001, S110 - the caller already failed the deploy
            pass

    def _build_source(
        self, bot: str, job_spec: dict[str, object], build_dir: Path
    ) -> tuple[str, str]:
        """What the build's pip phase installs: an archived state's
        frozen package list for a rollback, the tree's own
        requirements.txt for a fresh deploy, or nothing."""
        if job_spec.get("kind") == "release":
            packages_file = (
                self._bot_dir(bot)
                / "releases"
                / str(job_spec["source_id"])
                / "packages.txt"
            )
            text = (
                packages_file.read_text(encoding="utf-8")
                if packages_file.is_file()
                else ""
            )
            return "packages", text
        if (build_dir / "requirements.txt").is_file():
            return "requirements", ""
        return "none", ""

    def deploy_git(
        self,
        bot: str,
        url: str,
        branch: str | None,
        *,
        url_enc: str | None,
        restart: bool = True,
    ) -> DeployResult:
        validate_git_url(url)
        branch = validate_branch(branch)
        result = self._deploy(
            bot,
            {"kind": "git", "url": url, "branch": branch},
            source_ref=f"git:{branch or 'HEAD'}",
            restart=restart,
        )
        self._store.set_source(bot, "git", url_enc, branch)
        return result

    def deploy_zip(
        self, bot: str, zip_path: Path, filename: str, *, restart: bool = True
    ) -> DeployResult:
        result = self._deploy(
            bot,
            {"kind": "zip", "zip_path": str(zip_path)},
            source_ref=f"upload:{filename}",
            restart=restart,
        )
        self._store.set_source(bot, "upload", None, None)
        return result

    def _deploy(
        self,
        bot: str,
        job_spec: dict[str, object],
        *,
        source_ref: str,
        restart: bool,
        state_id: str | None = None,
        consume_id: str | None = None,
    ) -> DeployResult:
        """Run one deploy under the bot's deploy lock.

        ``state_id`` is the identity the new state carries (a fresh id
        for git/zip deploys; the archived state's own id for a
        rollback, whose record already exists). ``consume_id`` names
        an archive whose files move into current/ with the swap (the
        rollback source), so its directory is deleted afterwards."""
        lock = self._lock_for(bot)
        if not lock.acquire(blocking=False):
            raise DeployError(f"a deploy is already in progress for {bot}")
        try:
            return self._deploy_locked(
                bot,
                job_spec,
                source_ref,
                restart,
                state_id=state_id or new_release_id(),
                consume_id=consume_id,
            )
        finally:
            lock.release()

    def _sweep_stale_jobs(self, tmp_dir: Path) -> None:
        """Remove job files left behind by a manager that died mid-deploy
        (a git job file carries the credentialed URL in plaintext). A live
        deploy's job file is never older than the worker timeout."""
        cutoff = time.time() - WORKER_TIMEOUT_SECONDS
        for path in tmp_dir.iterdir():
            try:
                if path.stat().st_mtime < cutoff:
                    path.unlink(missing_ok=True)
            except OSError:
                continue

    def _deploy_locked(
        self,
        bot: str,
        job_spec: dict[str, object],
        source_ref: str,
        restart: bool,
        *,
        state_id: str,
        consume_id: str | None,
    ) -> DeployResult:
        self._client.ensure_layout(bot)
        release_id = state_id
        bot_dir = self._bot_dir(bot)
        build_dir = bot_dir / "releases" / f".build-{release_id}"
        tmp_dir = self._root / "tmp"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        self._sweep_stale_jobs(tmp_dir)
        job: dict[str, object] = {
            **job_spec,
            "root": str(self._root),
            "bot": bot,
            "release_id": release_id,
        }
        stored = self._store.get_bot(bot)
        if stored is not None and stored.python_version:
            try:
                job["python_path"] = resolve_interpreter(
                    stored.python_version, managed_dir(self._root)
                )
            except ValueError as exc:
                raise DeployError(str(exc)) from None
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=tmp_dir, suffix=".json", delete=False
        ) as fh:
            job["result_path"] = fh.name + ".result"
            json.dump(job, fh)
            job_path = Path(fh.name)
        result_path = Path(str(job["result_path"]))
        # The worker runs in its own session so a timeout can kill the
        # whole tree (clone/pip children included), not just the worker.
        proc = subprocess.Popen(
            [sys.executable, "-m", "botmgr.deploy", str(job_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            _stdout, stderr = proc.communicate(timeout=WORKER_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            proc.wait()
            # A timed-out deploy is a failed deploy: drop its remains.
            shutil.rmtree(build_dir, ignore_errors=True)
            self._remove_build(bot, release_id)
            self._move_deploy_log(bot, release_id)
            raise DeployError("deploy worker timed out") from None
        finally:
            job_path.unlink(missing_ok=True)
        result: dict[str, object] = {}
        if result_path.exists():
            result = json.loads(result_path.read_text(encoding="utf-8"))
            result_path.unlink(missing_ok=True)
        if proc.returncode != 0 or not result.get("ok"):
            error = str(result.get("error") or stderr.strip() or "unknown")
            # A failed build never becomes current; drop its remains.
            shutil.rmtree(build_dir, ignore_errors=True)
            self._remove_build(bot, release_id)
            self._move_deploy_log(bot, release_id)
            raise DeployError(f"deploy failed: {error}")
        try:
            # The pip phase runs as the bot's OS user through the
            # helper: pip builds sdists by executing their setup code,
            # which must never happen with the manager's privileges.
            # It appends to the same deploy log the worker wrote, so
            # the log is only filed into logs/ after this phase.
            from botmgr.packages import validate_spec

            source, packages_text = self._build_source(bot, job_spec, build_dir)
            specs = [
                validate_spec(spec) for spec in self._store.list_packages(bot)
            ]
            self._client.build_pip(bot, release_id, source, packages_text, specs)
        except Exception as exc:  # noqa: BLE001 - surfaced as a deploy failure
            self._remove_build(bot, release_id)
            self._move_deploy_log(bot, release_id)
            raise DeployError(f"deploy failed: {exc}") from None
        # A fresh state's public identity is a hash of its content,
        # derived now that the tree is complete; the provisional id
        # stays as the build tree's name. A rollback keeps the
        # archived state's own id. The deploy log is renamed to the
        # public id before it is filed into logs/.
        record_id = release_id
        if consume_id is None:
            fingerprint = self._client.tree_fingerprint(
                bot, f".build-{release_id}"
            )
            if fingerprint is None:
                self._remove_build(bot, release_id)
                self._move_deploy_log(bot, release_id)
                raise DeployError("deploy failed: the built tree vanished")
            record_id = relstore.derive_release_id(
                fingerprint, time.time(), release_id
            )
            provisional_log = bot_dir / "releases" / f"{release_id}.deploy.log"
            if provisional_log.exists():
                os.replace(
                    provisional_log,
                    bot_dir / "releases" / f"{record_id}.deploy.log",
                )
        self._move_deploy_log(bot, record_id)
        try:
            # Publishing normalizes the tree's ownership to the
            # manager with the bot's group; a non-owner chown is
            # EPERM, so it goes through the helper like every other
            # privileged operation.
            self._client.publish_current(bot, release_id)
        except Exception as exc:  # noqa: BLE001 - surfaced as a deploy failure
            shutil.rmtree(build_dir, ignore_errors=True)
            self._remove_build(bot, release_id)
            raise DeployError(f"deploy failed: publish: {exc}") from None
        entry = str(result["entry"])
        if consume_id is None:
            self._store.record_release(bot, record_id, source_ref)
        state = self._activate(
            bot, release_id, record_id, entry, restart, consume_id=consume_id
        )
        return DeployResult(release_id=record_id, entry=entry, state=state)

    def _launch_config(self, bot: str, entry: str | None) -> LaunchConfig:
        """The config the current state runs with: the bot's pinned
        command override when one is set, else the current tree's venv
        python on its entry file."""
        bot_dir = self._bot_dir(bot)
        stored = self._store.get_bot(bot)
        override = stored.command_override if stored is not None else None
        if override:
            command = expand_command(bot_dir, tuple(override))
        elif entry is not None:
            command = (
                str(bot_dir / "current" / ".venv" / "bin" / "python"),
                str(bot_dir / "current" / entry),
            )
        else:
            raise DeployError("no entry file and no command override")
        current_dir = bot_dir / "current"
        return LaunchConfig(
            command=command,
            cwd=str(current_dir),
            env={"HOME": str(current_dir)},
        )

    def _current_entry(self, bot: str) -> str | None:
        current = self._bot_dir(bot) / "current"
        if not current.is_dir():
            return None
        try:
            return detect_entry(current)
        except DeployError:
            return None

    def command_info(self, bot: str) -> dict[str, object]:
        """Launch commands for the UI: ``effective`` is the expanded
        absolute command that actually runs, ``friendly`` is the
        standard spelling shown in the input field (the pinned
        override as written, or ``python3 <entry>`` for the default)."""
        stored = self._store.get_bot(bot)
        override = stored.command_override if stored is not None else None
        bot_dir = self._bot_dir(bot)
        entry = self._current_entry(bot)
        default: list[str] | None = None
        if entry is not None:
            default = [
                str(bot_dir / "current" / ".venv" / "bin" / "python"),
                str(bot_dir / "current" / entry),
            ]
        if override:
            raw: list[str] = list(override)
        elif default is not None:
            raw = default
        elif stored is not None:
            raw = list(stored.config.command)
        else:
            raw = []
        effective = list(expand_command(bot_dir, tuple(raw))) if raw else []
        if override:
            friendly: list[str] = list(override)
        elif default is not None and entry is not None:
            friendly = ["python3", entry]
        else:
            friendly = raw
        return {
            "effective": effective,
            "override": list(override) if override else None,
            "default": default,
            "friendly": friendly,
        }

    def apply_command(self, bot: str) -> None:
        """Re-derive the stored launch config after an override change.

        The config is rebuilt from the current tree (override or
        default). A bot whose current tree has no entry file and no
        override has nothing runnable to derive; its stored config is
        left alone.
        """
        stored = self._store.get_bot(bot)
        override = stored.command_override if stored is not None else None
        entry = self._current_entry(bot)
        if entry is None and not override:
            return
        self._supervisor.set_config(bot, self._launch_config(bot, entry))

    def _archive_current(self, bot: str, record: ReleaseRecord) -> None:
        """Save the outgoing current/ as the archive of its state.

        The freeze is computed through the helper, as the bot user:
        the venv lives in the bot-writable current/ tree, so its
        python must never execute with the manager's privileges. The
        copy itself also goes through the helper, because the tree
        holds files the bot created at runtime, which the manager may
        not be able to read."""
        bot_dir = self._bot_dir(bot)
        current = bot_dir / "current"
        if not current.is_dir():
            return
        venv_python = current / ".venv" / "bin" / "python"
        frozen = ""
        if venv_python.exists():
            returncode, output = self._client.venv_pip(bot, "freeze")
            if returncode != 0:
                raise DeployError(
                    "could not freeze the current environment for archiving"
                )
            frozen = output
        stored = self._store.get_bot(bot)
        meta = {
            "entry": self._current_entry(bot),
            "source_ref": record.source_ref,
            "python_version": stored.python_version if stored else None,
            "created_at": record.created_at,
        }
        self._client.archive_current(
            bot, record.release_id, frozen, json.dumps(meta)
        )
        # Refresh the record's timestamp: the releases list orders
        # by it, and for a state that was just archived "newest"
        # means now, not the day it was first deployed — otherwise
        # the state a rollback just replaced would sort as the
        # oldest archive instead of the newest.
        self._store.record_release(bot, record.release_id, record.source_ref)

    def _rewrite_venv_prefix(self, bot: str, build_id: str) -> None:
        """Point the swapped-in venv at its final location.

        The venv was built under releases/.build-<id>/, and its
        scripts (pip, activate, console entry points) carry that
        absolute prefix in their shebangs and bodies; after the swap
        they must name current/.venv. Only small text files are
        rewritten; the interpreter itself resolves its prefix from
        its own path at runtime and needs no fix."""
        bot_dir = self._bot_dir(bot)
        venv = bot_dir / "current" / ".venv"
        old = str(bot_dir / "releases" / f".build-{build_id}" / ".venv").encode()
        new = str(venv).encode()
        candidates = [venv / "pyvenv.cfg"]
        bin_dir = venv / "bin"
        if bin_dir.is_dir():
            candidates += [p for p in bin_dir.iterdir() if p.is_file()]
        for path in candidates:
            if path.is_symlink():
                continue
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if len(data) > 1_000_000 or old not in data:
                continue
            try:
                path.write_bytes(data.replace(old, new))
            except OSError:
                continue

    def _activate(
        self,
        bot: str,
        build_id: str,
        record_id: str,
        entry: str,
        restart: bool,
        *,
        consume_id: str | None = None,
    ) -> str:
        """Swap a published build into current/ and make its record
        the active release. ``build_id`` names the build tree (the
        provisional id of a fresh deploy, the archive's own id for a
        rollback); ``record_id`` is the release the state is recorded
        as — the same for a rollback, a content hash for a fresh
        deploy."""
        bot_dir = self._bot_dir(bot)
        was_running = self._supervisor.state(bot).value not in (
            "stopped",
            "attention",
            "secret-pending",
        )
        previous = self._store.active_release(bot)
        if previous is not None and previous.release_id == record_id:
            previous = None
        if was_running:
            self._supervisor.stop(bot)
        try:
            if previous is not None:
                self._archive_current(bot, previous)
            # The bot folder is bot-owned and the manager may only
            # traverse it, so the tree swap goes through the helper.
            self._client.swap_current(bot, build_id)
        except Exception as exc:
            # Nothing has been swapped in (a failed swap restores the
            # outgoing tree itself), so the previous state is still
            # live: drop the unused build and restart what was running.
            shutil.rmtree(
                bot_dir / "releases" / f".build-{build_id}", ignore_errors=True
            )
            if consume_id is None:
                self._store.delete_release(bot, record_id)
            if was_running and restart:
                try:
                    self._supervisor.start(bot)
                except Exception:  # noqa: BLE001, S110 - report the original failure
                    pass
            raise DeployError(f"activation failed: {exc}") from exc
        self._rewrite_venv_prefix(bot, build_id)
        if consume_id is not None:
            # The consumed archive's manifest now lives in current/;
            # its blobs stay in the store, and the state is archived
            # again under the same id if it is ever replaced.
            shutil.rmtree(bot_dir / "releases" / consume_id, ignore_errors=True)
        self._store.set_active_release(bot, record_id)
        self._supervisor.set_config(bot, self._launch_config(bot, entry))
        if was_running and restart:
            try:
                self._supervisor.start(bot)
            except Exception as exc:
                # The new state IS current now; only the restart
                # failed, and the record must stay active to match.
                raise DeployError(
                    f"deployed, but the bot could not be restarted: {exc}"
                ) from exc
        return self._supervisor.state(bot).value

    def rollback(
        self, bot: str, release_id: str, *, restart: bool = True
    ) -> DeployResult:
        """Roll back to an archived state. The archive's files and its
        frozen package list rebuild a fresh current/ through the same
        pipeline as a deploy; the outgoing state is archived in turn,
        so a rollback can itself be undone."""
        record = self._store.get_release(bot, release_id)
        if record is None:
            raise DeployError(f"unknown release: {release_id}")
        if record.active:
            raise DeployError("that release is already current")
        archive_dir = self._bot_dir(bot) / "releases" / release_id
        if not archive_dir.is_dir():
            raise DeployError("archived release files are gone")
        meta_entry: str | None = None
        meta_path = archive_dir / "release.json"
        if meta_path.is_file():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if isinstance(meta, dict) and isinstance(meta.get("entry"), str):
                    meta_entry = meta["entry"]
            except (OSError, json.JSONDecodeError):
                meta_entry = None
        return self._deploy(
            bot,
            {"kind": "release", "source_id": release_id, "entry": meta_entry},
            source_ref=record.source_ref,
            restart=restart,
            state_id=release_id,
            consume_id=release_id,
        )

    def releases(self, bot: str) -> list[ReleaseRecord]:
        return self._store.list_releases(bot)

    def save_state(self, bot: str) -> dict[str, object]:
        """Whether saving the live tree as a release is useful: it
        differs from the newest archive, or no archive exists yet.
        The comparison is by content fingerprint, taken through the
        helper because the manager cannot read every file the bot
        created in its own tree."""
        current_fp = self._client.tree_fingerprint(bot, "current")
        if current_fp is None:
            return {"show": False, "reason": "no-current"}
        archives = [r for r in self._store.list_releases(bot) if not r.active]
        if not archives:
            return {"show": True, "reason": "no-releases"}
        latest = archives[0]
        archive_fp = self._client.tree_fingerprint(bot, latest.release_id)
        if archive_fp is None or archive_fp != current_fp:
            return {"show": True, "reason": "differs"}
        return {"show": False, "reason": "up-to-date"}

    def save_release(self, bot: str) -> ReleaseRecord:
        """Snapshot the live tree as a new archived release, without
        disturbing the running state: the same freeze + copy a deploy
        performs for the outgoing state, under a fresh release id.
        The snapshot is a rollback target like any other archive."""
        if not (self._bot_dir(bot) / "current").is_dir():
            raise DeployError("there is no current tree to save")
        lock = self._lock_for(bot)
        if not lock.acquire(blocking=False):
            raise DeployError(f"a deploy is already in progress for {bot}")
        try:
            fingerprint = self._client.tree_fingerprint(bot, "current")
            if fingerprint is None:
                raise DeployError("there is no current tree to save")
            now = time.time()
            record = ReleaseRecord(
                bot_id=bot,
                release_id=relstore.derive_release_id(
                    fingerprint, now, new_release_id()
                ),
                source_ref="manual",
                created_at=now,
                active=False,
            )
            self._archive_current(bot, record)
            saved = self._store.get_release(bot, record.release_id)
            if saved is None:
                raise DeployError("the snapshot could not be recorded")
            return saved
        finally:
            lock.release()

    def deploy_log(self, bot: str, release_id: str, max_lines: int = 200) -> str:
        bot_dir = self._bot_dir(bot)
        # Logs live in logs/; releases/ is the legacy location (and
        # where a log stays if the move into logs/ failed).
        path = bot_dir / "logs" / f"{release_id}.deploy.log"
        if not path.exists():
            path = bot_dir / "releases" / f"{release_id}.deploy.log"
        if not path.exists():
            return ""
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(lines[-max_lines:])


if __name__ == "__main__":
    raise SystemExit(worker_main(sys.argv))
