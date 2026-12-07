"""Privileged helper: the small root-owned program that performs the few
operations the (unprivileged) manager cannot do itself.

Protocol: one JSON request object on stdin, one JSON response on stdout.
The operation set is a fixed enumeration; every argument is validated here,
paths are derived from the bot name by the helper itself, and external
commands are executed with fixed argv and no shell (PLAN section 1.9).

Response shape: {"ok": true, "result": {...}} or
{"ok": false, "error": "<code>", "message": "<detail>"}.
"""

from __future__ import annotations

import contextlib
import dataclasses
import grp
import json
import os
import pwd
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Protocol, TextIO

from botmgr import fileops, pkgstore, procident, relstore, syspackages
from botmgr.launcher import config_from_json, format_env_text, parse_env_text
from botmgr.procident import ProcessIdentity

DEFAULT_ROOT = Path("/srv/botenclave")
BOT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,30}$")
USER_PREFIX = "bm-"
MAX_GRACE_SECONDS = 60.0
TMUX_SOCKET_PREFIX = "be-"


class RequestError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def username_for(bot: str) -> str:
    return USER_PREFIX + bot


def socket_name_for(bot: str) -> str:
    return TMUX_SOCKET_PREFIX + bot


_RELEASE_ID_PATTERN = re.compile(r"^(\d{8}T\d{6}-[0-9a-f]+|[0-9a-f]{16})$")


def validate_release_id(value: object) -> str:
    if not isinstance(value, str) or not _RELEASE_ID_PATTERN.match(value):
        raise RequestError("bad_request", f"invalid release id: {value!r}")
    return value


def validate_bot_name(value: object) -> str:
    if not isinstance(value, str) or not BOT_NAME_RE.match(value):
        raise RequestError("bad_request", "invalid bot name")
    return value


def validate_identity(value: object) -> ProcessIdentity:
    if not isinstance(value, dict):
        raise RequestError("bad_request", "identity must be an object")
    pid = value.get("pid")
    start_time = value.get("start_time")
    boot_id = value.get("boot_id")
    if not isinstance(pid, int) or not 1 <= pid <= 4_194_304:
        raise RequestError("bad_request", "identity.pid out of range")
    if not isinstance(start_time, int) or start_time <= 0:
        raise RequestError("bad_request", "identity.start_time must be positive")
    if not isinstance(boot_id, str) or not 1 <= len(boot_id) <= 64:
        raise RequestError("bad_request", "identity.boot_id must be a short string")
    return ProcessIdentity(pid=pid, start_time=start_time, boot_id=boot_id)


def identity_to_json(identity: ProcessIdentity) -> dict[str, object]:
    return {
        "pid": identity.pid,
        "start_time": identity.start_time,
        "boot_id": identity.boot_id,
    }


def _validate_spec_list(value: object) -> list[str]:
    if not isinstance(value, list) or len(value) > 100:
        raise RequestError(
            "bad_request", "specs must be a list of at most 100 package specs"
        )
    from botmgr.packages import PackageError, validate_spec

    specs: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise RequestError("bad_request", "specs must be strings")
        try:
            specs.append(validate_spec(item))
        except PackageError as exc:
            raise RequestError("bad_request", str(exc)) from exc
    return specs


def _reject_unknown_keys(request: dict[str, object], allowed: set[str]) -> None:
    unknown = set(request) - allowed
    if unknown:
        raise RequestError("bad_request", f"unknown fields: {sorted(unknown)}")


CONSOLE_SESSIONS = ("main", "shell")


class Executor(Protocol):
    def create_user(self, bot: str) -> None: ...
    def delete_user(self, bot: str) -> None: ...
    def delete_bot_files(self, bot: str) -> None: ...
    def store_credential(self, bot: str, text: str) -> None: ...
    def remove_credential_key(self, bot: str, key: str) -> list[str]: ...
    def rotate_tls(self) -> str: ...
    def set_system_time(self, epoch: float) -> None: ...
    def start_bot(self, bot: str, launch: dict[str, object]) -> ProcessIdentity: ...
    def stop_bot(self, bot: str, identity: ProcessIdentity, grace: float) -> int: ...
    def bot_status(
        self, bot: str, identity: ProcessIdentity
    ) -> tuple[bool, int | None]: ...
    def set_capture(self, bot: str, enabled: bool) -> None: ...
    def capture_state(self, bot: str) -> bool: ...
    def ensure_shell(self, bot: str) -> None: ...
    def shell_run(
        self, bot: str, rel: str, args: str = "", preview: bool = False
    ) -> str: ...
    def console_clear_history(self, bot: str) -> None: ...
    def ensure_layout(self, bot: str) -> None: ...
    def publish_current(self, bot: str, build_id: str) -> None: ...
    def swap_current(self, bot: str, build_id: str) -> None: ...
    def archive_current(self, bot: str, release_id: str, packages: str, meta: str) -> None: ...
    def disk_usage(self, bot: str) -> int: ...
    def store_deploy_log(self, bot: str, release_id: str) -> None: ...
    def remove_deploy_log(self, bot: str, release_id: str) -> None: ...
    def build_pip(
        self, bot: str, build_id: str, source: str, packages: str, specs: list[str]
    ) -> None: ...
    def venv_pip(
        self, bot: str, action: str, specs: list[str]
    ) -> dict[str, object]: ...
    def remove_build(self, bot: str, build_id: str) -> None: ...
    def tree_fingerprint(self, bot: str, target: str) -> str | None: ...
    def file_list(self, bot: str, zone: str, rel: str) -> list[dict[str, object]]: ...
    def file_read(self, bot: str, zone: str, rel: str) -> dict[str, object]: ...
    def file_write(self, bot: str, zone: str, rel: str, content: str) -> None: ...
    def file_mkdir(self, bot: str, zone: str, rel: str) -> None: ...
    def file_delete(self, bot: str, zone: str, rel: str) -> None: ...
    def file_rename(self, bot: str, zone: str, src: str, dst: str) -> None: ...
    def install_tree(self, bot: str, source: str) -> dict[str, object]: ...


@dataclasses.dataclass
class Helper:
    root: Path
    executor: Executor

    def bot_dir(self, bot: str) -> Path:
        return self.root / "bots" / bot

    def validate_launch(self, bot: str, value: object) -> dict[str, object]:
        if not isinstance(value, dict):
            raise RequestError("bad_request", "launch must be an object")
        try:
            config = config_from_json(json.dumps(value).encode())
        except (ValueError, TypeError) as exc:
            raise RequestError("bad_request", f"invalid launch: {exc}") from exc
        base = self.bot_dir(bot).resolve()
        cwd = Path(config.cwd).resolve()
        if cwd != base and base not in cwd.parents:
            raise RequestError(
                "bad_request", "launch.cwd must be inside the bot's own tree"
            )
        return value

    def handle(self, request: object) -> dict[str, object]:
        try:
            result = self._dispatch(request)
        except RequestError as exc:
            return {"ok": False, "error": exc.code, "message": exc.message}
        except Exception as exc:  # noqa: BLE001 - the helper must answer, not crash
            return {"ok": False, "error": "internal", "message": str(exc)}
        return {"ok": True, "result": result}

    def _dispatch(self, request: object) -> dict[str, object]:
        if not isinstance(request, dict):
            raise RequestError("bad_request", "request must be a JSON object")
        op = request.get("op")
        if op == "rotate_tls":
            _reject_unknown_keys(request, {"op"})
            return {"fingerprint": self.executor.rotate_tls()}
        if op == "set_system_time":
            _reject_unknown_keys(request, {"op", "epoch"})
            epoch = request.get("epoch")
            if isinstance(epoch, bool) or not isinstance(epoch, int | float):
                raise RequestError("bad_request", "epoch must be a number")
            # 2024-01-01 .. 2100-01-01: a sanity window, not a clock —
            # anything outside it is a bug or an attack, never a sync.
            if not 1704067200.0 <= float(epoch) <= 4102444800.0:
                raise RequestError("bad_request", "epoch out of range")
            self.executor.set_system_time(float(epoch))
            return {"set": True}
        if op == "create_user":
            _reject_unknown_keys(request, {"op", "bot"})
            bot = validate_bot_name(request.get("bot"))
            self.executor.create_user(bot)
            return {"user": username_for(bot)}
        if op == "delete_user":
            _reject_unknown_keys(request, {"op", "bot"})
            bot = validate_bot_name(request.get("bot"))
            self.executor.delete_user(bot)
            return {"user": username_for(bot)}
        if op == "delete_bot_files":
            _reject_unknown_keys(request, {"op", "bot"})
            bot = validate_bot_name(request.get("bot"))
            self.executor.delete_bot_files(bot)
            return {"removed": bot}
        if op == "store_credential":
            _reject_unknown_keys(request, {"op", "bot", "text"})
            bot = validate_bot_name(request.get("bot"))
            text = request.get("text")
            if not isinstance(text, str) or len(text) > 65536 or "\x00" in text:
                raise RequestError("bad_request", "invalid credential text")
            self.executor.store_credential(bot, text)
            return {"stored": bot}
        if op == "remove_credential_key":
            _reject_unknown_keys(request, {"op", "bot", "key"})
            bot = validate_bot_name(request.get("bot"))
            key = request.get("key")
            if not isinstance(key, str) or not key or len(key) > 128 or "\x00" in key:
                raise RequestError("bad_request", "invalid key")
            keys = self.executor.remove_credential_key(bot, key)
            return {"keys": keys}
        if op == "start_bot":
            _reject_unknown_keys(request, {"op", "bot", "launch"})
            bot = validate_bot_name(request.get("bot"))
            launch = self.validate_launch(bot, request.get("launch"))
            identity = self.executor.start_bot(bot, launch)
            return {"identity": identity_to_json(identity)}
        if op == "stop_bot":
            _reject_unknown_keys(request, {"op", "bot", "identity", "grace_seconds"})
            bot = validate_bot_name(request.get("bot"))
            identity = validate_identity(request.get("identity"))
            grace = request.get("grace_seconds", 10.0)
            if not isinstance(grace, (int, float)) or not 0 <= grace <= MAX_GRACE_SECONDS:
                raise RequestError("bad_request", "grace_seconds out of range")
            exit_code = self.executor.stop_bot(bot, identity, float(grace))
            return {"exit_code": exit_code}
        if op == "bot_status":
            _reject_unknown_keys(request, {"op", "bot", "identity"})
            bot = validate_bot_name(request.get("bot"))
            identity = validate_identity(request.get("identity"))
            alive, status_exit_code = self.executor.bot_status(bot, identity)
            return {"alive": alive, "exit_code": status_exit_code}
        if op == "set_capture":
            _reject_unknown_keys(request, {"op", "bot", "enabled"})
            bot = validate_bot_name(request.get("bot"))
            enabled = request.get("enabled")
            if not isinstance(enabled, bool):
                raise RequestError("bad_request", "enabled must be a boolean")
            self.executor.set_capture(bot, enabled)
            return {"enabled": enabled}
        if op == "capture_state":
            _reject_unknown_keys(request, {"op", "bot"})
            bot = validate_bot_name(request.get("bot"))
            return {"enabled": self.executor.capture_state(bot)}
        if op == "ensure_shell":
            _reject_unknown_keys(request, {"op", "bot"})
            bot = validate_bot_name(request.get("bot"))
            self.executor.ensure_shell(bot)
            return {"shell": True}
        if op == "shell_run":
            _reject_unknown_keys(request, {"op", "bot", "path", "args", "preview"})
            bot = validate_bot_name(request.get("bot"))
            rel = request.get("path")
            if not isinstance(rel, str) or not rel:
                raise RequestError("bad_request", "path must be a string")
            args = request.get("args", "")
            if not isinstance(args, str):
                raise RequestError("bad_request", "args must be a string")
            preview = request.get("preview", False)
            if not isinstance(preview, bool):
                raise RequestError("bad_request", "preview must be a boolean")
            try:
                return {"command": self.executor.shell_run(bot, rel, args, preview)}
            except fileops.FileOpError as exc:
                raise RequestError(exc.code, exc.message) from exc
        if op == "ensure_layout":
            _reject_unknown_keys(request, {"op", "bot"})
            bot = validate_bot_name(request.get("bot"))
            self.executor.ensure_layout(bot)
            return {"ready": True}
        if op == "publish_current":
            _reject_unknown_keys(request, {"op", "bot", "build_id"})
            bot = validate_bot_name(request.get("bot"))
            build_id = validate_release_id(request.get("build_id"))
            self.executor.publish_current(bot, build_id)
            return {"published": build_id}
        if op == "swap_current":
            _reject_unknown_keys(request, {"op", "bot", "build_id"})
            bot = validate_bot_name(request.get("bot"))
            build_id = validate_release_id(request.get("build_id"))
            self.executor.swap_current(bot, build_id)
            return {"current": build_id}
        if op == "archive_current":
            _reject_unknown_keys(request, {"op", "bot", "release_id", "packages", "meta"})
            bot = validate_bot_name(request.get("bot"))
            release_id = validate_release_id(request.get("release_id"))
            packages = request.get("packages")
            meta = request.get("meta")
            if not isinstance(packages, str) or len(packages) > 262144:
                raise RequestError("bad_request", "invalid packages text")
            if not isinstance(meta, str) or len(meta) > 16384:
                raise RequestError("bad_request", "invalid release metadata")
            self.executor.archive_current(bot, release_id, packages, meta)
            return {"archived": release_id}
        if op == "disk_usage":
            _reject_unknown_keys(request, {"op", "bot"})
            bot = validate_bot_name(request.get("bot"))
            return {"bytes": self.executor.disk_usage(bot)}
        if op == "store_deploy_log":
            _reject_unknown_keys(request, {"op", "bot", "release_id"})
            bot = validate_bot_name(request.get("bot"))
            release_id = validate_release_id(request.get("release_id"))
            self.executor.store_deploy_log(bot, release_id)
            return {"stored": release_id}
        if op == "remove_deploy_log":
            _reject_unknown_keys(request, {"op", "bot", "release_id"})
            bot = validate_bot_name(request.get("bot"))
            release_id = validate_release_id(request.get("release_id"))
            self.executor.remove_deploy_log(bot, release_id)
            return {"removed": release_id}
        if op == "tree_fingerprint":
            _reject_unknown_keys(request, {"op", "bot", "target"})
            bot = validate_bot_name(request.get("bot"))
            target = request.get("target")
            if target != "current":
                if isinstance(target, str) and target.startswith(".build-"):
                    validate_release_id(target[len(".build-"):])
                else:
                    target = validate_release_id(target)
            return {"fingerprint": self.executor.tree_fingerprint(bot, str(target))}
        if op == "build_pip":
            _reject_unknown_keys(
                request, {"op", "bot", "build_id", "source", "packages", "specs"}
            )
            bot = validate_bot_name(request.get("bot"))
            build_id = validate_release_id(request.get("build_id"))
            source = request.get("source")
            if source not in ("requirements", "packages", "none"):
                raise RequestError("bad_request", "invalid build source")
            packages_text = request.get("packages", "")
            if not isinstance(packages_text, str) or len(packages_text) > 262144:
                raise RequestError("bad_request", "invalid packages text")
            specs = _validate_spec_list(request.get("specs", []))
            self.executor.build_pip(bot, build_id, source, packages_text, specs)
            return {"built": build_id}
        if op == "venv_pip":
            _reject_unknown_keys(request, {"op", "bot", "action", "specs"})
            bot = validate_bot_name(request.get("bot"))
            action = request.get("action")
            if action not in ("install", "uninstall", "list", "freeze"):
                raise RequestError("bad_request", "invalid pip action")
            specs = _validate_spec_list(request.get("specs", []))
            if action in ("list", "freeze") and specs:
                raise RequestError(
                    "bad_request", "specs are only for install and uninstall"
                )
            return self.executor.venv_pip(bot, action, specs)
        if op == "remove_build":
            _reject_unknown_keys(request, {"op", "bot", "build_id"})
            bot = validate_bot_name(request.get("bot"))
            build_id = validate_release_id(request.get("build_id"))
            self.executor.remove_build(bot, build_id)
            return {"removed": build_id}
        if op == "install_tree":
            _reject_unknown_keys(request, {"op", "bot", "source"})
            bot = validate_bot_name(request.get("bot"))
            source = request.get("source")
            if not isinstance(source, str) or not source:
                raise RequestError("bad_request", "source must be a path string")
            return self.executor.install_tree(bot, source)
        if op in (
            "file_list",
            "file_read",
            "file_write",
            "file_mkdir",
            "file_delete",
            "file_rename",
        ):
            return self._dispatch_file_op(op, request)
        if op == "console_clear_history":
            _reject_unknown_keys(request, {"op", "bot"})
            bot = validate_bot_name(request.get("bot"))
            self.executor.console_clear_history(bot)
            return {"cleared": True}
        raise RequestError("bad_request", f"unknown op: {op!r}")

    def _dispatch_file_op(
        self, op: str, request: dict[str, object]
    ) -> dict[str, object]:
        allowed = {"op", "bot", "zone", "path"}
        if op == "file_write":
            allowed.add("content")
        if op == "file_rename":
            allowed.add("to")
        _reject_unknown_keys(request, allowed)
        bot = validate_bot_name(request.get("bot"))
        zone = request.get("zone")
        if zone not in fileops.ZONES_READABLE:
            raise RequestError("bad_request", "invalid zone")
        rel = request.get("path")
        if not isinstance(rel, str):
            raise RequestError("bad_request", "path must be a string")
        try:
            if op == "file_list":
                return {"entries": self.executor.file_list(bot, zone, rel)}
            if op == "file_read":
                return self.executor.file_read(bot, zone, rel)
            if op == "file_write":
                content = request.get("content")
                if not isinstance(content, str):
                    raise RequestError("bad_request", "content must be a string")
                self.executor.file_write(bot, zone, rel, content)
                return {"written": len(content)}
            if op == "file_mkdir":
                self.executor.file_mkdir(bot, zone, rel)
                return {"created": rel}
            if op == "file_delete":
                self.executor.file_delete(bot, zone, rel)
                return {"deleted": rel}
            to = request.get("to")
            if not isinstance(to, str):
                raise RequestError("bad_request", "to must be a string")
            self.executor.file_rename(bot, zone, rel, to)
            return {"renamed": to}
        except fileops.FileOpError as exc:
            raise RequestError(exc.code, exc.message) from exc


# ---------------------------------------------------------------------------
# Real executor (runs as root on the target host)
# ---------------------------------------------------------------------------


def _run(
    argv: list[str], input_text: str | None = None
) -> subprocess.CompletedProcess[str]:
    # Fixed argv built from validated inputs only; never a shell.
    return subprocess.run(
        argv,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _bot_run_env(entry: pwd.struct_passwd) -> dict[str, str]:
    # A child that runs as a bot user gets a minimal environment:
    # nothing of the manager's (PYTHONPATH above all) may leak in, and
    # ssh must fail fast, never prompt (a pip VCS dependency would
    # otherwise be able to stall the operation).
    return {
        "HOME": entry.pw_dir,
        "USER": entry.pw_name,
        "LOGNAME": entry.pw_name,
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "GIT_SSH_COMMAND": "ssh -o BatchMode=yes -o ConnectTimeout=15",
    }


def _user_ids(entry: pwd.struct_passwd) -> tuple[int | None, int | None]:
    """The (uid, gid) to spawn a bot-user child with: the bot's own
    when the helper runs as root; no switch when the helper already
    runs as that user (single-user direct mode); an error otherwise."""
    if os.geteuid() == 0:
        return entry.pw_uid, entry.pw_gid
    if entry.pw_uid != os.geteuid():
        raise RuntimeError(f"cannot run as {entry.pw_name}: the helper is not root")
    return None, None


def _kill_group(proc: subprocess.Popen[Any]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        proc.kill()


def _run_as_user_logged(
    argv: list[str], entry: pwd.struct_passwd, log: TextIO, timeout: int
) -> int:
    """Run argv as the bot user with output appended to the deploy
    log; raise RuntimeError on timeout, else return the exit code."""
    uid, gid = _user_ids(entry)
    proc: subprocess.Popen[bytes] = subprocess.Popen(
        argv,
        stdout=log,
        stderr=subprocess.STDOUT,
        env=_bot_run_env(entry),
        start_new_session=True,
        umask=0o022,
        user=uid,
        group=gid,
    )
    try:
        return int(proc.wait(timeout=timeout))
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        proc.wait()
        raise RuntimeError(
            f"command timed out after {timeout}s: {argv[0]}"
        ) from None


def _run_as_user_capture(
    argv: list[str], entry: pwd.struct_passwd, timeout: int
) -> tuple[int, str]:
    """Run argv as the bot user and capture its output. Stdout is
    returned on its own: callers parse it (pip list JSON, pip freeze
    lines), and pip's stderr warnings (e.g. its cache directory is
    unwritable because the bot user's home does not exist) must not
    pollute it. On failure the stderr text is appended so the error
    stays visible. A timeout is reported as exit code -1 with the
    note as the output, so callers keep their (ok, output) shape."""
    uid, gid = _user_ids(entry)
    proc: subprocess.Popen[str] = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=_bot_run_env(entry),
        start_new_session=True,
        umask=0o022,
        user=uid,
        group=gid,
    )
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        proc.communicate()
        return -1, f"command timed out after {timeout}s: {argv[0]}"
    rc = int(proc.returncode or 0)
    if rc != 0 and err:
        out = f"{out}{err}" if out else err
    return rc, out or ""


def _user_exists(user: str) -> bool:
    return _run(["id", "-u", user]).returncode == 0


def _user_pids(uid: int) -> list[int]:
    pids: list[int] = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        with contextlib.suppress(OSError):
            if os.stat(f"/proc/{entry}").st_uid == uid:
                pids.append(int(entry))
    return pids


def _kill_user_processes(user: str) -> None:
    """SIGTERM, then SIGKILL, every process owned by a bot user.

    Deletion must not be held hostage by a process that escaped the
    supervisor's stop (a double-forked daemon, a lingering tmux
    server): userdel refuses while the user owns any process.
    """
    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return
    for pid in _user_pids(uid):
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline and _user_pids(uid):
        time.sleep(0.1)
    for pid in _user_pids(uid):
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)


def _make_removable(target: Path) -> None:
    for dirpath, _dirnames, filenames in os.walk(target):
        with contextlib.suppress(OSError):
            os.chmod(dirpath, 0o700)
        for name in filenames:
            path = Path(dirpath) / name
            if path.is_symlink():
                # Never chmod through a link: a venv's bin/python
                # points at the system interpreter, and loosening the
                # tree for deletion must not touch anything outside it.
                continue
            with contextlib.suppress(OSError):
                os.chmod(path, 0o600)


class SystemExecutor:
    """Executes validated requests against the real system.

    Only methods on this class touch the outside world, and every command is
    built from the bot name alone (never from raw request strings).
    """

    def __init__(
        self,
        root: Path,
        manager_group: str | None = None,
        package_dir: Path | None = None,
    ) -> None:
        self.root = root
        self.manager_group = manager_group
        # Where the botmgr package lives on the target host. It must be
        # readable by the bot users (the tmux config and the launcher shim
        # are loaded from here), so production installs it system-wide.
        self.package_dir = package_dir or Path(__file__).resolve().parent

    # -- users -------------------------------------------------------------
    def create_user(self, bot: str) -> None:
        user = username_for(bot)
        if not _user_exists(user):
            proc = _run(
                [
                    "useradd",
                    "--system",
                    "--no-create-home",
                    "--shell",
                    "/usr/sbin/nologin",
                    user,
                ]
            )
            if proc.returncode != 0:
                raise RuntimeError(f"useradd failed: {proc.stderr.strip()}")
        bot_dir = self.root / "bots" / bot
        group = self.manager_group or user
        logs_dir = bot_dir / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        _run(["chown", f"{user}:{group}", str(logs_dir)])
        logs_dir.chmod(0o750)
        self.ensure_layout(bot)
        # The bot folder itself belongs to the bot user (PLAN section 2.4):
        # without that, the bot cannot even traverse into its own tree.
        _run(["chown", f"{user}:{group}", str(bot_dir)])
        bot_dir.chmod(0o710)
        # Bot users must be able to traverse the shared parent to reach
        # their own folder, without being able to list the others.
        (self.root / "bots").chmod(0o711)

    def ensure_layout(self, bot: str) -> None:
        """Create the manager-owned areas (PLAN section 2.4):
        releases/ and sysroot/ belong to the manager with the bot's
        group allowed to read, so the bot can never rewrite an archived
        release or its system packages. current/ is also manager-owned,
        but the bot's group has full access: it is the bot's live tree,
        which the bot itself reads and writes while it runs."""
        user = username_for(bot)
        manager_uid = os.stat(self.root).st_uid
        bot_dir = self.root / "bots" / bot
        for sub in ("releases", "sysroot", "blobs"):
            path = bot_dir / sub
            path.mkdir(parents=True, exist_ok=True)
            _run(["chown", f"{manager_uid}:{user}", str(path)])
            path.chmod(0o750)
        current_dir = bot_dir / "current"
        current_dir.mkdir(parents=True, exist_ok=True)
        _run(["chown", f"{manager_uid}:{user}", str(current_dir)])
        current_dir.chmod(0o770)

    def publish_current(self, bot: str, build_id: str) -> None:
        """Hand a built tree to the bot's group (PLAN 2.4).

        A build tree mixes manager-owned files (the fetched sources,
        the venv skeleton) with bot-owned ones (everything pip wrote,
        which runs as the bot user); only root may normalize ownership
        to the manager with the bot's group (the manager is not a
        member of that group, and a non-owner chown is EPERM), so
        publishing lives here. The tree becomes the bot's live
        current/, so — unlike an archived release — the group gets
        full access: directories 0770, files 0770 when executable
        else 0660. Symlinks are never followed or modified, so a tree
        cannot redirect the chown/chmod outside itself.
        """
        validate_release_id(build_id)
        try:
            gid = pwd.getpwnam(username_for(bot)).pw_gid
        except KeyError:
            raise RuntimeError(f"no OS user for bot {bot!r}") from None
        manager_uid = os.stat(self.root).st_uid
        base = self.root / "bots" / bot / "releases" / f".build-{build_id}"
        if base.is_symlink() or not base.is_dir():
            raise RuntimeError(f"build tree missing: {base}")
        for dirpath, _dirnames, filenames in os.walk(base):
            dir_path = Path(dirpath)
            os.chown(dir_path, manager_uid, gid, follow_symlinks=False)
            os.chmod(dir_path, 0o770, follow_symlinks=False)
            for name in filenames:
                file_path = dir_path / name
                st = os.lstat(file_path)
                if stat.S_ISLNK(st.st_mode):
                    continue
                os.chown(file_path, manager_uid, gid, follow_symlinks=False)
                os.chmod(
                    file_path,
                    0o770 if st.st_mode & 0o111 else 0o660,
                    follow_symlinks=False,
                )

    def _bot_entry(self, bot: str) -> pwd.struct_passwd:
        try:
            return pwd.getpwnam(username_for(bot))
        except KeyError:
            raise RuntimeError(f"no OS user for bot {bot!r}") from None

    def build_pip(
        self, bot: str, build_id: str, source: str, packages_text: str, specs: list[str]
    ) -> None:
        """Install a build tree's packages as the bot's OS user.

        pip builds sdist packages by executing their setup code, so
        pip must never run with the manager's privileges over a tree
        the bot supplied: the installs here run as bm-<bot>, which
        confines any build-time code to the bot's own account. The
        tree was created by the manager, so its ownership is handed
        to the bot user for the build; publish_current normalizes
        the finished tree back to manager ownership.
        Output goes to the deploy log, like the worker's own steps.
        A failed build removes the build tree (it now holds bot-owned
        files the manager could not fully delete itself).
        """
        validate_release_id(build_id)
        bot_dir = self.root / "bots" / bot
        build_dir = bot_dir / "releases" / f".build-{build_id}"
        if build_dir.is_symlink() or not build_dir.is_dir():
            raise RuntimeError(f"build tree missing: {build_dir}")
        venv_dir = build_dir / ".venv"
        if venv_dir.is_symlink() or not venv_dir.is_dir():
            raise RuntimeError(f"build venv missing: {venv_dir}")
        venv_python = venv_dir / "bin" / "python"
        if not venv_python.exists():
            raise RuntimeError(f"build venv python missing: {venv_python}")
        entry = self._bot_entry(bot)
        # The build tree was created by the manager under its private
        # umask, so the bot user may not even traverse into it, let
        # alone read the requirements or write the venv: hand the
        # whole tree over for the build. publish_current normalizes
        # the finished tree back to manager ownership. Links are
        # chowned as links, never followed.
        for dirpath, _dirnames, filenames in os.walk(build_dir):
            os.chown(dirpath, entry.pw_uid, entry.pw_gid, follow_symlinks=False)
            for name in filenames:
                os.chown(
                    Path(dirpath) / name,
                    entry.pw_uid,
                    entry.pw_gid,
                    follow_symlinks=False,
                )
        log_path = bot_dir / "releases" / f"{build_id}.deploy.log"
        frozen_req = build_dir / ".packages.req"
        try:
            with open(log_path, "a", encoding="utf-8") as log:
                steps: list[list[str]] = []
                if source == "requirements":
                    steps.append(
                        [
                            str(venv_python),
                            "-m",
                            "pip",
                            "install",
                            "--disable-pip-version-check",
                            "-r",
                            str(build_dir / "requirements.txt"),
                        ]
                    )
                elif source == "packages":
                    if packages_text.strip():
                        frozen_req.write_text(packages_text, encoding="utf-8")
                        os.chown(frozen_req, entry.pw_uid, entry.pw_gid)
                        steps.append(
                            [
                                str(venv_python),
                                "-m",
                                "pip",
                                "install",
                                "--disable-pip-version-check",
                                "-r",
                                str(frozen_req),
                            ]
                        )
                    else:
                        log.write(
                            "archived state had no packages; venv left bare\n"
                        )
                elif not specs:
                    log.write("no requirements.txt; venv left bare\n")
                if specs:
                    steps.append(
                        [
                            str(venv_python),
                            "-m",
                            "pip",
                            "install",
                            "--disable-pip-version-check",
                            *specs,
                        ]
                    )
                for argv in steps:
                    log.write(f"$ {' '.join(argv)}\n")
                    log.flush()
                    returncode = _run_as_user_logged(argv, entry, log, timeout=900)
                    if returncode != 0:
                        raise RuntimeError(
                            f"command failed ({returncode}): {argv[0]}"
                        )
                if specs:
                    log.write(f"extra packages installed: {', '.join(specs)}\n")
        except Exception:
            _make_removable(build_dir)
            shutil.rmtree(build_dir, ignore_errors=True)
            raise
        finally:
            frozen_req.unlink(missing_ok=True)

    def venv_pip(
        self, bot: str, action: str, specs: list[str]
    ) -> dict[str, object]:
        """Run the live venv's pip as the bot's OS user.

        The venv lives in the bot's current/ tree, whose files the
        bot's group can write — a bot could replace parts of its own
        venv, so the manager must never execute the venv's python
        itself. Every pip verb (install, uninstall, list, freeze)
        therefore runs as bm-<bot> through here.
        """
        venv_python = self.root / "bots" / bot / "current" / ".venv" / "bin" / "python"
        if not venv_python.exists():
            if action == "list":
                return {"returncode": 0, "output": "[]"}
            if action == "freeze":
                return {"returncode": 0, "output": ""}
            raise RuntimeError(
                "this bot has no virtual environment yet; "
                "deploy a release first"
            )
        entry = self._bot_entry(bot)
        base = [str(venv_python), "-m", "pip"]
        timeout = 600
        if action == "install":
            argv = [*base, "install", "--disable-pip-version-check", *specs]
        elif action == "uninstall":
            from botmgr.packages import package_name

            argv = [
                *base,
                "uninstall",
                "-y",
                *[package_name(spec) for spec in specs],
            ]
        elif action == "list":
            argv = [*base, "list", "--format=json", "--disable-pip-version-check"]
            timeout = 60
        else:  # freeze
            argv = [*base, "freeze", "--disable-pip-version-check"]
            timeout = 120
        returncode, output = _run_as_user_capture(argv, entry, timeout)
        if action in ("install", "uninstall"):
            output = output[-4000:]
        return {"returncode": returncode, "output": output}

    def remove_build(self, bot: str, build_id: str) -> None:
        """Remove a build tree, including any bot-owned files a
        failed or timed-out build left in it (the manager cannot
        unlink inside bot-owned directories itself)."""
        validate_release_id(build_id)
        target = self.root / "bots" / bot / "releases" / f".build-{build_id}"
        if target.is_symlink():
            raise RuntimeError(f"refusing a symlinked build tree: {target}")
        if target.exists():
            _make_removable(target)
            shutil.rmtree(target, ignore_errors=True)

    def swap_current(self, bot: str, build_id: str) -> None:
        """Replace the bot's current/ with a published build tree.

        The bot folder belongs to the bot user and the manager has
        traverse-only access to it, so the manager cannot rename
        inside it; the swap is done here. The outgoing tree is first
        renamed aside (the manager has already archived it), the build
        tree is renamed into place, and only then is the outgoing tree
        deleted — if the second rename fails, the outgoing tree is
        renamed back, so the bot is never left without a current/.
        """
        validate_release_id(build_id)
        bot_dir = self.root / "bots" / bot
        build = bot_dir / "releases" / f".build-{build_id}"
        if build.is_symlink() or not build.is_dir():
            raise RuntimeError(f"build tree missing: {build}")
        current = bot_dir / "current"
        outgoing = bot_dir / "releases" / f".outgoing-{os.urandom(3).hex()}"
        moved = False
        if os.path.lexists(current):
            if current.is_symlink() or not current.is_dir():
                raise RuntimeError(f"current is not a directory: {current}")
            os.rename(current, outgoing)
            moved = True
        try:
            os.rename(build, current)
        except OSError:
            if moved:
                os.rename(outgoing, current)
            raise
        if moved:
            _make_removable(outgoing)
            shutil.rmtree(outgoing, ignore_errors=True)

    def archive_current(
        self, bot: str, release_id: str, packages: str, meta: str
    ) -> None:
        """Archive the bot's current/ under releases/<release_id>.

        The archive runs here because current/ also holds files the
        bot created at runtime, which the manager may not be able to
        read. What is stored is a manifest plus content-addressed
        blobs (see botmgr.relstore): file contents live once in the
        bot's blobs/ under their SHA-256, so an archive costs only
        the bytes of the files that changed. The venv is not stored —
        the manager's freeze of it arrives as ``packages`` and is
        kept as packages.txt, next to the release metadata.
        current/.env (dotenv-mode plaintext secrets) is never
        archived: secrets are regenerated from the secret store at
        start, they do not belong in a rollback snapshot. The archive
        and the blobs are tightened to manager ownership (0750/0640)
        with the bot's group allowed to read: nothing at runtime
        reads them, and a bot must not be able to rewrite its own
        rollback history."""
        validate_release_id(release_id)
        bot_dir = self.root / "bots" / bot
        current = bot_dir / "current"
        if current.is_symlink() or not current.is_dir():
            raise RuntimeError(f"current tree missing: {current}")
        blobs_dir = bot_dir / "blobs"
        blobs_dir.mkdir(parents=True, exist_ok=True)
        target = bot_dir / "releases" / release_id
        if target.is_symlink():
            raise RuntimeError(f"refusing a symlinked archive: {target}")
        shutil.rmtree(target, ignore_errors=True)
        target.mkdir()
        entries, digest, _new_blobs = relstore.archive_tree(current, blobs_dir)
        relstore.write_manifest(target, entries, digest)
        (target / "packages.txt").write_text(packages, encoding="utf-8")
        (target / "release.json").write_text(meta, encoding="utf-8")
        # The archive and the blob store belong to the manager (so
        # the manager can read them back for a rollback); the files
        # were made by root and may carry any owner, so ownership is
        # set explicitly here.
        manager_uid = os.stat(self.root).st_uid
        try:
            gid = pwd.getpwnam(username_for(bot)).pw_gid
        except KeyError:
            gid = -1
        for dirpath, _dirnames, filenames in os.walk(target):
            os.chown(dirpath, manager_uid, gid, follow_symlinks=False)
            os.chmod(dirpath, 0o750, follow_symlinks=False)
            for name in filenames:
                file_path = Path(dirpath) / name
                if not file_path.is_symlink():
                    os.chown(file_path, manager_uid, gid, follow_symlinks=False)
                    os.chmod(file_path, 0o640, follow_symlinks=False)
        os.chown(blobs_dir, manager_uid, gid, follow_symlinks=False)
        os.chmod(blobs_dir, 0o750, follow_symlinks=False)
        for blob in blobs_dir.iterdir():
            if blob.is_symlink() or not blob.is_file():
                continue
            os.chown(blob, manager_uid, gid, follow_symlinks=False)
            os.chmod(blob, 0o640, follow_symlinks=False)

    def store_deploy_log(self, bot: str, release_id: str) -> None:
        """Move a finished deploy's log from releases/ to logs/.

        The deploy worker runs as the manager and writes the log next
        to the build tree in releases/ (manager-owned); logs/ itself
        is bot-owned, so the manager can neither create nor delete
        files there and the move goes through here. The log stays
        manager-owned after the move: the manager reads it back for
        the panel, and removal is remove_deploy_log below."""
        validate_release_id(release_id)
        bot_dir = self.root / "bots" / bot
        source = bot_dir / "releases" / f"{release_id}.deploy.log"
        if not source.is_file():
            return
        logs_dir = bot_dir / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        os.replace(source, logs_dir / f"{release_id}.deploy.log")

    def remove_deploy_log(self, bot: str, release_id: str) -> None:
        validate_release_id(release_id)
        path = self.root / "bots" / bot / "logs" / f"{release_id}.deploy.log"
        path.unlink(missing_ok=True)

    def tree_fingerprint(self, bot: str, target: str) -> str | None:
        """Content fingerprint of current/, of a build tree, or of
        one archived state, used to tell whether two trees match.
        ``target`` is "current", a ".build-<id>" tree, or a release
        id; an archived state's fingerprint is the tree hash stored
        in its manifest (older full-copy archives are hashed from
        their files)."""
        bot_dir = self.root / "bots" / bot
        if target == "current":
            tree = bot_dir / "current"
            if tree.is_symlink() or not tree.is_dir():
                return None
            return tree_fingerprint(tree, archive=False)
        if target.startswith(".build-"):
            validate_release_id(target[len(".build-"):])
            tree = bot_dir / "releases" / target
            if tree.is_symlink() or not tree.is_dir():
                return None
            return tree_fingerprint(tree, archive=False)
        validate_release_id(target)
        tree = bot_dir / "releases" / target
        if tree.is_symlink() or not tree.is_dir():
            return None
        stored = relstore.manifest_tree_hash(tree)
        if stored is not None:
            return stored
        return tree_fingerprint(tree, archive=True)

    def delete_user(self, bot: str) -> None:
        user = username_for(bot)
        if _user_exists(user):
            _kill_user_processes(user)
            proc = _run(["userdel", user])
            if proc.returncode != 0:
                _kill_user_processes(user)
                proc = _run(["userdel", user])
            if proc.returncode != 0:
                raise RuntimeError(f"userdel failed: {proc.stderr.strip()}")

    def store_credential(self, bot: str, text: str) -> None:
        """Encrypt a bot's .env text with systemd-creds, as root.

        The manager process cannot do this itself: encrypting with the
        host key demands interactive authentication from an
        unprivileged caller (io.systemd.InteractiveAuthenticationRequired),
        so the privileged helper performs it. The credential name must
        match the one the bot's unit passes to LoadCredentialEncrypted.
        """
        binary = shutil.which("systemd-creds")
        if binary is None:
            raise RuntimeError("systemd-creds is not available on this host")
        secrets_dir = self.root / "secrets"
        secrets_dir.mkdir(parents=True, exist_ok=True)
        dest = secrets_dir / f"{bot}.cred"
        # The plaintext is fed on stdin ("-"), never written to a
        # temporary file: the .env text must not touch the disk in the
        # clear on its way into the encrypted credential.
        proc = _run(
            [binary, "encrypt", f"--name=botmgr-{bot}", "-", str(dest)],
            input_text=text,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"systemd-creds encrypt failed: {proc.stderr.strip()}"
            )
        dest.chmod(0o600)

    def delete_bot_files(self, bot: str) -> None:
        bots_root = (self.root / "bots").resolve()
        target = bots_root / bot
        if target.parent != bots_root:
            raise RuntimeError(f"bot directory escapes the bots tree: {target}")
        if target.is_symlink():
            # Never follow or remove through a link planted in the tree.
            raise RuntimeError(f"refusing to remove symlinked bot directory: {target}")
        if target.exists():
            # Nothing running as the bot user may survive into the
            # removal: a live process can recreate files mid-delete,
            # and userdel refuses while the user owns any process —
            # either one leaves the tree behind for the next bot that
            # reuses the name.
            with contextlib.suppress(Exception):
                self._tmux(bot, "kill-server")
            _kill_user_processes(username_for(bot))
            try:
                shutil.rmtree(target)
            except OSError:
                _make_removable(target)
                shutil.rmtree(target)

    # -- tmux / process control ---------------------------------------------
    def _tmux(self, bot: str, *args: str) -> subprocess.CompletedProcess[str]:
        user = username_for(bot)
        # Drop privileges with su, not runuser: on this platform a tmux
        # server started under runuser is killed when runuser's session
        # ends, while under su it persists (verified in the dev VM).
        # Arguments go through shlex.join, so the pane command string and
        # paths reach tmux as single words.
        command = shlex.join(
            [
                "tmux",
                # -u forces UTF-8 mode regardless of the (often unset)
                # locale under systemd; without it, older tmux builds
                # replace non-ASCII output (arrows, Japanese, …) in
                # panes, which then lands garbled in the console log.
                "-u",
                "-L",
                socket_name_for(bot),
                "-f",
                str(self.package_dir / "tmux.conf"),
                *args,
            ]
        )
        argv = ["su", "-s", "/bin/sh", user, "-c", command]
        # tmux daemonizes its server, which keeps inherited pipe FDs open;
        # capturing through pipes would block until the server exits.
        # Temporary files have no EOF semantics, so the call returns as soon
        # as the tmux client itself is done. They are read back as UTF-8
        # explicitly: the locale here is not guaranteed to be one.
        with (
            tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace") as out,
            tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace") as err,
        ):
            proc = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                timeout=120,
                check=False,
            )
            out.seek(0)
            err.seek(0)
            return subprocess.CompletedProcess(
                argv, proc.returncode, out.read(), err.read()
            )

    def _pane_pid(self, bot: str) -> int | None:
        proc = self._tmux(bot, "display-message", "-p", "-t", "main", "#{pane_pid}")
        if proc.returncode != 0:
            return None
        try:
            return int(proc.stdout.strip())
        except ValueError:
            return None

    def _pane_exit_code(self, bot: str) -> int | None:
        proc = self._tmux(
            bot, "display-message", "-p", "-t", "main", "#{pane_dead_status}"
        )
        if proc.returncode != 0:
            return None
        text = proc.stdout.strip()
        try:
            return int(text)
        except ValueError:
            return None

    def set_system_time(self, epoch: float) -> None:
        """Set the host clock (root only). The value comes from an
        SNTP answer the manager obtained; the range was validated
        at dispatch. Nothing else about time (timezone, NTP daemons)
        is touched."""
        time.clock_settime(time.CLOCK_REALTIME, epoch)

    def rotate_tls(self) -> str:
        """Renew the manager's TLS pair and re-seal the new private
        key (sealed installs, botmgr.keyseal): the running manager
        cannot encrypt under the host key itself, so renewal of a
        sealed key is delegated here. The renewed pair takes effect
        when the manager restarts and PID 1 delivers the new key."""
        from botmgr.keyseal import cred_path, systemd_creds_encrypt
        from botmgr.tls import cert_fingerprint, rotate_tls_material

        if not rotate_tls_material(self.root):
            raise RuntimeError("TLS renewal was not due")
        key_path = self.root / "tls-key.pem"
        systemd_creds_encrypt(
            "tls-key", key_path.read_bytes(), cred_path(self.root, "tls-key")
        )
        key_path.unlink()
        return cert_fingerprint(self.root / "tls-cert.pem")

    def remove_credential_key(self, bot: str, key: str) -> list[str]:
        """Remove one key from a bot's credential, as root, and return
        the remaining key names. The manager never sees the values:
        decryption, editing and re-encryption all happen here. Removing
        the last key removes the credential itself."""
        env = self._credential_env(bot)
        env.pop(key, None)
        if env:
            self.store_credential(bot, format_env_text(env))
        else:
            (self.root / "secrets" / f"{bot}.cred").unlink(missing_ok=True)
        return sorted(env)

    def _credential_env(self, bot: str) -> dict[str, str]:
        """Decrypt this bot's systemd-creds credential (root only) and
        parse its .env content. The credential name is bound to the bot,
        so another bot's file cannot be substituted (PLAN 3.3)."""
        cred = self.root / "secrets" / f"{bot}.cred"
        if not cred.exists():
            raise RuntimeError(f"no credential stored for bot {bot}")
        proc = _run(
            [
                "systemd-creds",
                "decrypt",
                f"--name=botmgr-{bot}",
                str(cred),
                "-",
            ]
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"systemd-creds decrypt failed: {proc.stderr.strip()}"
            )
        return parse_env_text(proc.stdout)

    def _unit_name(self, bot: str) -> str:
        return f"botenclave-bot-{bot}.service"

    def _start_via_unit(
        self, bot: str, launch: dict[str, object]
    ) -> ProcessIdentity:
        """systemd mode (PLAN 3.3): write the secret-free launch.json and
        start the bot's unit. PID 1 decrypts the credential; the helper
        never sees plaintext here, and refuses to write one to disk."""
        if launch.get("secret_keys"):
            raise RuntimeError(
                "this bot's secret backend cannot be delivered through a"
                " systemd unit; switch the bot to the systemd-creds backend"
            )
        unit = self._unit_name(bot)
        unit_path = Path("/etc/systemd/system") / unit
        if not unit_path.exists():
            raise RuntimeError(
                f"unit {unit} is not installed; run"
                f" `botmgr systemd install-bot {bot}` first"
            )
        bot_dir = self.root / "bots" / bot
        payload: dict[str, object] = {
            key: launch[key]
            for key in ("command", "cwd", "env", "env_text", "rlimits")
            if key in launch
        }
        if launch.get("dotenv_mode"):
            payload["dotenv_mode"] = True
        target = bot_dir / "launch.json"
        tmp = bot_dir / f".launch.json.tmp-{os.urandom(4).hex()}"
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        _run(["chown", f"root:{username_for(bot)}", str(tmp)])
        tmp.chmod(0o640)
        os.replace(tmp, target)
        proc = _run(["systemctl", "start", unit])
        if proc.returncode != 0:
            raise RuntimeError(f"systemctl start failed: {proc.stderr.strip()}")
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            pid = self._pane_pid(bot)
            if pid is not None:
                identity = procident.read_identity(pid)
                if identity is not None:
                    return identity
            time.sleep(0.2)
        raise RuntimeError("bot unit started but no pane appeared")

    def start_bot(self, bot: str, launch: dict[str, object]) -> ProcessIdentity:
        user = username_for(bot)
        work_dir = self.root / "bots" / bot / "current"
        launch = dict(launch)
        if launch.pop("via_unit", False):
            return self._start_via_unit(bot, launch)
        env_obj = launch.get("env")
        env: dict[str, str] = dict(env_obj) if isinstance(env_obj, dict) else {}
        if launch.pop("use_credential", False):
            # Secret values win over the plain launch env and never pass
            # through the manager process.
            env.update(self._credential_env(bot))
        if launch.pop("dotenv_mode", False):
            # dotenv compatibility mode (PLAN 2.8): the merged env also
            # lands as current/.env, bot-owned 0600. Plaintext on disk is
            # the documented weakness of this mode.
            dotenv = work_dir / ".env"
            tmp = work_dir / f".env.tmp-{os.urandom(4).hex()}"
            tmp.write_text(format_env_text(env), encoding="utf-8")
            _run(["chown", f"{user}:{user}", str(tmp)])
            tmp.chmod(0o600)
            os.replace(tmp, dotenv)
        launch["env"] = env
        fifo = work_dir / f".launch-{os.urandom(6).hex()}.fifo"
        os.mkfifo(fifo, 0o600)
        package_parent = str(self.package_dir.parent)
        # The pane command runs through /bin/sh (tmux default-shell):
        # build it with shlex.join so every path is quoted as a single
        # word — an install path containing spaces or shell characters
        # must neither break the start nor inject into the pane shell.
        pane_command = "exec " + shlex.join(
            [
                "env",
                f"PYTHONPATH={package_parent}",
                "/usr/bin/python3",
                "-m",
                "botmgr.launcher",
                str(fifo),
            ]
        )
        try:
            _run(["chown", f"{user}:{user}", str(fifo)])
            # A leftover session can only be a zombie: the supervisor calls
            # start only for bots it believes are stopped, and a live one
            # would have been adopted by reconcile instead. Clear it so a
            # crashed predecessor cannot block the start forever.
            self._tmux(bot, "kill-session", "-t", "main")
            # The server reads botmgr/tmux.conf at start (via -f in
            # _tmux), so default-shell and remain-on-exit already apply to
            # this first pane.
            proc = self._tmux(
                bot,
                "new-session",
                "-d",
                "-s",
                "main",
                "-x",
                "200",
                "-y",
                "50",
                pane_command,
            )
            if proc.returncode != 0:
                raise RuntimeError(
                    f"tmux new-session failed: {proc.stderr.strip()}"
                )
        except Exception:
            # _tmux raises on timeout instead of returning a failed
            # process; the FIFO must not leak on that path either.
            fifo.unlink(missing_ok=True)
            raise
        try:
            # Attach log capture before the bot starts producing output.
            self.set_capture(bot, True)
            # Capture the pane's identity BEFORE unblocking the shim.
            # The shim is blocked opening the FIFO, so its process
            # cannot exit yet; and because it execs into the bot (same
            # pid, same start time), the identity read now names the
            # bot itself. Reading it after the FIFO write instead raced
            # with bots that exit the instant they start: by the time
            # the helper looked, tmux had already reaped the pane
            # process and the start failed as "vanished".
            identity: ProcessIdentity | None = None
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                pid = self._pane_pid(bot)
                if pid is not None:
                    identity = procident.read_identity(pid)
                    if identity is not None:
                        break
                time.sleep(0.05)
            if identity is None:
                raise RuntimeError("pane process vanished during start")
            # Writing the launch configuration unblocks the shim and
            # it execs into the bot. The write waits for the reader
            # with a bound, so a pane that died before the shim
            # started cannot hang the helper.
            payload = json.dumps(launch).encode()
            try:
                _write_fifo(fifo, payload, timeout=10.0)
            except (OSError, RuntimeError) as exc:
                raise RuntimeError(f"writing launch FIFO failed: {exc}") from exc
            return identity
        except Exception:
            # Any failure after the session exists must not leak the
            # session or the (possibly secret-bearing) FIFO.
            self._tmux(bot, "kill-session", "-t", "main")
            fifo.unlink(missing_ok=True)
            raise

    def bot_status(
        self, bot: str, identity: ProcessIdentity
    ) -> tuple[bool, int | None]:
        if procident.verify(identity):
            return True, None
        return False, self._pane_exit_code(bot)

    # -- console / capture ---------------------------------------------------
    def _capture_target(self, bot: str) -> Path:
        return self.root / "bots" / bot / "logs" / "console.log"

    def capture_state(self, bot: str) -> bool:
        proc = self._tmux(bot, "display-message", "-p", "-t", "main", "#{pane_pipe}")
        return proc.returncode == 0 and proc.stdout.strip() == "1"

    def set_capture(self, bot: str, enabled: bool) -> None:
        currently = self.capture_state(bot)
        if enabled and not currently:
            target = self._capture_target(bot)
            # The writer stamps every saved line with its write time.
            command = shlex.join(
                [
                    "/usr/bin/python3",
                    str(self.package_dir / "logwriter.py"),
                    str(target),
                ]
            )
            proc = self._tmux(bot, "pipe-pane", "-t", "main", command)
            if proc.returncode != 0:
                raise RuntimeError(f"pipe-pane failed: {proc.stderr.strip()}")
        elif not enabled and currently:
            proc = self._tmux(bot, "pipe-pane", "-t", "main")
            if proc.returncode != 0:
                raise RuntimeError(f"pipe-pane close failed: {proc.stderr.strip()}")

    def _send_keys(
        self, bot: str, text: str, enter: bool, session: str = "main"
    ) -> None:
        # Internal only (shell_run types its command line): there is
        # deliberately no helper op for key injection any more — the
        # console's one input path is the byte stream.
        if text:
            proc = self._tmux(bot, "send-keys", "-t", session, "-l", "--", text)
            if proc.returncode != 0:
                raise RuntimeError(f"send-keys failed: {proc.stderr.strip()}")
        if enter:
            proc = self._tmux(bot, "send-keys", "-t", session, "Enter")
            if proc.returncode != 0:
                raise RuntimeError(f"send-keys Enter failed: {proc.stderr.strip()}")

    def _shell_command(self, bot: str) -> list[str]:
        """The shell session's pane command. The shell's environment
        mirrors the bot's own runtime so bare command names mean the
        same thing interactively as they do for the bot: the venv's
        bin directory comes first in PATH (with VIRTUAL_ENV set), so
        python3 and pip resolve to the bot's venv — never to the
        host's externally managed Python — followed by the sysroot
        prefixes the launcher gives the bot itself, so tools
        installed from the panel work interactively too. The host's
        standard directories stay last: this is the bot user's own
        operator shell (file tools and git are legitimate work
        there), not a sandbox, so PATH ordering — not removal — is
        the guarantee. HOME is the bot's current/ directory, the
        same working tree the shell starts in. The manager's own
        PYTHONPATH / PYTHONHOME are explicitly removed: the tmux
        server inherits them from the helper's environment, and with
        them the venv's python3 would import the manager's packages
        (the launcher strips them for the bot itself; the shell
        needs the same hygiene)."""
        work_dir = self.root / "bots" / bot / "current"
        assignments = [f"HOME={work_dir}"]
        path_parts: list[str] = []
        venv = work_dir / ".venv"
        if (venv / "bin").is_dir():
            assignments.append(f"VIRTUAL_ENV={venv}")
            path_parts.append(str(venv / "bin"))
        extra = syspackages.env_for(syspackages.tree_dir(self.root, bot))
        if "PATH" in extra:
            path_parts.append(extra["PATH"])
        path_parts.append("/usr/local/bin:/usr/bin:/bin")
        assignments.append(f"PATH={':'.join(path_parts)}")
        if "LD_LIBRARY_PATH" in extra:
            assignments.append(f"LD_LIBRARY_PATH={extra['LD_LIBRARY_PATH']}")
        if "XDG_DATA_DIRS" in extra:
            assignments.append(
                f"XDG_DATA_DIRS={extra['XDG_DATA_DIRS']}:/usr/local/share:/usr/share"
            )
        return [
            "/usr/bin/env",
            "-u",
            "PYTHONPATH",
            "-u",
            "PYTHONHOME",
            *assignments,
            "/bin/sh",
        ]

    def ensure_shell(self, bot: str) -> None:
        """Make sure the bot's tmux server has a "shell" session: an
        interactive /bin/sh as the bot user in current/, for install
        scripts and other manual work. It carries no log capture (what
        is typed there, installers' output included, is not part of
        the bot's console log) and no privilege beyond the bot's own:
        the bot's deployed code runs as the same user."""
        work_dir = self.root / "bots" / bot / "current"
        proc = self._tmux(bot, "has-session", "-t", "shell")
        if proc.returncode == 0:
            dead = self._tmux(
                bot, "display-message", "-p", "-t", "shell", "#{pane_dead}"
            )
            if dead.stdout.strip() == "1":
                proc = self._tmux(
                    bot,
                    "respawn-pane",
                    "-k",
                    "-t",
                    "shell",
                    "-c",
                    str(work_dir),
                    *self._shell_command(bot),
                )
                if proc.returncode != 0:
                    raise RuntimeError(
                        f"respawn-pane failed: {proc.stderr.strip()}"
                    )
            return
        proc = self._tmux(
            bot,
            "new-session",
            "-d",
            "-s",
            "shell",
            "-c",
            str(work_dir),
            *self._shell_command(bot),
        )
        if proc.returncode != 0:
            raise RuntimeError(f"new-session failed: {proc.stderr.strip()}")

    def shell_run(
        self, bot: str, rel: str, args: str = "", preview: bool = False
    ) -> str:
        """Type a file's run command into the bot's shell session and
        return the command line used. The file must live in current/
        (the file manager's resolution rules apply: no symlinks, no
        escapes). Scripts run through their interpreter, so no
        executable bit is needed; anything else is executed directly.

        args is an optional argument string for the file (the panel's
        command-edit field, e.g. "--no-install" for an install
        script): it is split with shlex and every token is quoted
        back into the typed line, so it can only ever become
        arguments to this one command. With preview=True the line is
        computed and returned without typing anything."""
        bot_root = self.root / "bots" / bot
        parts = fileops._split(rel)
        if not parts:
            raise fileops.FileOpError("bad_path", "a file path is required")
        target = fileops._resolve(bot_root, "current", rel)
        if not target.is_file():
            raise fileops.FileOpError("not_file", f"not a file: {rel}")
        rel_posix = "/".join(parts)
        if rel_posix.endswith(".sh"):
            argv = ["bash", rel_posix]
        elif rel_posix.endswith(".py"):
            python = "python3"
            candidate = bot_root / "current" / ".venv" / "bin" / "python"
            if candidate.exists():
                python = str(candidate)
            argv = [python, rel_posix]
        else:
            argv = ["./" + rel_posix]
        if args:
            if len(args) > 512:
                raise fileops.FileOpError(
                    "bad_args", "arguments are too long (512 characters max)"
                )
            try:
                argv += shlex.split(args)
            except ValueError as exc:
                raise fileops.FileOpError(
                    "bad_args", f"cannot parse arguments: {exc}"
                ) from None
        line = shlex.join(argv)
        if preview:
            return line
        self.ensure_shell(bot)
        self._send_keys(bot, line, True, session="shell")
        return line

    def console_clear_history(self, bot: str) -> None:
        proc = self._tmux(bot, "clear-history", "-t", "main")
        if proc.returncode != 0:
            raise RuntimeError(f"clear-history failed: {proc.stderr.strip()}")

    def disk_usage(self, bot: str) -> int:
        # A file interned in the shared package store counts toward
        # this bot only while this bot is its sole user (link count
        # two: the store's name and this bot's). Once another bot
        # links the same content, the bytes are shared and count
        # toward no single bot — so a bot's figure stays close to
        # the space deleting that bot would free.
        shared = pkgstore.store_inodes(self.root)
        total = 0
        base = self.root / "bots" / bot
        for dirpath, _dirnames, filenames in os.walk(base, followlinks=False):
            for name in filenames:
                try:
                    info = os.lstat(os.path.join(dirpath, name))
                except OSError:
                    continue
                if (info.st_dev, info.st_ino) in shared and info.st_nlink > 2:
                    continue
                total += info.st_size
        return total

    # -- file management (PLAN 2.8; validation lives in botmgr.fileops) ------
    def _bot_root(self, bot: str) -> Path:
        return self.root / "bots" / bot

    def file_list(self, bot: str, zone: str, rel: str) -> list[dict[str, object]]:
        return [
            entry.to_json()
            for entry in fileops.list_dir(self._bot_root(bot), zone, rel)
        ]

    def file_read(self, bot: str, zone: str, rel: str) -> dict[str, object]:
        return fileops.read_file(self._bot_root(bot), zone, rel)

    def _chown_written(self, bot: str, zone: str, path: Path) -> None:
        """Hand a helper-written path to its real owner. The helper
        runs as root, so without this a panel-written file lands
        root-owned inside somebody else's tree. Files in current/
        belong to the manager with the bot's group, like everything
        the deploy pipeline publishes there. Best effort: a non-root
        executor (direct mode) already owns what it writes. Symlinks
        are never followed."""
        try:
            bot_entry = pwd.getpwnam(username_for(bot))
        except KeyError:
            return
        if zone == "current":
            uid, gid = os.stat(self.root).st_uid, bot_entry.pw_gid
        else:
            return
        try:
            if path.is_symlink():
                return
            os.chown(path, uid, gid, follow_symlinks=False)
            if not path.is_dir():
                # Ownership moved to the manager, so the bot's access
                # now runs through the group: a file that was private
                # to its creator (0600) must gain group read/write, or
                # the bot loses its own file the moment the panel (or
                # an upload) rewrites it.
                mode = path.stat().st_mode
                widened = mode | 0o660 | (0o110 if mode & 0o111 else 0)
                os.chmod(path, widened, follow_symlinks=False)
        except OSError:
            pass

    def file_write(self, bot: str, zone: str, rel: str, content: str) -> None:
        target = fileops.write_file(self._bot_root(bot), zone, rel, content)
        self._chown_written(bot, zone, target)

    def file_mkdir(self, bot: str, zone: str, rel: str) -> None:
        target = fileops.make_dir(self._bot_root(bot), zone, rel)
        self._chown_written(bot, zone, target)
        target.chmod(0o770 if zone == "current" else 0o750)

    def file_delete(self, bot: str, zone: str, rel: str) -> None:
        fileops.delete_path(self._bot_root(bot), zone, rel)

    def file_rename(self, bot: str, zone: str, src: str, dst: str) -> None:
        fileops.rename_path(self._bot_root(bot), zone, src, dst)

    def install_tree(self, bot: str, source: str) -> dict[str, object]:
        """Copy a manager-staged tree into the bot's current/ (the
        file/folder upload). The staging area must live under the data
        root's tmp/ — that is the only place the manager may stage an
        upload — and symlinks are refused outright: an upload carries
        plain files only, and a link could redirect the copy (or the
        chown) outside current/. A top-level .venv entry is refused:
        the live virtual environment is rebuilt by deploys and package
        operations, never overwritten by an upload. Copied files
        become manager-owned with the bot's group, 0660; directories
        0770, matching what the deploy pipeline publishes."""
        src = Path(source)
        tmp_real = Path(os.path.realpath(self.root / "tmp"))
        src_real = Path(os.path.realpath(src))
        if src_real != tmp_real and tmp_real not in src_real.parents:
            raise RuntimeError("upload staging area is outside the data root tmp/")
        if not src.is_dir():
            raise RuntimeError("upload staging area is missing")
        if (src / ".venv").exists():
            raise RuntimeError("upload must not contain a .venv directory")
        current_dir = self.root / "bots" / bot / "current"
        current_dir.mkdir(parents=True, exist_ok=True)
        manager_uid = os.stat(self.root).st_uid
        gid = pwd.getpwnam(username_for(bot)).pw_gid
        files = 0
        total = 0
        for dirpath, dirnames, filenames in os.walk(src):
            for name in (*dirnames, *filenames):
                if (Path(dirpath) / name).is_symlink():
                    raise RuntimeError(f"upload contains a symlink: {name}")
            rel_dir = Path(dirpath).relative_to(src)
            dest_dir = current_dir / rel_dir
            dest_dir.mkdir(parents=True, exist_ok=True)
            if rel_dir != Path("."):
                os.chown(dest_dir, manager_uid, gid)
                dest_dir.chmod(0o770)
            for name in filenames:
                staged = Path(dirpath) / name
                dest = dest_dir / name
                shutil.copyfile(staged, dest)
                os.chown(dest, manager_uid, gid)
                dest.chmod(0o660)
                files += 1
                total += staged.stat().st_size
        return {"files": files, "bytes": total}

    def stop_bot(self, bot: str, identity: ProcessIdentity, grace: float) -> int:
        exit_code = self._pane_exit_code(bot)
        if procident.verify(identity):
            targets = _descendants_of(identity.pid)
            targets.add(identity.pid)
            # Remember each target's start time: the grace wait below can
            # take a minute, and a PID recycled in that window must never
            # be signalled — it names an unrelated process by then.
            snapshot = {
                pid: start
                for pid in targets
                if (start := procident.start_time_of(pid)) is not None
            }
            _signal_all(targets, 15)  # SIGTERM
            deadline = time.monotonic() + grace
            while time.monotonic() < deadline and procident.verify(identity):
                time.sleep(0.1)
            if procident.verify(identity):
                _signal_all(_still_ours(snapshot), 9)  # SIGKILL
                for _ in range(20):
                    if not procident.verify(identity):
                        break
                    time.sleep(0.1)
            # Sweep any descendant that survived (e.g. it escaped the
            # process group with setsid but is still our descendant by birth
            # is impossible after reparenting; this catches the ones that
            # were still in the tree when we snapshotted it).
            _signal_all(_still_ours(snapshot), 9)
            exit_code = self._pane_exit_code(bot)
        self._tmux(bot, "kill-session", "-t", "main")
        # If the bot also has a systemd unit, stop it so the unit's main
        # process (botunit) exits instead of lingering as an empty unit.
        unit_path = Path("/etc/systemd/system") / self._unit_name(bot)
        if unit_path.exists():
            _run(["systemctl", "stop", self._unit_name(bot)])
        return exit_code if exit_code is not None else -1


def tree_fingerprint(tree: Path, *, archive: bool) -> str:
    """Hash a tree's structure and file contents, with the same
    exclusions as the archive scan (venv, dotenv secrets, bytecode
    caches and non-regular files never take part). An archive's
    bookkeeping files (packages.txt, release.json at its root) are
    not part of the live tree and are skipped as well. Symlinks are
    compared by target and never followed. The scan lives in
    botmgr.relstore so a manifest's tree hash and a live tree's
    fingerprint always use the same canonical form."""
    _entries, digest = relstore.scan_tree(tree, archive=archive)
    return digest


def _write_fifo(fifo: Path, payload: bytes, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    fd: int | None = None
    while fd is None:
        try:
            fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
        except OSError:
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    "timed out waiting for the launcher shim to open the FIFO"
                ) from None
            time.sleep(0.05)
    try:
        os.set_blocking(fd, True)
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            view = view[written:]
    finally:
        os.close(fd)


def _descendants_of(pid: int) -> set[int]:
    children: dict[int, list[int]] = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rparen = stat.rfind(")")
        if rparen < 0:
            continue
        fields = stat[rparen + 2 :].split()
        if len(fields) <= 1:
            continue
        try:
            ppid = int(fields[1])
        except ValueError:
            continue
        children.setdefault(ppid, []).append(int(entry.name))
    found: set[int] = set()
    stack = [pid]
    while stack:
        current = stack.pop()
        for child in children.get(current, []):
            if child not in found:
                found.add(child)
                stack.append(child)
    return found


def _signal_all(pids: set[int], sig: int) -> None:
    for pid in pids:
        try:
            os.kill(pid, sig)
        except OSError:
            pass


def _still_ours(snapshot: dict[int, int]) -> set[int]:
    """Filter a {pid: start_time} snapshot to processes that are still
    the very processes it recorded (same PID, same start time)."""
    return {
        pid
        for pid, start in snapshot.items()
        if procident.start_time_of(pid) == start
    }


def _build_executor() -> SystemExecutor:
    root = Path(os.environ.get("BOTENCLAVE_ROOT", str(DEFAULT_ROOT)))
    package_dir_env = os.environ.get("BOTENCLAVE_PACKAGE_DIR")
    package_dir = Path(package_dir_env) if package_dir_env else None
    manager_group = os.environ.get("BOTENCLAVE_MANAGER_GROUP") or None
    if manager_group is None and "SUDO_USER" not in os.environ:
        # Direct (non-sudo) run: the manager is this same user, so its
        # primary group is the group that needs read access to bot logs.
        try:
            manager_group = grp.getgrgid(os.getegid()).gr_name
        except KeyError:
            manager_group = None
    return SystemExecutor(
        root, manager_group=manager_group, package_dir=package_dir
    )


def _set_winsize(fd: int, cols: int, rows: int) -> None:
    import fcntl
    import struct
    import termios

    fcntl.ioctl(
        fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0)
    )


def _session_exists(executor: SystemExecutor, bot: str, session: str = "main") -> bool:
    try:
        proc = executor._tmux(bot, "has-session", "-t", session)
    except OSError:
        return False
    return proc.returncode == 0


def _wait_for_session(
    executor: SystemExecutor,
    bot: str,
    timeout: float = 30.0,
    interval: float = 0.25,
    session: str = "main",
) -> bool:
    """Wait for the bot's tmux session to appear.

    The console is often opened before the bot is started. Attaching
    immediately would fail, and tmux's error text would be forwarded
    as pane output, which the manager mistakes for a healthy stream
    and never falls back from. Poll instead; the caller gives up
    quietly when the bot never starts.
    """
    import time

    deadline = time.monotonic() + timeout
    while True:
        if _session_exists(executor, bot, session):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(interval)


def run_console_stream(
    executor: SystemExecutor, bot: str, cols: int, rows: int, session: str = "main"
) -> int:
    """Streaming console mode: attach a tmux client to the bot's pane on
    a fresh PTY (as the bot user) and pump raw terminal bytes between
    that PTY and this process's stdio, framed as newline-delimited JSON
    ({\"type\": \"data\", \"data\": <base64>} / {\"type\": \"resize\", ...}
    in, data / {\"type\": \"exit\"} out). This is the one helper mode that
    is not a single request/response: it lives exactly as long as the
    operator's console session, like the terminal proxy behind a
    hypervisor's web console."""
    import base64
    import pty
    import select

    bot = validate_bot_name(bot)
    if session not in CONSOLE_SESSIONS:
        return 2
    cols = min(max(cols, 1), 500)
    rows = min(max(rows, 1), 200)
    if session == "shell":
        # The shell is created on demand; the wait below then succeeds
        # immediately. For "main" a missing session means the bot is
        # not running, which the wait-and-degrade path handles.
        with contextlib.suppress(Exception):
            executor.ensure_shell(bot)
    if not _wait_for_session(executor, bot, session=session):
        # No pane to attach to: end without emitting any data, so
        # the manager degrades to snapshot polling for this console.
        sys.stdout.write(json.dumps({"type": "exit"}) + "\n")
        sys.stdout.flush()
        return 0
    user = username_for(bot)
    inner = shlex.join(
        [
            "env",
            "TERM=xterm-256color",
            "tmux",
            "-u",
            "-L",
            socket_name_for(bot),
            "-f",
            str(executor.package_dir / "tmux.conf"),
            "attach-session",
            "-t",
            session,
        ]
    )
    master, slave = pty.openpty()
    _set_winsize(master, cols, rows)
    proc = subprocess.Popen(
        ["su", "-s", "/bin/sh", user, "-c", inner],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        start_new_session=True,
        close_fds=True,
    )
    os.close(slave)
    stdout = sys.stdout.buffer

    def emit(frame: dict[str, object]) -> None:
        stdout.write(json.dumps(frame).encode() + b"\n")
        stdout.flush()

    try:
        pending = b""
        while True:
            ready, _, _ = select.select([0, master], [], [], 0.5)
            if master in ready:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    chunk = b""
                if not chunk:
                    break
                emit(
                    {
                        "type": "data",
                        "data": base64.b64encode(chunk).decode(),
                    }
                )
            if 0 in ready:
                block = os.read(0, 65536)
                if not block:
                    break
                pending += block
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    if not line.strip():
                        continue
                    try:
                        frame = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(frame, dict):
                        continue
                    kind = frame.get("type")
                    if kind == "data":
                        data = frame.get("data")
                        if isinstance(data, str):
                            try:
                                os.write(
                                    master, base64.b64decode(data)
                                )
                            except (ValueError, OSError):
                                pass
                    elif kind == "resize":
                        c, r = frame.get("cols"), frame.get("rows")
                        if isinstance(c, int) and isinstance(r, int):
                            _set_winsize(
                                master,
                                min(max(c, 1), 500),
                                min(max(r, 1), 200),
                            )
                    elif kind == "close":
                        return 0
    finally:
        with contextlib.suppress(OSError):
            os.close(master)
        if proc.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGHUP)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=3)
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
    with contextlib.suppress(Exception):
        emit({"type": "exit"})
    return 0


def main(argv: list[str]) -> int:
    # The manager serves with a private umask (its databases hold
    # session tokens) and sudo preserves the caller's umask, so set
    # the conventional one explicitly: the tmux servers started here
    # pass it on to the bots' panes and log capture, whose files the
    # manager and the bots must be able to read.
    os.umask(0o022)
    if len(argv) in (5, 6) and argv[1] == "--console-stream":
        try:
            cols, rows = int(argv[3]), int(argv[4])
            session = argv[5] if len(argv) == 6 else "main"
            return run_console_stream(
                _build_executor(), argv[2], cols, rows, session
            )
        except Exception:  # noqa: BLE001 - no JSON channel in stream mode
            return 2
    root = Path(os.environ.get("BOTENCLAVE_ROOT", str(DEFAULT_ROOT)))
    helper = Helper(root=root, executor=_build_executor())
    raw = sys.stdin.read()
    try:
        request = json.loads(raw)
    except json.JSONDecodeError as exc:
        response: dict[str, object] = {
            "ok": False,
            "error": "bad_request",
            "message": f"request is not valid JSON: {exc}",
        }
        print(json.dumps(response))
        return 1
    response = helper.handle(request)
    print(json.dumps(response))
    return 0 if response.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
