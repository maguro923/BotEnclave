"""Client for the privileged helper (botmgr.helperd).

The manager talks to the helper through a transport callable: in production
that is a sudo invocation of the root-owned helper entry point; in tests it
can be an in-process fake. Requests and responses are the JSON objects of
the helper protocol; this module adds typing and error handling on top.
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from botmgr.launcher import LaunchConfig
from botmgr.procident import ProcessIdentity

Transport = Callable[[dict[str, Any]], dict[str, Any]]


class HelperError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class HelperClient:
    def __init__(self, transport: Transport) -> None:
        self._transport = transport

    def _call(self, request: dict[str, Any]) -> dict[str, Any]:
        response = self._transport(request)
        if not response.get("ok"):
            raise HelperError(
                str(response.get("error", "unknown")),
                str(response.get("message", "helper request failed")),
            )
        result = response.get("result")
        if not isinstance(result, dict):
            raise HelperError("internal", "helper returned no result object")
        return result

    def create_user(self, bot: str) -> str:
        result = self._call({"op": "create_user", "bot": bot})
        return str(result["user"])

    def delete_user(self, bot: str) -> str:
        result = self._call({"op": "delete_user", "bot": bot})
        return str(result["user"])

    def delete_bot_files(self, bot: str) -> None:
        self._call({"op": "delete_bot_files", "bot": bot})

    def store_credential(self, bot: str, text: str) -> None:
        self._call({"op": "store_credential", "bot": bot, "text": text})

    def remove_credential_key(self, bot: str, key: str) -> list[str]:
        result = self._call(
            {"op": "remove_credential_key", "bot": bot, "key": key}
        )
        return [str(k) for k in result["keys"]]

    def start_bot(self, bot: str, config: LaunchConfig) -> ProcessIdentity:
        launch: dict[str, Any] = {
            "command": list(config.command),
            "cwd": config.cwd,
            "env": dict(config.env),
        }
        rlimits: dict[str, int] = {}
        if config.rlimit_nofile is not None:
            rlimits["nofile"] = config.rlimit_nofile
        if config.rlimit_nproc is not None:
            rlimits["nproc"] = config.rlimit_nproc
        if rlimits:
            launch["rlimits"] = rlimits
        if config.via_unit:
            launch["via_unit"] = True
        elif config.use_credential:
            # In unit mode the credential is delivered by PID 1, not by
            # the helper, so the flag must not trigger a helper merge.
            launch["use_credential"] = True
        if config.dotenv_mode:
            launch["dotenv_mode"] = True
        if config.secret_keys:
            launch["secret_keys"] = list(config.secret_keys)
        result = self._call({"op": "start_bot", "bot": bot, "launch": launch})
        identity = result["identity"]
        if not isinstance(identity, dict):
            raise HelperError("internal", "helper returned a malformed identity")
        return ProcessIdentity(
            pid=int(identity["pid"]),
            start_time=int(identity["start_time"]),
            boot_id=str(identity["boot_id"]),
        )

    def stop_bot(self, bot: str, identity: ProcessIdentity, grace: float) -> int:
        result = self._call(
            {
                "op": "stop_bot",
                "bot": bot,
                "identity": {
                    "pid": identity.pid,
                    "start_time": identity.start_time,
                    "boot_id": identity.boot_id,
                },
                "grace_seconds": grace,
            }
        )
        return int(result["exit_code"])

    def set_capture(self, bot: str, enabled: bool) -> None:
        self._call({"op": "set_capture", "bot": bot, "enabled": enabled})

    def capture_state(self, bot: str) -> bool:
        result = self._call({"op": "capture_state", "bot": bot})
        return bool(result["enabled"])

    def open_console_stream(
        self, bot: str, cols: int, rows: int, session: str = "main"
    ) -> ConsoleStream | None:
        """Spawn the helper's streaming console for this bot, or None
        when the transport cannot stream (in-process fakes)."""
        prefix = getattr(self._transport, "argv_prefix", None)
        if not isinstance(prefix, list) or not prefix:
            return None
        env = getattr(self._transport, "stream_env", None)
        proc = subprocess.Popen(
            [*prefix, "--console-stream", bot, str(cols), str(rows), session],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            env=env if isinstance(env, dict) else None,
        )
        return ConsoleStream(proc)

    def rotate_tls_material(self) -> str:
        """Renew the manager's TLS pair as root and re-seal the new
        key (sealed installs only); returns the new fingerprint."""
        result = self._call({"op": "rotate_tls"})
        return str(result["fingerprint"])

    def set_system_time(self, epoch: float) -> None:
        """Set the host clock to an SNTP-derived epoch (root helper)."""
        self._call({"op": "set_system_time", "epoch": epoch})

    def ensure_shell(self, bot: str) -> None:
        self._call({"op": "ensure_shell", "bot": bot})

    def shell_run(
        self, bot: str, rel: str, args: str = "", preview: bool = False
    ) -> str:
        result = self._call(
            {
                "op": "shell_run",
                "bot": bot,
                "path": rel,
                "args": args,
                "preview": preview,
            }
        )
        return str(result["command"])

    def console_clear_history(self, bot: str) -> None:
        self._call({"op": "console_clear_history", "bot": bot})

    def ensure_layout(self, bot: str) -> None:
        self._call({"op": "ensure_layout", "bot": bot})

    def publish_current(self, bot: str, build_id: str) -> None:
        self._call(
            {"op": "publish_current", "bot": bot, "build_id": build_id}
        )

    def swap_current(self, bot: str, build_id: str) -> None:
        self._call({"op": "swap_current", "bot": bot, "build_id": build_id})

    def archive_current(
        self, bot: str, release_id: str, packages: str, meta: str
    ) -> None:
        self._call(
            {
                "op": "archive_current",
                "bot": bot,
                "release_id": release_id,
                "packages": packages,
                "meta": meta,
            }
        )

    def disk_usage(self, bot: str) -> int:
        result = self._call({"op": "disk_usage", "bot": bot})
        return int(result["bytes"])

    def store_deploy_log(self, bot: str, release_id: str) -> None:
        self._call(
            {"op": "store_deploy_log", "bot": bot, "release_id": release_id}
        )

    def remove_deploy_log(self, bot: str, release_id: str) -> None:
        self._call(
            {"op": "remove_deploy_log", "bot": bot, "release_id": release_id}
        )

    def build_pip(
        self,
        bot: str,
        build_id: str,
        source: str,
        packages: str,
        specs: list[str],
    ) -> None:
        self._call(
            {
                "op": "build_pip",
                "bot": bot,
                "build_id": build_id,
                "source": source,
                "packages": packages,
                "specs": specs,
            }
        )

    def venv_pip(
        self, bot: str, action: str, specs: list[str] | None = None
    ) -> tuple[int, str]:
        result = self._call(
            {
                "op": "venv_pip",
                "bot": bot,
                "action": action,
                "specs": list(specs or []),
            }
        )
        return int(result["returncode"]), str(result["output"])

    def remove_build(self, bot: str, build_id: str) -> None:
        self._call({"op": "remove_build", "bot": bot, "build_id": build_id})

    def tree_fingerprint(self, bot: str, target: str) -> str | None:
        result = self._call(
            {"op": "tree_fingerprint", "bot": bot, "target": target}
        )
        fingerprint = result.get("fingerprint")
        return fingerprint if isinstance(fingerprint, str) else None

    def install_tree(self, bot: str, source: str) -> dict[str, int]:
        result = self._call({"op": "install_tree", "bot": bot, "source": source})
        return {"files": int(result["files"]), "bytes": int(result["bytes"])}

    def file_list(self, bot: str, zone: str, rel: str) -> list[dict[str, Any]]:
        result = self._call(
            {"op": "file_list", "bot": bot, "zone": zone, "path": rel}
        )
        entries = result["entries"]
        return entries if isinstance(entries, list) else []

    def file_read(self, bot: str, zone: str, rel: str) -> dict[str, Any]:
        return self._call(
            {"op": "file_read", "bot": bot, "zone": zone, "path": rel}
        )

    def file_write(self, bot: str, zone: str, rel: str, content: str) -> None:
        self._call(
            {
                "op": "file_write",
                "bot": bot,
                "zone": zone,
                "path": rel,
                "content": content,
            }
        )

    def file_mkdir(self, bot: str, zone: str, rel: str) -> None:
        self._call(
            {"op": "file_mkdir", "bot": bot, "zone": zone, "path": rel}
        )

    def file_delete(self, bot: str, zone: str, rel: str) -> None:
        self._call(
            {"op": "file_delete", "bot": bot, "zone": zone, "path": rel}
        )

    def file_rename(self, bot: str, zone: str, src: str, dst: str) -> None:
        self._call(
            {
                "op": "file_rename",
                "bot": bot,
                "zone": zone,
                "path": src,
                "to": dst,
            }
        )

    def bot_status(
        self, bot: str, identity: ProcessIdentity
    ) -> tuple[bool, int | None]:
        result = self._call(
            {
                "op": "bot_status",
                "bot": bot,
                "identity": {
                    "pid": identity.pid,
                    "start_time": identity.start_time,
                    "boot_id": identity.boot_id,
                },
            }
        )
        exit_code = result["exit_code"]
        return bool(result["alive"]), (
            int(exit_code) if isinstance(exit_code, int) else None
        )


class ConsoleStream:
    """A live console byte stream to one bot's pane, through the
    helper's streaming mode. Frames from the helper arrive on a queue:
    {"type": "data", "data": <base64>} and a final {"type": "exit"}."""

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self._proc = proc
        self.frames: queue.Queue[dict[str, Any]] = queue.Queue()
        self._send_lock = threading.Lock()
        self._reader = threading.Thread(target=self._pump, daemon=True)
        self._reader.start()

    def _pump(self) -> None:
        try:
            stdout = self._proc.stdout
            if stdout is not None:
                for line in stdout:
                    try:
                        frame = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(frame, dict):
                        self.frames.put(frame)
        except (OSError, ValueError):
            pass
        self.frames.put({"type": "exit"})

    def _send(self, frame: dict[str, Any]) -> None:
        stdin = self._proc.stdin
        if stdin is None:
            return
        with self._send_lock:
            try:
                stdin.write(json.dumps(frame).encode() + b"\n")
                stdin.flush()
            except (BrokenPipeError, OSError):
                pass

    def send_data(self, data: bytes) -> None:
        import base64

        self._send(
            {"type": "data", "data": base64.b64encode(data).decode()}
        )

    def send_resize(self, cols: int, rows: int) -> None:
        self._send({"type": "resize", "cols": cols, "rows": rows})

    def close(self) -> None:
        self._send({"type": "close"})
        stdin = self._proc.stdin
        if stdin is not None:
            with contextlib.suppress(OSError):
                stdin.close()
        with contextlib.suppress(subprocess.TimeoutExpired):
            self._proc.wait(timeout=3)
        if self._proc.poll() is None:
            self._proc.terminate()


# Operations that run pip as the bot user legitimately take minutes;
# every other helper request answers in seconds.
_LONG_TIMEOUTS = {"build_pip": 1000, "venv_pip": 700}


def subprocess_transport(
    command: list[str], root: Path, package_dir: Path | None = None
) -> Transport:
    """Run the helper as a subprocess per request (dev / direct-root use)."""

    def transport(request: dict[str, Any]) -> dict[str, Any]:
        env = {**os.environ, "BOTENCLAVE_ROOT": str(root)}
        if package_dir is not None:
            env["BOTENCLAVE_PACKAGE_DIR"] = str(package_dir)
        proc = subprocess.run(
            command,
            input=json.dumps(request),
            capture_output=True,
            text=True,
            timeout=_LONG_TIMEOUTS.get(str(request.get("op")), 130),
            env=env,
            check=False,
        )
        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise HelperError(
                "internal", f"helper produced no JSON (rc={proc.returncode})"
            ) from exc
        if not isinstance(parsed, dict):
            raise HelperError("internal", "helper response is not an object")
        return parsed

    # The streaming console mode spawns the same helper entry point
    # with extra argv; in-process fake transports have no entry point
    # and report None, and the caller falls back to snapshot polling.
    transport.argv_prefix = list(command)  # type: ignore[attr-defined]
    stream_env = {**os.environ, "BOTENCLAVE_ROOT": str(root)}
    if package_dir is not None:
        stream_env["BOTENCLAVE_PACKAGE_DIR"] = str(package_dir)
    transport.stream_env = stream_env  # type: ignore[attr-defined]
    return transport


def direct_transport(root: Path, package_dir: Path | None = None) -> Transport:
    """Transport that runs botmgr.helperd with the current interpreter."""
    return subprocess_transport(
        [sys.executable, "-m", "botmgr.helperd"], root, package_dir
    )


def sudo_transport(
    helper_entry: str, root: Path, package_dir: Path | None = None
) -> Transport:
    """Production transport: the root-owned helper entry point via sudo -n."""
    return subprocess_transport(["sudo", "-n", helper_entry], root, package_dir)
