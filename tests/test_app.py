"""Web app tests, including the M2 IDOR suite (PLAN section 5.1).

The helper is replaced by an in-process fake implementing the helper
protocol, so the full app (auth, ownership, websockets) runs without
root or tmux.
"""

from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from botmgr import fileops
from botmgr.app import AppConfig, assert_bot_routes_guarded, create_app
from botmgr.procident import current_boot_id
from botmgr.store import StateStore

ADMIN = ("admin@example.com", "admin-password-1")
GUEST_A = "a@example.com"
GUEST_B = "b@example.com"
GUEST_PASSWORD = "guest-password-1"


class FakeHelper:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.users: set[str] = set()
        self.purged: list[str] = []
        self.running: dict[str, dict[str, Any]] = {}
        self.capture: dict[str, bool] = {}
        self.cleared: list[str] = []
        self.usage_calls = 0
        self.sent: list[tuple[str, str, bool]] = []
        self.launches: dict[str, dict[str, Any]] = {}
        self.fail_ops: set[str] = set()
        self.time_sets: list[float] = []
        self._pid = 10000

    def _bot_root(self, bot: str) -> Path:
        return self.root / "bots" / bot

    def __call__(self, request: dict[str, Any]) -> dict[str, Any]:
        op = request["op"]
        if op in self.fail_ops:
            raise RuntimeError(f"{op} failed (test)")
        bot = request.get("bot")
        result: dict[str, Any] = {}
        if op == "set_system_time":
            self.time_sets.append(float(request["epoch"]))
            result = {"set": True}
        elif op == "create_user":
            self.users.add(bot)
            (self._bot_root(bot) / "logs").mkdir(parents=True, exist_ok=True)
            result = {"user": f"bm-{bot}"}
        elif op == "delete_user":
            self.users.discard(bot)
            self.running.pop(bot, None)
            result = {"user": f"bm-{bot}"}
        elif op == "delete_bot_files":
            self.purged.append(bot)
            shutil.rmtree(self._bot_root(bot), ignore_errors=True)
            result = {"removed": bot}
        elif op == "store_credential":
            secrets_dir = self.root / "secrets"
            secrets_dir.mkdir(parents=True, exist_ok=True)
            (secrets_dir / f"{bot}.cred").write_text(
                "fake-credential", encoding="utf-8"
            )
            result = {"stored": bot}
        elif op == "remove_credential_key":
            import json as _json

            meta = self.root / "secrets" / f"{bot}.meta.json"
            keys: list[str] = []
            if meta.exists():
                keys = [
                    k
                    for k in _json.loads(meta.read_text(encoding="utf-8"))["keys"]
                    if k != request["key"]
                ]
            result = {"keys": keys}
        elif op == "ensure_layout":
            for sub in ("releases", "sysroot", "current", "blobs"):
                (self._bot_root(bot) / sub).mkdir(parents=True, exist_ok=True)
            result = {"ready": True}
        elif op == "publish_current":
            result = {"published": request["build_id"]}
        elif op == "swap_current":
            bot_root = self._bot_root(bot)
            build = bot_root / "releases" / f".build-{request['build_id']}"
            current = bot_root / "current"
            outgoing = bot_root / "releases" / ".outgoing-test"
            if current.exists():
                os.replace(current, outgoing)
            os.replace(build, current)
            shutil.rmtree(outgoing, ignore_errors=True)
            result = {"current": request["build_id"]}
        elif op == "archive_current":
            from botmgr import relstore

            bot_root = self._bot_root(bot)
            target = bot_root / "releases" / str(request["release_id"])
            shutil.rmtree(target, ignore_errors=True)
            target.mkdir(parents=True)
            entries, digest, _new = relstore.archive_tree(
                bot_root / "current", bot_root / "blobs"
            )
            relstore.write_manifest(target, entries, digest)
            (target / "packages.txt").write_text(
                str(request["packages"]), encoding="utf-8"
            )
            (target / "release.json").write_text(
                str(request["meta"]), encoding="utf-8"
            )
            result = {"archived": request["release_id"]}
        elif op == "start_bot":
            self.launches[bot] = request["launch"]
            self._pid += 1
            identity = {
                "pid": self._pid,
                "start_time": 4242,
                "boot_id": current_boot_id(),
            }
            self.running[bot] = identity
            result = {"identity": identity}
        elif op == "stop_bot":
            self.running.pop(bot, None)
            result = {"exit_code": 0}
        elif op == "bot_status":
            alive = bot in self.running
            result = {"alive": alive, "exit_code": None if alive else 0}
        elif op == "set_capture":
            self.capture[bot] = bool(request["enabled"])
        elif op == "capture_state":
            result = {"enabled": self.capture.get(bot, True)}
        elif op == "console_clear_history":
            self.cleared.append(bot)
        elif op == "disk_usage":
            self.usage_calls += 1
            base = self._bot_root(bot)
            result = {
                "bytes": sum(
                    p.stat().st_size for p in base.rglob("*") if p.is_file()
                )
            }
        elif op == "ensure_shell":
            result = {"shell": True}
        elif op == "shell_run":
            rel = str(request["path"])
            target = self._bot_root(bot) / "current" / rel
            if not target.is_file():
                return {
                    "ok": False,
                    "error": "not_file",
                    "message": f"not a file: {rel}",
                }
            self.sent.append((bot, f"bash {rel}", True))
            result = {"command": f"bash {rel}"}
        elif op == "install_tree":
            src = Path(str(request["source"]))
            dest = self._bot_root(bot) / "current"
            dest.mkdir(parents=True, exist_ok=True)
            count = 0
            total = 0
            for path in sorted(src.rglob("*")):
                if path.is_file():
                    target = dest / path.relative_to(src)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(path.read_bytes())
                    count += 1
                    total += path.stat().st_size
            result = {"files": count, "bytes": total}
        elif op == "store_deploy_log":
            bot_root = self._bot_root(bot)
            source = bot_root / "releases" / f"{request['release_id']}.deploy.log"
            if source.is_file():
                (bot_root / "logs").mkdir(parents=True, exist_ok=True)
                os.replace(source, bot_root / "logs" / source.name)
            result = {"stored": request["release_id"]}
        elif op == "remove_deploy_log":
            path = self._bot_root(bot) / "logs" / f"{request['release_id']}.deploy.log"
            path.unlink(missing_ok=True)
            result = {"removed": request["release_id"]}
        elif op == "build_pip":
            err = self._build_pip(bot, request)
            if err is not None:
                return {"ok": False, "error": "build_failed", "message": err}
            result = {"built": request["build_id"]}
        elif op == "venv_pip":
            python = self._bot_root(bot) / "current" / ".venv" / "bin" / "python"
            if not python.exists() and request["action"] in ("install", "uninstall"):
                return {
                    "ok": False,
                    "error": "internal",
                    "message": "this bot has no virtual environment yet; "
                    "deploy a release first",
                }
            result = self._venv_pip(python, request)
        elif op == "remove_build":
            build = self._bot_root(bot) / "releases" / f".build-{request['build_id']}"
            shutil.rmtree(build, ignore_errors=True)
            result = {"removed": request["build_id"]}
        elif op == "tree_fingerprint":
            from botmgr import relstore
            from botmgr.helperd import tree_fingerprint as _fp

            target = str(request["target"])
            if target == "current":
                tree = self._bot_root(bot) / "current"
                result = {
                    "fingerprint": _fp(tree, archive=False)
                    if tree.is_dir()
                    else None
                }
            elif target.startswith(".build-"):
                tree = self._bot_root(bot) / "releases" / target
                result = {
                    "fingerprint": _fp(tree, archive=False)
                    if tree.is_dir()
                    else None
                }
            else:
                tree = self._bot_root(bot) / "releases" / target
                stored = (
                    relstore.manifest_tree_hash(tree) if tree.is_dir() else None
                )
                result = {
                    "fingerprint": stored
                    if stored is not None
                    else (_fp(tree, archive=True) if tree.is_dir() else None)
                }
        elif op.startswith("file_"):
            try:
                result = self._file_op(op, request)
            except fileops.FileOpError as exc:
                return {"ok": False, "error": exc.code, "message": exc.message}
        else:  # pragma: no cover - guards against protocol drift
            return {"ok": False, "error": "bad_op", "message": str(op)}
        return {"ok": True, "result": result}

    def _run_fake_pip(self, python: Path, args: list[str]) -> tuple[int, str]:
        """The fake helper runs pip in-process, as the current user
        (the real helper runs it as the bot's OS user)."""
        import subprocess

        env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("PYTHONPATH", "PYTHONHOME")
        }
        proc = subprocess.run(
            [str(python), "-m", "pip", *args, "--disable-pip-version-check"],
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
            env=env,
        )
        return proc.returncode, proc.stdout + proc.stderr

    def _build_pip(self, bot: str, request: dict[str, Any]) -> str | None:
        bot_root = self._bot_root(bot)
        build = bot_root / "releases" / f".build-{request['build_id']}"
        python = build / ".venv" / "bin" / "python"
        steps: list[list[str]] = []
        if request["source"] == "requirements":
            steps.append(["install", "-r", str(build / "requirements.txt")])
        elif request["source"] == "packages" and str(
            request.get("packages", "")
        ).strip():
            req = build / ".packages.req"
            req.write_text(str(request["packages"]), encoding="utf-8")
            steps.append(["install", "-r", str(req)])
        specs = [str(s) for s in request.get("specs", [])]
        if specs:
            steps.append(["install", *specs])
        log_path = bot_root / "releases" / f"{request['build_id']}.deploy.log"
        with open(log_path, "a", encoding="utf-8") as log:
            for args in steps:
                rc, out = self._run_fake_pip(python, args)
                log.write(out)
                if rc != 0:
                    shutil.rmtree(build, ignore_errors=True)
                    return f"command failed ({rc}): {python}"
        return None

    def _venv_pip(self, python: Path, request: dict[str, Any]) -> dict[str, Any]:
        from botmgr.packages import package_name

        action = str(request["action"])
        if not python.exists():
            if action == "list":
                return {"returncode": 0, "output": "[]"}
            return {"returncode": 0, "output": ""}
        specs = [str(s) for s in request.get("specs", [])]
        if action == "install":
            args = ["install", *specs]
        elif action == "uninstall":
            args = ["uninstall", "-y", *[package_name(s) for s in specs]]
        elif action == "list":
            args = ["list", "--format=json"]
        else:
            args = ["freeze"]
        rc, out = self._run_fake_pip(python, args)
        if action in ("install", "uninstall"):
            out = out[-4000:]
        return {"returncode": rc, "output": out}

    def _file_op(self, op: str, request: dict[str, Any]) -> dict[str, Any]:
        bot_root = self._bot_root(str(request["bot"]))
        zone = str(request["zone"])
        rel = str(request["path"])
        if op == "file_list":
            return {
                "entries": [
                    e.to_json() for e in fileops.list_dir(bot_root, zone, rel)
                ]
            }
        if op == "file_read":
            return fileops.read_file(bot_root, zone, rel)
        if op == "file_write":
            fileops.write_file(bot_root, zone, rel, str(request["content"]))
            return {"written": len(str(request["content"]))}
        if op == "file_mkdir":
            fileops.make_dir(bot_root, zone, rel)
            return {"created": rel}
        if op == "file_delete":
            fileops.delete_path(bot_root, zone, rel)
            return {"deleted": rel}
        if op == "file_rename":
            fileops.rename_path(bot_root, zone, rel, str(request["to"]))
            return {"renamed": str(request["to"])}
        raise AssertionError(op)


@pytest.fixture()
def env(tmp_path: Path) -> tuple[TestClient, FakeHelper, Path]:
    fake = FakeHelper(tmp_path)
    app = create_app(
        AppConfig(
            root=tmp_path,
            secret="test-secret",
            cookie_secure=False,
            transport_override=fake,
        )
    )
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        yield client, fake, tmp_path


def login(client: TestClient, email: str, password: str) -> TestClient:
    user_client = TestClient(client.app, client=("127.0.0.1", 50000))  # type: ignore[arg-type]
    resp = user_client.post(
        "/auth/login", json={"email": email, "password": password}
    )
    assert resp.status_code == 200, resp.text
    csrf = user_client.cookies.get("botenclave_csrf")
    if csrf:
        user_client.headers["X-CSRF-Token"] = csrf
    return user_client


def setup_admin(client: TestClient, root: Path) -> TestClient:
    token = (root / "setup-token").read_text(encoding="ascii").strip()
    resp = client.post(
        "/setup",
        json={"token": token, "email": ADMIN[0], "password": ADMIN[1]},
    )
    assert resp.status_code == 200, resp.text
    return login(client, *ADMIN)


def invite_and_login(admin: TestClient, client: TestClient, email: str) -> TestClient:
    resp = admin.post("/admin/users/invite", json={"email": email})
    assert resp.status_code == 200, resp.text
    temp = resp.json()["temp_password"]
    guest = login(client, email, temp)
    resp = guest.post(
        "/auth/change-password",
        json={"current_password": temp, "new_password": GUEST_PASSWORD},
    )
    assert resp.status_code == 200, resp.text
    return login(client, email, GUEST_PASSWORD)


def create_bot(client: TestClient, name: str) -> None:
    resp = client.post(
        "/api/bots", json={"name": name, "command": ["python3", "bot.py"]}
    )
    assert resp.status_code == 200, resp.text


# -- setup / basic flow -------------------------------------------------------


def test_setup_flow(env: tuple[TestClient, FakeHelper, Path]) -> None:
    client, _fake, root = env
    assert client.get("/setup/status").json() == {"needed": True}
    resp = client.post(
        "/setup",
        json={"token": "wrong", "email": ADMIN[0], "password": ADMIN[1]},
    )
    assert resp.status_code == 400
    admin = setup_admin(client, root)
    assert client.get("/setup/status").json() == {"needed": False}
    resp = client.post(
        "/setup",
        json={"token": "x", "email": "x@example.com", "password": "long-enough-1"},
    )
    assert resp.status_code == 404
    me = admin.get("/auth/me")
    assert me.status_code == 200
    assert me.json()["is_superuser"] is True
    assert admin.get("/").status_code == 200


def test_unauthenticated_access(env: tuple[TestClient, FakeHelper, Path]) -> None:
    client, _fake, _root = env
    assert client.get("/api/bots").status_code == 401
    resp = client.get("/", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"] == "/setup"
    assert client.get("/users").status_code == 401


def test_stop_on_attention_and_stopped_bots_returns_state(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    create_bot(admin, "beta")
    supervisor = client.app.state.supervisor  # type: ignore[attr-defined]
    machine = supervisor._entry("alpha").machine
    machine.start(now=0.0)
    machine.mark_running(now=0.1)
    machine.mark_exited(now=1.0, exit_code=1)
    assert supervisor.state("alpha").value == "attention"
    resp = admin.post("/api/bots/alpha/stop")
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"state": "attention"}
    resp = admin.post("/api/bots/beta/stop")
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"state": "stopped"}


def test_start_on_running_bot_returns_state_and_stopping_is_409(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    resp = admin.post("/api/bots/alpha/start")
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"state": "running"}
    resp = admin.post("/api/bots/alpha/start")
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"state": "running"}
    supervisor = client.app.state.supervisor  # type: ignore[attr-defined]
    machine = supervisor._entry("alpha").machine
    machine.request_stop(now=10.0)
    assert supervisor.state("alpha").value == "stopping"
    resp = admin.post("/api/bots/alpha/start")
    assert resp.status_code == 409, resp.text


def test_bot_create_validation(env: tuple[TestClient, FakeHelper, Path]) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    resp = admin.post("/api/bots", json={"name": "../evil", "command": ["x"]})
    assert resp.status_code == 400
    resp = admin.post("/api/bots", json={"name": "ok", "command": "run it"})
    assert resp.status_code == 400
    create_bot(admin, "ok")
    resp = admin.post("/api/bots", json={"name": "ok", "command": ["x"]})
    assert resp.status_code == 409


def test_bot_without_command_lifecycle(env: tuple[TestClient, FakeHelper, Path]) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    # Creation succeeds with no command at all, and with an empty one.
    resp = admin.post("/api/bots", json={"name": "bare"})
    assert resp.status_code == 200
    resp = admin.post("/api/bots", json={"name": "bare2", "command": []})
    assert resp.status_code == 200
    # It cannot start, and autostart cannot be enabled.
    resp = admin.post("/api/bots/bare/start")
    assert resp.status_code == 400
    assert "launch command" in resp.json()["detail"]
    resp = admin.put("/api/bots/bare/autostart", json={"autostart": True})
    assert resp.status_code == 400
    # Setting a command afterwards (an override; no release yet) makes
    # it startable and autostart-able.
    resp = admin.put("/api/bots/bare/command", json={"command": "python3 main.py"})
    assert resp.status_code == 200
    resp = admin.put("/api/bots/bare/autostart", json={"autostart": True})
    assert resp.status_code == 200
    resp = admin.post("/api/bots/bare/start")
    assert resp.status_code == 200
    assert resp.json()["state"] == "running"


def test_bot_list_reports_disk_and_uptime_fields(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    resp = admin.post("/api/bots", json={"name": "bare"})
    assert resp.status_code == 200
    rows = {b["id"]: b for b in admin.get("/api/bots").json()}
    # A stopped bot has no uptime; disk fields are always present
    # (values are null until the first measurement).
    assert rows["alpha"]["uptime_seconds"] is None
    assert rows["alpha"]["uptime_text"] is None
    assert "disk_bytes" in rows["alpha"]
    assert "disk_text" in rows["alpha"]
    # The dashboard renders both columns for every bot.
    page = admin.get("/bots")
    assert page.status_code == 200
    assert 'data-disk-for="alpha"' in page.text
    assert 'data-uptime-for="alpha"' in page.text


def test_dashboard_buttons_reflect_what_cannot_be_done(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    resp = admin.post("/api/bots", json={"name": "bare"})
    assert resp.status_code == 200
    page = admin.get("/bots")
    assert page.status_code == 200
    # Stop is disabled for a stopped bot, and start is disabled for
    # a bot without a launch command (but not for a startable one).
    assert 'data-action="stop" data-bot="alpha" disabled' in page.text
    assert 'data-bot="bare" data-has-command="" disabled' in page.text
    assert 'data-action="start" data-bot="alpha" disabled' not in page.text


# -- IDOR suite -----------------------------------------------------------------


def test_idor_suite(env: tuple[TestClient, FakeHelper, Path]) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    guest_a = invite_and_login(admin, client, GUEST_A)
    guest_b = invite_and_login(admin, client, GUEST_B)
    create_bot(guest_a, "alpha")

    # Every bot-addressed route hides another guest's bot behind 404.
    assert guest_b.get("/bots/alpha").status_code == 404
    assert guest_b.get("/api/bots/alpha/log").status_code == 404
    assert guest_b.post("/api/bots/alpha/start").status_code == 404
    assert guest_b.post("/api/bots/alpha/stop").status_code == 404
    assert guest_b.delete("/api/bots/alpha").status_code == 404
    with pytest.raises(WebSocketDisconnect), guest_b.websocket_connect(
        "/ws/bots/alpha/log"
    ):
        pass
    with pytest.raises(WebSocketDisconnect), guest_b.websocket_connect(
        "/ws/bots/alpha/console"
    ):
        pass

    # Lists never mix in other users' bots.
    assert guest_b.get("/api/bots").json() == []
    assert [b["id"] for b in guest_a.get("/api/bots").json()] == ["alpha"]
    assert [b["id"] for b in admin.get("/api/bots").json()] == ["alpha"]

    # The owner can use everything; the bot really starts via the helper.
    resp = guest_a.post("/api/bots/alpha/start")
    assert resp.status_code == 200
    assert guest_a.get("/api/bots/alpha/log").status_code == 200
    # A nonexistent bot is indistinguishable from someone else's.
    assert guest_a.get("/api/bots/ghost/log").status_code == 404


def test_overview_stream_is_filtered(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    guest_a = invite_and_login(admin, client, GUEST_A)
    guest_b = invite_and_login(admin, client, GUEST_B)
    create_bot(guest_a, "alpha")
    create_bot(guest_b, "beta")
    with guest_b.websocket_connect("/ws/overview") as ws:
        payload = ws.receive_json()
    assert [b["id"] for b in payload] == ["beta"]
    with admin.websocket_connect("/ws/overview") as ws:
        payload = ws.receive_json()
    assert {b["id"] for b in payload} == {"alpha", "beta"}


def test_console_private_mode_lifecycle(
    env: tuple[TestClient, FakeHelper, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import base64
    import queue as queue_module

    from botmgr.helper import HelperClient

    class FakeStream:
        def __init__(self) -> None:
            self.frames: queue_module.Queue[dict[str, Any]] = queue_module.Queue()
            self.sent: list[bytes] = []
            self.closed = False
            self.frames.put(
                {"type": "data", "data": base64.b64encode(b"pane").decode()}
            )

        def send_data(self, data: bytes) -> None:
            self.sent.append(data)

        def send_resize(self, cols: int, rows: int) -> None:
            pass

        def close(self) -> None:
            self.closed = True

    stream = FakeStream()
    monkeypatch.setattr(
        HelperClient,
        "open_console_stream",
        lambda self, bot, cols, rows, session="main": stream,
    )
    client, fake, root = env
    admin = setup_admin(client, root)
    guest_a = invite_and_login(admin, client, GUEST_A)
    create_bot(guest_a, "alpha")
    guest_a.post("/api/bots/alpha/start")
    with guest_a.websocket_connect("/ws/bots/alpha/console") as ws:
        assert ws.receive_bytes() == b"pane"
        assert fake.capture["alpha"] is False  # private mode: capture paused
        ws.send_bytes(b"hello\r")
        deadline = time.time() + 20
        while time.time() < deadline and stream.sent != [b"hello\r"]:
            time.sleep(0.05)
    assert stream.sent == [b"hello\r"]
    # Leaving the console resumes capture and wipes the pane history.
    deadline = time.time() + 20
    while time.time() < deadline and (
        fake.capture.get("alpha") is not True or "alpha" not in fake.cleared
    ):
        time.sleep(0.05)
    assert fake.capture["alpha"] is True
    assert "alpha" in fake.cleared


def test_console_streaming_mode(
    env: tuple[TestClient, FakeHelper, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When the transport can stream, the console WebSocket carries the
    pane's raw bytes both ways (hypervisor-console style), with the
    browser's first resize sizing the PTY."""
    import base64
    import queue as queue_module

    from botmgr.helper import HelperClient

    class FakeStream:
        def __init__(self) -> None:
            self.frames: queue_module.Queue[dict[str, Any]] = queue_module.Queue()
            self.sent: list[bytes] = []
            self.resizes: list[tuple[int, int]] = []
            self.closed = False
            self.frames.put(
                {
                    "type": "data",
                    "data": base64.b64encode(b"stream-hello").decode(),
                }
            )

        def send_data(self, data: bytes) -> None:
            self.sent.append(data)

        def send_resize(self, cols: int, rows: int) -> None:
            self.resizes.append((cols, rows))

        def close(self) -> None:
            self.closed = True

    stream = FakeStream()
    opened: list[tuple[str, int, int]] = []

    def fake_open(
        self: HelperClient, bot: str, cols: int, rows: int, session: str = "main"
    ) -> FakeStream:
        opened.append((bot, cols, rows))
        return stream

    monkeypatch.setattr(HelperClient, "open_console_stream", fake_open)
    client, fake, root = env
    admin = setup_admin(client, root)
    guest_a = invite_and_login(admin, client, GUEST_A)
    create_bot(guest_a, "alpha")
    guest_a.post("/api/bots/alpha/start")
    with guest_a.websocket_connect("/ws/bots/alpha/console") as ws:
        ws.send_json({"type": "resize", "cols": 120, "rows": 40})
        assert ws.receive_bytes() == b"stream-hello"
        ws.send_bytes(b"ls\n")
        ws.send_json({"type": "resize", "cols": 100, "rows": 30})
        deadline = time.time() + 20
        while time.time() < deadline and (
            stream.sent != [b"ls\n"] or stream.resizes != [(100, 30)]
        ):
            time.sleep(0.05)
    assert opened == [("alpha", 120, 40)]
    assert stream.sent == [b"ls\n"]
    assert stream.resizes == [(100, 30)]
    deadline = time.time() + 20
    while time.time() < deadline and not stream.closed:
        time.sleep(0.05)
    assert stream.closed
    # Private mode still applies to the streamed console.
    assert fake.capture["alpha"] is True


def test_console_stream_instant_exit_closes_websocket(
    env: tuple[TestClient, FakeHelper, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stream that dies before its first frame (e.g. the helper
    entry rejected the streaming arguments) closes the websocket so
    the client reconnects with backoff; there is no snapshot
    fallback to degrade to."""
    import queue as queue_module

    from starlette.websockets import WebSocketDisconnect

    from botmgr.helper import HelperClient

    class DeadStream:
        def __init__(self) -> None:
            self.frames: queue_module.Queue[dict[str, Any]] = queue_module.Queue()
            self.frames.put({"type": "exit"})
            self.closed = False

        def send_data(self, data: bytes) -> None:
            pass

        def send_resize(self, cols: int, rows: int) -> None:
            pass

        def close(self) -> None:
            self.closed = True

    stream = DeadStream()
    monkeypatch.setattr(
        HelperClient,
        "open_console_stream",
        lambda self, bot, cols, rows, session="main": stream,
    )
    client, _fake, root = env
    admin = setup_admin(client, root)
    guest_a = invite_and_login(admin, client, GUEST_A)
    create_bot(guest_a, "alpha")
    guest_a.post("/api/bots/alpha/start")
    with pytest.raises(WebSocketDisconnect), guest_a.websocket_connect(
        "/ws/bots/alpha/console"
    ) as ws:
        ws.send_json({"type": "resize", "cols": 120, "rows": 40})
        ws.receive_text()
    assert stream.closed


def test_console_stream_exit_closes_websocket(
    env: tuple[TestClient, FakeHelper, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stream that produces output and then dies mid-session (the
    bot stopped or restarted and its tmux server went away) must
    close the websocket, so the client reconnects to a fresh stream
    instead of staring at a frozen console forever."""
    import base64
    import queue as queue_module

    from starlette.websockets import WebSocketDisconnect

    from botmgr.helper import HelperClient

    class DyingStream:
        def __init__(self) -> None:
            self.frames: queue_module.Queue[dict[str, Any]] = queue_module.Queue()
            self.frames.put(
                {
                    "type": "data",
                    "data": base64.b64encode(b"partial-output").decode(),
                }
            )
            self.frames.put({"type": "exit"})
            self.closed = False

        def send_data(self, data: bytes) -> None:
            pass

        def send_resize(self, cols: int, rows: int) -> None:
            pass

        def close(self) -> None:
            self.closed = True

    stream = DyingStream()
    monkeypatch.setattr(
        HelperClient,
        "open_console_stream",
        lambda self, bot, cols, rows, session="main": stream,
    )
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    with admin.websocket_connect("/ws/bots/alpha/console") as ws:
        ws.send_json({"type": "resize", "cols": 120, "rows": 40})
        assert ws.receive_bytes() == b"partial-output"
        with pytest.raises(WebSocketDisconnect):
            ws.receive_bytes()
    deadline = time.time() + 20
    while time.time() < deadline and not stream.closed:
        time.sleep(0.05)
    assert stream.closed


# -- user deletion ----------------------------------------------------------------


def test_user_delete_transfer_and_delete(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    guest_a = invite_and_login(admin, client, GUEST_A)
    create_bot(guest_a, "alpha")
    users = admin.get("/admin/users").json()
    guest_id = next(u["id"] for u in users if u["email"] == GUEST_A)
    admin_id = next(u["id"] for u in users if u["email"] == ADMIN[0])

    # The last admin cannot be deleted.
    resp = admin.delete(f"/admin/users/{admin_id}")
    assert resp.status_code == 400

    resp = admin.delete(f"/admin/users/{guest_id}?mode=transfer")
    assert resp.status_code == 200
    bots = admin.get("/api/bots").json()
    assert [b["id"] for b in bots] == ["alpha"]  # now owned by the admin
    resp = client.post(
        "/auth/login", json={"email": GUEST_A, "password": GUEST_PASSWORD}
    )
    assert resp.status_code == 400  # user is gone

    guest_b = invite_and_login(admin, client, GUEST_B)
    create_bot(guest_b, "beta")
    users = admin.get("/admin/users").json()
    guest_b_id = next(u["id"] for u in users if u["email"] == GUEST_B)
    resp = admin.delete(f"/admin/users/{guest_b_id}?mode=delete")
    assert resp.status_code == 200
    assert [b["id"] for b in admin.get("/api/bots").json()] == ["alpha"]


def test_route_guard_scan() -> None:
    bare = FastAPI()

    @bare.get("/things/{bot_id}")
    async def unguarded(bot_id: str) -> dict[str, str]:
        return {"id": bot_id}

    with pytest.raises(RuntimeError):
        assert_bot_routes_guarded(bare, object())


# -- M3: CSRF, env/secrets, webhook, files ---------------------------------------


def test_csrf_required_for_mutations(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    saved = admin.headers.pop("X-CSRF-Token")
    resp = admin.post("/api/bots", json={"name": "nocsrf", "command": ["x"]})
    assert resp.status_code == 403
    admin.headers["X-CSRF-Token"] = "wrong-value"
    resp = admin.post("/api/bots", json={"name": "nocsrf", "command": ["x"]})
    assert resp.status_code == 403
    admin.headers["X-CSRF-Token"] = saved
    create_bot(admin, "nocsrf")


def test_env_api_secrecy_and_spawn_merge(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, fake, root = env
    admin = setup_admin(client, root)
    guest_a = invite_and_login(admin, client, GUEST_A)
    guest_b = invite_and_login(admin, client, GUEST_B)
    create_bot(guest_a, "alpha")
    resp = guest_a.put(
        "/api/bots/alpha/env",
        json={
            "env": {"DISCORD_TOKEN": "secret-token-value", "OTHER": "x"},
            "backend": "fernet",
        },
    )
    assert resp.status_code == 200, resp.text
    # Values are never re-displayed, and never reach the databases.
    got = guest_a.get("/api/bots/alpha/env")
    assert got.status_code == 200
    assert "secret-token-value" not in got.text
    assert set(got.json()["keys"]) == {"DISCORD_TOKEN", "OTHER"}
    assert "secret-token-value" not in (root / "botmgr.db").read_bytes().decode(
        errors="ignore"
    )
    enc = (root / "secrets" / "alpha.env.enc").read_text(encoding="ascii")
    assert "secret-token-value" not in enc
    # Another guest cannot read or replace the environment.
    assert guest_b.get("/api/bots/alpha/env").status_code == 404
    assert (
        guest_b.put(
            "/api/bots/alpha/env", json={"env": {}, "backend": "fernet"}
        ).status_code
        == 404
    )
    # At spawn, the secret is merged into the launch payload only.
    resp = guest_a.post("/api/bots/alpha/start")
    assert resp.status_code == 200
    assert fake.launches["alpha"]["env"]["DISCORD_TOKEN"] == "secret-token-value"
    stored = client.app.state.store.get_bot("alpha")  # type: ignore[attr-defined]
    assert "DISCORD_TOKEN" not in stored.config.env


def test_secret_pending_after_restart_when_artifact_missing(
    tmp_path: Path,
) -> None:
    def build() -> tuple[TestClient, FakeHelper]:
        fake = FakeHelper(tmp_path)
        app = create_app(
            AppConfig(
                root=tmp_path,
                secret="test-secret",
                cookie_secure=False,
                transport_override=fake,
            )
        )
        return TestClient(app, client=("127.0.0.1", 50000)), fake

    client1, fake1 = build()
    with client1:
        token = (tmp_path / "setup-token").read_text(encoding="ascii").strip()
        assert (
            client1.post(
                "/setup",
                json={"token": token, "email": ADMIN[0], "password": ADMIN[1]},
            ).status_code
            == 200
        )
        admin1 = login(client1, *ADMIN)
        create_bot(admin1, "beta")
        resp = admin1.put(
            "/api/bots/beta/env",
            json={"env": {"DISCORD_TOKEN": "tok"}, "backend": "fernet"},
        )
        assert resp.status_code == 200, resp.text
        assert admin1.post("/api/bots/beta/start").status_code == 200
        assert fake1.launches["beta"]["env"]["DISCORD_TOKEN"] == "tok"
        admin1.post("/api/bots/beta/stop")
        # The stored secrets artifact disappears (disk loss, manual
        # cleanup): after a manager restart the bot must wait as
        # secret-pending instead of starting with an empty environment.
        (tmp_path / "secrets" / "beta.env.enc").unlink()

    client2, _fake2 = build()
    with client2:
        admin2 = login(client2, *ADMIN)
        resp = admin2.post("/api/bots/beta/start")
        assert resp.status_code == 200
        assert resp.json()["state"] == "secret-pending"
        bots = admin2.get("/api/bots").json()
        assert bots[0]["state"] == "secret-pending"


def test_restart_adoption_is_not_audited_but_found_dead_is(
    tmp_path: Path,
) -> None:
    def build(fake: FakeHelper) -> TestClient:
        app = create_app(
            AppConfig(
                root=tmp_path,
                secret="test-secret",
                cookie_secure=False,
                transport_override=fake,
            )
        )
        return TestClient(app, client=("127.0.0.1", 50000))

    fake = FakeHelper(tmp_path)
    client1 = build(fake)
    with client1:
        admin1 = setup_admin(client1, tmp_path)
        create_bot(admin1, "alpha")
        assert admin1.post("/api/bots/alpha/start").status_code == 200

    # Manager restarts while the bot process is still alive: it is
    # adopted back under management. Adoption is the expected
    # outcome of every restart, not an event worth an audit entry.
    client2 = build(fake)
    with client2:
        admin2 = login(client2, *ADMIN)
        bots = admin2.get("/api/bots").json()
        assert bots[0]["state"] == "running"
        actions = [
            e["action"] for e in admin2.get("/api/audit").json()["entries"]
        ]
        assert "reconcile.adopted" not in actions

    # Another restart, this time the process is gone. That is the
    # anomaly, and it stays in the log.
    client3 = build(FakeHelper(tmp_path))
    with client3:
        admin3 = login(client3, *ADMIN)
        actions = [
            e["action"] for e in admin3.get("/api/audit").json()["entries"]
        ]
        assert "reconcile.found_dead" in actions


def test_webhook_signature_suite(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    import hashlib
    import hmac as hmac_mod
    import json as json_mod

    from botmgr.secrets import encrypt_text, load_or_create_cipher

    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "gamma")
    store = client.app.state.store  # type: ignore[attr-defined]
    url = "https://example.com/x.git"
    store.set_source(
        "gamma", "git", encrypt_text(load_or_create_cipher(root), url), "main"
    )
    resp = admin.post("/api/bots/gamma/webhook-secret")
    assert resp.status_code == 200
    secret = resp.json()["secret"]

    def call(body_obj: dict, ts: str, sig_secret: str) -> int:
        body = json_mod.dumps(body_obj).encode()
        sig = hmac_mod.new(
            sig_secret.encode(), f"{ts}.".encode() + body, hashlib.sha256
        ).hexdigest()
        return client.post(
            "/webhooks/git/gamma",
            content=body,
            headers={
                "X-BotEnclave-Timestamp": ts,
                "X-BotEnclave-Signature": sig,
            },
        ).status_code

    now = str(int(time.time()))
    good = {"repo": url, "branch": "main"}
    assert call(good, now, secret) == 202
    assert call(good, now, "wrong-secret") == 401
    assert call(good, str(int(time.time()) - 100000), secret) == 401
    assert call({"repo": "https://example.com/other.git", "branch": "main"}, now, secret) == 400
    assert call({"repo": url, "branch": "dev"}, now, secret) == 400
    # Unknown bot: same 401 as a bad signature (no existence oracle).
    body = json_mod.dumps(good).encode()
    sig = hmac_mod.new(secret.encode(), f"{now}.".encode() + body, hashlib.sha256).hexdigest()
    resp = client.post(
        "/webhooks/git/ghost",
        content=body,
        headers={"X-BotEnclave-Timestamp": now, "X-BotEnclave-Signature": sig},
    )
    assert resp.status_code == 401


def test_files_api_and_confinement(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    guest_a = invite_and_login(admin, client, GUEST_A)
    guest_b = invite_and_login(admin, client, GUEST_B)
    create_bot(guest_a, "alpha")

    resp = guest_a.put(
        "/api/bots/alpha/files/content",
        json={"zone": "current", "path": "config.json", "content": '{"a": 1}'},
    )
    assert resp.status_code == 200, resp.text
    listing = guest_a.get("/api/bots/alpha/files?zone=current&path=").json()
    assert any(e["name"] == "config.json" for e in listing["entries"])
    content = guest_a.get(
        "/api/bots/alpha/files/content?zone=current&path=config.json"
    ).json()
    assert content["content"] == '{"a": 1}'
    # Read-only zones refuse writes through the API as well.
    resp = guest_a.put(
        "/api/bots/alpha/files/content",
        json={"zone": "releases", "path": "x.py", "content": "x"},
    )
    assert resp.status_code == 400
    # Traversal and planted symlinks are refused.
    resp = guest_a.get("/api/bots/alpha/files/content?zone=current&path=../secret")
    assert resp.status_code == 400
    outside = root / "outside.txt"
    outside.write_text("nope", encoding="utf-8")
    (root / "bots" / "alpha" / "current" / "esc").symlink_to(outside)
    resp = guest_a.get("/api/bots/alpha/files/content?zone=current&path=esc")
    assert resp.status_code == 400
    # IDOR: another guest gets 404 everywhere in the file API.
    assert guest_b.get("/api/bots/alpha/files?zone=current&path=").status_code == 404
    assert (
        guest_b.put(
            "/api/bots/alpha/files/content",
            json={"zone": "current", "path": "x", "content": "y"},
        ).status_code
        == 404
    )


def test_log_masking_and_audit_visibility(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    guest_a = invite_and_login(admin, client, GUEST_A)
    guest_b = invite_and_login(admin, client, GUEST_B)
    create_bot(guest_a, "alpha")
    guest_a.put(
        "/api/bots/alpha/env",
        json={"env": {"DISCORD_TOKEN": "mask-me-token-123"}, "backend": "fernet"},
    )
    log_path = root / "bots" / "alpha" / "logs" / "console.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(
        "starting with mask-me-token-123\nordinary line\n", encoding="utf-8"
    )
    resp = guest_a.get("/api/bots/alpha/log")
    lines = resp.json()["lines"]
    assert all("mask-me-token-123" not in line for line in lines)
    assert any("•••" in line for line in lines)
    # Audit: the guest sees entries for their own bots (bot.create was
    # recorded), the other guest sees none of them, the admin sees all
    # including logins.
    audit_a = guest_a.get("/api/audit").json()["entries"]
    assert any(
        e["action"] == "bot.create" and e["target"] == "alpha" for e in audit_a
    )
    audit_b = guest_b.get("/api/audit").json()["entries"]
    assert all(e["target"] != "alpha" for e in audit_b)
    audit_admin = admin.get("/api/audit").json()["entries"]
    assert any(e["action"] == "login.success" for e in audit_admin)
    assert admin.get("/healthz").json() == {"status": "ok"}


def test_guest_bot_quota(tmp_path: Path) -> None:
    fake = FakeHelper(tmp_path)
    app = create_app(
        AppConfig(
            root=tmp_path,
            secret="test-secret",
            cookie_secure=False,
            transport_override=fake,
            guest_max_bots=1,
        )
    )
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        admin = setup_admin(client, tmp_path)
        guest_a = invite_and_login(admin, client, GUEST_A)
        create_bot(guest_a, "only")
        resp = guest_a.post(
            "/api/bots", json={"name": "second", "command": ["python3", "x.py"]}
        )
        assert resp.status_code == 403
        # The admin is exempt from the guest quota.
        create_bot(admin, "adminbot")


def test_xss_log_content_stays_inert(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    log_path = root / "bots" / "alpha" / "logs" / "console.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    payload = "<script>alert('xss')</script>"
    log_path.write_text(payload + "\n", encoding="utf-8")
    # The API serves log content as JSON data (the page inserts it with
    # textContent only), so markup arrives verbatim but inert.
    resp = admin.get("/api/bots/alpha/log")
    assert resp.headers["content-type"].startswith("application/json")
    assert resp.json()["lines"] == [payload]
    # Server-rendered pages never embed raw log content.
    page = admin.get("/bots/alpha")
    assert payload not in page.text


def test_download_with_non_ascii_filename(env: tuple[TestClient, FakeHelper, Path]) -> None:
    client, _fake, _root = env
    admin = setup_admin(client, _root)
    create_bot(admin, "alpha")
    resp = admin.put(
        "/api/bots/alpha/files/content",
        json={"zone": "current", "path": "レポート.txt", "content": "hello"},
    )
    assert resp.status_code == 200, resp.text
    resp = admin.get(
        "/api/bots/alpha/files/download",
        params={"zone": "current", "path": "レポート.txt"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.content == b"hello"
    disposition = resp.headers["content-disposition"]
    assert "filename*=UTF-8''" in disposition


def test_bot_create_does_not_confirm_other_users_bot_names(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "shared-name")
    guest = invite_and_login(admin, client, "guest2@example.com")
    # The guest must not learn that the name is taken by someone else:
    # the answer is the same as for an invalid name.
    resp = guest.post(
        "/api/bots", json={"name": "shared-name", "command": ["python3", "bot.py"]}
    )
    assert resp.status_code == 400
    assert resp.json()["detail"] == "invalid bot name"
    # The owner (here the admin) does get the precise conflict.
    resp = admin.post(
        "/api/bots", json={"name": "shared-name", "command": ["python3", "bot.py"]}
    )
    assert resp.status_code == 409


def test_bot_delete_always_removes_the_whole_tree(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    bot_dir = root / "bots" / "alpha"
    assert bot_dir.exists()

    resp = admin.delete("/api/bots/alpha")
    assert resp.status_code == 200, resp.text
    # Deletion is complete: registration and files go together, so a
    # reused name can never inherit the previous bot's data.
    assert fake.purged == ["alpha"]
    assert not bot_dir.exists()


def test_bot_delete_failure_keeps_the_registration(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    fake.fail_ops.add("delete_user")
    # The file teardown runs BEFORE the failing step...
    with pytest.raises(RuntimeError):
        admin.delete("/api/bots/alpha")
    assert fake.purged == ["alpha"]
    # ...and the registration survives, so the bot stays visible and
    # the delete can be retried instead of orphaning the name.
    store = StateStore(root / "botmgr.db")
    assert store.get_bot("alpha") is not None
    fake.fail_ops.clear()
    resp = admin.delete("/api/bots/alpha")
    assert resp.status_code == 200, resp.text
    assert store.get_bot("alpha") is None


def test_settings_language_roundtrip(env: tuple[TestClient, FakeHelper, Path]) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    page = admin.get("/settings")
    assert page.status_code == 200
    assert "Panel language" in page.text
    resp = admin.post("/api/settings", json={"language": "ja"})
    assert resp.status_code == 200, resp.text
    page = admin.get("/settings")
    assert "全体設定" in page.text
    dash = admin.get("/bots")
    assert "あなたのBot" in dash.text
    bad = admin.post("/api/settings", json={"language": "fr"})
    assert bad.status_code == 400


def test_settings_requires_admin(env: tuple[TestClient, FakeHelper, Path]) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    guest = invite_and_login(admin, client, GUEST_A)
    assert guest.get("/settings").status_code in (400, 401, 403)
    assert guest.post("/api/settings", json={"language": "ja"}).status_code in (
        400,
        401,
        403,
    )


def test_setup_language_choice_applies(env: tuple[TestClient, FakeHelper, Path]) -> None:
    client, _fake, root = env
    token = (root / "setup-token").read_text(encoding="ascii").strip()
    resp = client.post(
        "/setup",
        json={
            "token": token,
            "email": ADMIN[0],
            "password": ADMIN[1],
            "username": "admin-one",
            "language": "ja",
        },
    )
    assert resp.status_code == 200, resp.text
    admin = login(client, *ADMIN)
    dash = admin.get("/bots")
    assert "あなたのBot" in dash.text
    assert "admin-one" in dash.text  # username shown in the header


def test_login_and_setup_pages_show_brand_and_light_default(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, _root = env
    for path in ("/login", "/setup"):
        page = client.get(path)
        assert page.status_code == 200
        assert "BotEnclave" in page.text
        assert 'data-theme="light"' in page.text


def test_deploys_page_requires_login_and_lists_releases(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    assert client.get("/deploys", follow_redirects=False).status_code == 401
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    store = StateStore(root / "botmgr.db")
    store.record_release("alpha", "20261127T010203-abcd", "zip upload")
    store.set_active_release("alpha", "20261127T010203-abcd")
    page = admin.get("/deploys")
    assert page.status_code == 200, page.text
    assert "alpha" in page.text
    assert "20261127T010203-abcd" in page.text
    detail = admin.get("/bots/alpha")
    assert detail.status_code == 200, detail.text
    # The bot page's compact meta line names the active release.
    assert "meta-line" in detail.text
    assert "20261127T010203-abcd" in detail.text


def test_pages_wire_complete_delete_and_live_state_badge(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    # Delete is complete-only now: neither page may reference the
    # removed purge choice, and both ask for confirmation first.
    # The guard names the delete-mode references specifically: the
    # bare word also appears in unrelated audit-retention labels,
    # which every page embeds through the i18n table.
    purge_refs = ('"purge"', "mode=purge", "delete_purge", "purge_delete")
    dashboard = admin.get("/bots")
    assert dashboard.status_code == 200, dashboard.text
    assert all(ref not in dashboard.text for ref in purge_refs)
    assert "dash.delete_confirm" in dashboard.text
    detail = admin.get("/bots/alpha")
    assert detail.status_code == 200, detail.text
    assert all(ref not in detail.text for ref in purge_refs)
    assert "bot.delete_confirm" in detail.text
    # The editor closes when the operator navigates directories, and
    # has a close button in its header as well as below it.
    assert "closeEditor" in detail.text
    assert "editor-close-top" in detail.text
    # The bot page badge follows the live overview stream, so a bot that
    # crashes after a deploy does not keep showing "running".
    assert "/ws/overview" in detail.text
    assert "state-badge" in detail.text





def test_edit_session_routes_are_gone(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    # Files are edited in current/ directly now; the staging-area
    # API no longer exists.
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    assert admin.get("/api/bots/alpha/edit-session").status_code == 404
    assert admin.post("/api/bots/alpha/edit-session").status_code == 404
    assert admin.delete("/api/bots/alpha/edit-session").status_code == 404
    resp = admin.put(
        "/api/bots/alpha/files/content",
        json={"zone": "edit", "path": "main.py", "content": "x"},
    )
    assert resp.status_code == 400
    # A write to current/ is live immediately.
    resp = admin.put(
        "/api/bots/alpha/files/content",
        json={"zone": "current", "path": "main.py", "content": "VALUE = 1\n"},
    )
    assert resp.status_code == 200, resp.text
    live = root / "bots" / "alpha" / "current" / "main.py"
    assert live.read_text(encoding="utf-8") == "VALUE = 1\n"


def test_rollback_api_and_releases_cannot_be_deleted(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    store = StateStore(root / "botmgr.db")
    first = "20261127T010203-ab12"
    second = "20261127T020304-cd34"
    bot_dir = root / "bots" / "alpha"
    current = bot_dir / "current"
    (current / "bot.py").write_text("VALUE = 2\n", encoding="utf-8")
    archive = bot_dir / "releases" / first
    archive.mkdir(parents=True)
    (archive / "bot.py").write_text("VALUE = 1\n", encoding="utf-8")
    (archive / "packages.txt").write_text("", encoding="utf-8")
    (archive / "release.json").write_text(
        '{"entry": "bot.py"}', encoding="utf-8"
    )
    store.record_release("alpha", first, "zip upload")
    store.record_release("alpha", second, "zip upload")
    store.set_active_release("alpha", second)

    # Rollback requires naming the target archive.
    resp = admin.post("/api/bots/alpha/rollback", json={})
    assert resp.status_code == 400
    resp = admin.post("/api/bots/alpha/rollback", json={"release_id": first})
    assert resp.status_code == 200, resp.text
    assert (current / "bot.py").read_text(encoding="utf-8") == "VALUE = 1\n"
    active = store.active_release("alpha")
    assert active is not None and active.release_id == first
    # The consumed archive is gone; the replaced state was archived.
    assert not archive.exists()
    assert (bot_dir / "releases" / second / "manifest.json").exists()
    # Releases cannot be deleted: the route no longer exists and
    # both records survive.
    resp = admin.delete(f"/api/bots/alpha/releases/{second}")
    assert resp.status_code == 404
    assert store.get_release("alpha", second) is not None
    assert store.get_release("alpha", first) is not None


def test_release_comment_api(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    store = StateStore(root / "botmgr.db")
    rid = "0123456789abcdef"
    store.record_release("alpha", rid, "manual")
    # Comments are trimmed, stored, and served with the list.
    resp = admin.put(
        f"/api/bots/alpha/releases/{rid}/comment",
        json={"comment": "  before the big refactor  "},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["comment"] == "before the big refactor"
    rows = admin.get("/api/bots/alpha/releases").json()
    assert rows[0]["release_id"] == rid
    assert rows[0]["comment"] == "before the big refactor"
    # A comment survives the record refresh an archive performs.
    store.record_release("alpha", rid, "manual")
    assert store.get_release("alpha", rid).comment == "before the big refactor"  # type: ignore[union-attr]
    # Unknown releases 404 and overlong comments are refused.
    resp = admin.put(
        "/api/bots/alpha/releases/ffffffffffffffff/comment",
        json={"comment": "x"},
    )
    assert resp.status_code == 404
    resp = admin.put(
        f"/api/bots/alpha/releases/{rid}/comment",
        json={"comment": "x" * 501},
    )
    assert resp.status_code == 400


def test_release_save_api(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    assert client.get("/api/bots/alpha/releases/save-state").status_code == 401
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    resp = admin.put(
        "/api/bots/alpha/files/content",
        json={"zone": "current", "path": "bot.py", "content": "VALUE = 1\n"},
    )
    assert resp.status_code == 200, resp.text
    # Nothing archived yet: the save button applies.
    resp = admin.get("/api/bots/alpha/releases/save-state")
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"show": True, "reason": "no-releases"}
    resp = admin.post("/api/bots/alpha/releases/save")
    assert resp.status_code == 200, resp.text
    release_id = resp.json()["release_id"]
    bot_dir = root / "bots" / "alpha"
    archive = bot_dir / "releases" / release_id
    assert (archive / "manifest.json").exists()
    assert (archive / "packages.txt").exists()
    assert (archive / "release.json").exists()
    import hashlib

    digest = hashlib.sha256(b"VALUE = 1\n").hexdigest()
    assert (bot_dir / "blobs" / digest).read_text(encoding="utf-8") == "VALUE = 1\n"
    rows = admin.get("/api/bots/alpha/releases").json()
    saved = [r for r in rows if r["release_id"] == release_id]
    assert saved and saved[0]["source_ref"] == "manual" and not saved[0]["active"]
    # The live tree now matches the newest archive.
    resp = admin.get("/api/bots/alpha/releases/save-state")
    assert resp.json() == {"show": False, "reason": "up-to-date"}
    # An edit makes it differ again.
    resp = admin.put(
        "/api/bots/alpha/files/content",
        json={"zone": "current", "path": "bot.py", "content": "VALUE = 2\n"},
    )
    assert resp.status_code == 200, resp.text
    resp = admin.get("/api/bots/alpha/releases/save-state")
    assert resp.json() == {"show": True, "reason": "differs"}


def test_packages_endpoints_record_extras(
    env: tuple[TestClient, FakeHelper, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from botmgr import packages

    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    store = StateStore(root / "botmgr.db")
    store.record_release("alpha", "20261127T010203-ab12", "zip upload")
    store.set_active_release("alpha", "20261127T010203-ab12")
    venv_python = root / "bots" / "alpha" / "current" / ".venv" / "bin" / "python"
    venv_python.parent.mkdir(parents=True, exist_ok=True)
    venv_python.write_text("", encoding="utf-8")
    monkeypatch.setattr(
        packages,
        "install",
        lambda client, bot, spec, emit=None: (True, "installed ok"),
    )
    monkeypatch.setattr(
        packages,
        "uninstall",
        lambda client, bot, spec, emit=None: (True, "removed ok"),
    )
    monkeypatch.setattr(
        packages,
        "list_installed",
        lambda client, bot: [{"name": "requests", "version": "2.32.3"}],
    )

    def wait_pip() -> dict:
        import time as time_module

        for _ in range(100):
            data = admin.get("/api/bots/alpha/install-log?kind=pip").json()
            if not data["running"]:
                return data
            time_module.sleep(0.05)
        raise AssertionError("install job did not finish")

    resp = admin.post("/api/bots/alpha/packages", json={"spec": "requests>=2"})
    assert resp.status_code == 200, resp.text
    assert wait_pip()["ok"] is True
    assert store.list_packages("alpha") == ["requests>=2"]
    bad = admin.post(
        "/api/bots/alpha/packages", json={"spec": "requests; rm -rf /"}
    )
    assert bad.status_code == 400
    listing = admin.get("/api/bots/alpha/packages")
    assert listing.status_code == 200, listing.text
    assert listing.json()["extras"] == ["requests>=2"]
    assert listing.json()["installed"] == [
        {"name": "requests", "version": "2.32.3"}
    ]
    removed = admin.request(
        "DELETE", "/api/bots/alpha/packages", json={"spec": "requests>=2"}
    )
    assert removed.status_code == 200, removed.text
    assert wait_pip()["ok"] is True
    assert store.list_packages("alpha") == []


def test_packages_install_accepts_a_batch(
    env: tuple[TestClient, FakeHelper, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from botmgr import packages

    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    store = StateStore(root / "botmgr.db")
    store.record_release("alpha", "20261127T010203-ab12", "zip upload")
    store.set_active_release("alpha", "20261127T010203-ab12")
    venv_python = root / "bots" / "alpha" / "current" / ".venv" / "bin" / "python"
    venv_python.parent.mkdir(parents=True, exist_ok=True)
    venv_python.write_text("", encoding="utf-8")
    installed: list[str] = []

    def fake_install(client: object, bot: str, spec: str, emit=None) -> tuple[bool, str]:
        installed.append(spec)
        return (spec != "broken-pkg", f"installed {spec}")

    def wait_pip() -> dict:
        import time as time_module

        for _ in range(100):
            data = admin.get("/api/bots/alpha/install-log?kind=pip").json()
            if not data["running"]:
                return data
            time_module.sleep(0.05)
        raise AssertionError("install job did not finish")

    monkeypatch.setattr(packages, "install", fake_install)
    resp = admin.post(
        "/api/bots/alpha/packages",
        json={"spec": "requests>=2, numpy discord.py"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["specs"] == ["requests>=2", "numpy", "discord.py"]
    assert wait_pip()["ok"] is True
    assert store.list_packages("alpha") == [
        "requests>=2",
        "numpy",
        "discord.py",
    ]

    invalid = admin.post(
        "/api/bots/alpha/packages", json={"spec": "flask, bad;spec"}
    )
    assert invalid.status_code == 400
    assert "flask" not in store.list_packages("alpha")

    partial = admin.post(
        "/api/bots/alpha/packages", json={"spec": "flask, broken-pkg"}
    )
    assert partial.status_code == 200, partial.text
    log = wait_pip()
    assert log["ok"] is False
    assert "broken-pkg" in log["output"]
    # The successful part of the batch stays installed and recorded.
    assert "flask" in store.list_packages("alpha")
    assert "broken-pkg" not in store.list_packages("alpha")


def test_restart_policy_and_autostart_endpoints(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")

    got = admin.get("/api/bots/alpha/restart-policy")
    assert got.status_code == 200 and got.json() == {"policy": "once"}
    resp = admin.put("/api/bots/alpha/restart-policy", json={"policy": "three"})
    assert resp.status_code == 200 and resp.json() == {"policy": "three"}
    bad = admin.put("/api/bots/alpha/restart-policy", json={"policy": "forever"})
    assert bad.status_code == 400

    store = StateStore(root / "botmgr.db")
    stored = store.get_bot("alpha")
    assert stored is not None and stored.restart_policy == "three"
    supervisor = client.app.state.supervisor  # type: ignore[attr-defined]
    assert supervisor.restart_policy("alpha") == "three"

    got = admin.get("/api/bots/alpha/autostart")
    assert got.status_code == 200 and got.json() == {"autostart": False}
    resp = admin.put("/api/bots/alpha/autostart", json={"autostart": True})
    assert resp.status_code == 200 and resp.json() == {"autostart": True}
    bad = admin.put("/api/bots/alpha/autostart", json={"autostart": "yes"})
    assert bad.status_code == 400
    stored = store.get_bot("alpha")
    assert stored is not None and stored.autostart is True


def test_autostart_starts_the_bot_on_manager_boot(tmp_path: Path) -> None:
    def build() -> tuple[TestClient, FakeHelper]:
        fake = FakeHelper(tmp_path)
        app = create_app(
            AppConfig(
                root=tmp_path,
                secret="test-secret",
                cookie_secure=False,
                transport_override=fake,
            )
        )
        return TestClient(app, client=("127.0.0.1", 50000)), fake

    client1, _fake1 = build()
    with client1:
        admin = setup_admin(client1, tmp_path)
        create_bot(admin, "alpha")
        create_bot(admin, "beta")
        resp = admin.put("/api/bots/alpha/autostart", json={"autostart": True})
        assert resp.status_code == 200

    _client2, fake2 = build()
    with _client2:
        pass
    # alpha had autostart on and was started during boot; beta was not.
    assert "alpha" in fake2.launches
    assert "beta" not in fake2.launches


def test_command_override_endpoints(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    store = StateStore(root / "botmgr.db")
    release_id = "20261127T010203-ab12"
    current = root / "bots" / "alpha" / "current"
    (current / "main.py").write_text("print('hi')\n", encoding="utf-8")
    store.record_release("alpha", release_id, "zip upload")
    store.set_active_release("alpha", release_id)

    info = admin.get("/api/bots/alpha/command")
    assert info.status_code == 200, info.text
    assert info.json()["override"] is None
    assert info.json()["default"][-1].endswith("current/main.py")
    assert info.json()["effective"] == info.json()["default"]

    saved = admin.put(
        "/api/bots/alpha/command",
        json={"command": 'python3 main.py --name "my bot"'},
    )
    assert saved.status_code == 200, saved.text
    # The override is stored as written; the effective form expands
    # the script into current/ (no venv exists in this fixture, so
    # the interpreter spelling stays as written).
    assert saved.json()["effective"] == [
        "python3",
        str(current / "main.py"),
        "--name",
        "my bot",
    ]
    stored = store.get_bot("alpha")
    assert stored is not None
    assert stored.command_override == ("python3", "main.py", "--name", "my bot")
    assert stored.config.command == tuple(saved.json()["effective"])

    bad = admin.put(
        "/api/bots/alpha/command", json={"command": 'python3 "unclosed'}
    )
    assert bad.status_code == 400
    empty = admin.put("/api/bots/alpha/command", json={"command": "  "})
    assert empty.status_code == 400

    reset = admin.request("DELETE", "/api/bots/alpha/command")
    assert reset.status_code == 200, reset.text
    assert reset.json()["override"] is None
    assert reset.json()["effective"] == reset.json()["default"]
    stored = store.get_bot("alpha")
    assert stored is not None and stored.command_override is None


def test_status_endpoint_reports_live_fields(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    resp = admin.get("/api/bots/alpha/status")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["state"] == "stopped"
    assert data["uptime_text"] is None
    assert data["disk_bytes"] >= 0
    assert data["disk_text"]
    assert data["release_id"] is None


def test_settings_timezone_and_audit_time_format(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    import re

    client, _fake, root = env
    admin = setup_admin(client, root)
    saved = admin.post("/api/settings", json={"timezone": "Asia/Tokyo"})
    assert saved.status_code == 200, saved.text
    assert saved.json()["timezone"] == "Asia/Tokyo"
    bad = admin.post("/api/settings", json={"timezone": "Nowhere/Special"})
    assert bad.status_code == 400

    entries = admin.get("/api/audit").json()["entries"]
    stamp = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
    tz_entry = next(e for e in entries if e["action"] == "settings.timezone")
    assert stamp.match(tz_entry["time"])

    info = admin.get("/api/time")
    assert info.status_code == 200, info.text
    assert info.json()["timezone"] == "Asia/Tokyo"
    assert stamp.match(info.json()["time"])
    assert "ntp" in info.json()


def test_audit_pagination_and_search(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    zones = ["Asia/Tokyo", "UTC"]
    for i in range(20):
        resp = admin.post("/api/settings", json={"timezone": zones[i % 2]})
        assert resp.status_code == 200, resp.text

    first = admin.get("/api/audit").json()
    assert first["total"] >= 20
    assert first["page"] == 1
    assert first["pages"] >= 2
    assert len(first["entries"]) == 15
    assert first["entries"][0]["action"] == "settings.timezone"
    assert first["entries"][0]["ip"] == "127.0.0.1"
    by_ip = admin.get("/api/audit", params={"q": "127.0.0.1"}).json()
    assert by_ip["total"] >= 20

    second = admin.get("/api/audit", params={"page": 2}).json()
    assert second["page"] == 2
    assert len(second["entries"]) == first["total"] - 15

    found = admin.get("/api/audit", params={"q": "settings.timezone"}).json()
    assert found["total"] >= 20
    assert all(
        e["action"] == "settings.timezone" for e in found["entries"]
    )
    none = admin.get("/api/audit", params={"q": "no-such-thing-xyz"}).json()
    assert none["total"] == 0
    assert none["entries"] == []

    future = admin.get("/api/audit", params={"from": "2999-01-01T00:00"}).json()
    assert future["total"] == 0
    past = admin.get("/api/audit", params={"to": "2000-01-01T00:00"}).json()
    assert past["total"] == 0
    bad = admin.get("/api/audit", params={"from": "not-a-time"})
    assert bad.status_code == 400


def test_audit_search_failure_matches_all_failure_actions(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    audit = client.app.state.audit  # type: ignore[attr-defined]
    audit.record("admin@example.com", "deploy.git.failed", "alpha", "boom")
    audit.record("admin@example.com", "bot.autostart_failed", "alpha", "")
    audit.record("admin@example.com", "login.failure", "admin@example.com", "")
    audit.record("admin@example.com", "bot.start", "alpha", "")

    # The failure actions spell it two ways (login.failure vs
    # *.failed); both search words return the whole failure set.
    expected = {"deploy.git.failed", "bot.autostart_failed", "login.failure"}
    for word in ("failure", "failed"):
        found = admin.get("/api/audit", params={"q": word}).json()
        actions = {e["action"] for e in found["entries"]}
        assert actions == expected, (word, actions)


def test_ntp_server_setting_and_manual_sync(
    env: tuple[TestClient, FakeHelper, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import botmgr.app as app_module

    client, fake, root = env
    admin = setup_admin(client, root)
    saved = admin.post(
        "/api/settings", json={"ntp_server": "ntp.example.com"}
    )
    assert saved.status_code == 200, saved.text
    assert saved.json()["ntp_server"] == "ntp.example.com"
    bad = admin.post("/api/settings", json={"ntp_server": "bad host!"})
    assert bad.status_code == 400

    monkeypatch.setattr(
        app_module, "sntp_server_time", lambda host: 1799999999.0
    )
    synced = admin.post("/api/settings/ntp-sync")
    assert synced.status_code == 200, synced.text
    assert fake.time_sets == [1799999999.0]
    entries = admin.get("/api/audit").json()["entries"]
    assert any(e["action"] == "settings.ntp_sync" for e in entries)

    monkeypatch.setattr(app_module, "sntp_server_time", lambda host: None)
    failed = admin.post("/api/settings/ntp-sync")
    assert failed.status_code == 502
    assert fake.time_sets == [1799999999.0]


def test_temp_password_refused_for_admin_accounts(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    users = admin.get("/admin/users").json()
    admin_id = next(u["id"] for u in users if u["is_superuser"])
    invited = admin.post(
        "/admin/users/invite",
        json={"email": "guest2@example.com", "is_admin": False},
    )
    assert invited.status_code == 200, invited.text
    guest_id = invited.json()["id"]

    refused = admin.post(f"/admin/users/{admin_id}/temp-password")
    assert refused.status_code == 403
    assert "reset-password" in refused.json()["detail"]

    issued = admin.post(f"/admin/users/{guest_id}/temp-password")
    assert issued.status_code == 200, issued.text
    assert issued.json()["temp_password"]


def test_bot_page_wires_command_card_and_status_polling(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    page = admin.get("/bots/alpha").text
    assert "cmd-input" in page and "cmd-save" in page and "cmd-reset" in page
    assert "pollStatus" in page and "meta-disk" in page
    assert "log-clear" in page
    assert "rp-select" in page and "autostart-toggle" in page
    # The log view must not force-scroll a reader who scrolled up, and
    # the package install output must be dismissable.
    assert "atBottom" in page and "pkg-clear" in page


def test_bot_page_wires_editor_and_packages(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    detail = admin.get("/bots/alpha")
    assert detail.status_code == 200, detail.text
    assert "vendor/codemirror/codemirror.js" in detail.text
    assert "edit-session" not in detail.text
    assert "pkg-form" in detail.text


def test_python_version_endpoints_and_creation(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    from botmgr.pythons import default_version

    client, _fake, root = env
    admin = setup_admin(client, root)

    resp = admin.post(
        "/api/bots",
        json={
            "name": "alpha",
            "command": ["python3", "bot.py"],
            "python_version": default_version(),
        },
    )
    assert resp.status_code == 200, resp.text
    store = StateStore(root / "botmgr.db")
    stored = store.get_bot("alpha")
    assert stored is not None and stored.python_version == default_version()

    bad = admin.post(
        "/api/bots",
        json={
            "name": "beta",
            "command": ["python3", "bot.py"],
            "python_version": "3.99",
        },
    )
    assert bad.status_code == 400
    assert store.get_bot("beta") is None

    got = admin.get("/api/bots/alpha/python-version")
    assert got.status_code == 200
    body = got.json()
    assert body["version"] == default_version()
    assert body["default"] == default_version()
    assert default_version() in body["installed"]
    assert "3.99" not in body["installable"]

    resp = admin.put("/api/bots/alpha/python-version", json={"version": None})
    assert resp.status_code == 200 and resp.json() == {"version": None}
    stored = store.get_bot("alpha")
    assert stored is not None and stored.python_version is None
    bad = admin.put("/api/bots/alpha/python-version", json={"version": "3.99"})
    assert bad.status_code == 400
    bad = admin.put("/api/bots/alpha/python-version", json={"version": 3.13})
    assert bad.status_code == 400

    listing = admin.get("/api/pythons")
    assert listing.status_code == 200
    assert listing.json()["default"] == default_version()


def test_python_version_put_installs_a_missing_interpreter(
    env: tuple[TestClient, FakeHelper, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import botmgr.app as app_mod
    from botmgr.pythons import SUPPORTED_VERSIONS, InstallError, default_version

    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    target = next(v for v in SUPPORTED_VERSIONS if v != default_version())

    calls: list[str] = []

    def fake_install(version: str, root_arg: Path) -> str:
        calls.append(version)
        return f"/fake/python{version}"

    monkeypatch.setattr(app_mod, "install_python", fake_install)
    resp = admin.put("/api/bots/alpha/python-version", json={"version": target})
    assert resp.status_code == 200 and resp.json() == {"version": target}
    assert calls == [target]
    store = StateStore(root / "botmgr.db")
    stored = store.get_bot("alpha")
    assert stored is not None and stored.python_version == target

    def failing_install(version: str, root_arg: Path) -> str:
        raise InstallError("boom")

    monkeypatch.setattr(app_mod, "install_python", failing_install)
    resp = admin.put(
        "/api/bots/alpha/python-version", json={"version": default_version()}
    )
    assert resp.status_code == 502
    stored = store.get_bot("alpha")
    assert stored is not None and stored.python_version == target  # unchanged


def test_log_views_show_only_the_latest_run(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    import json

    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    log_dir = root / "bots" / "alpha" / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    old = b"[2026-11-28 10:00:00] old run line\n"
    new_line = "[2026-11-28 11:00:00] new run line"
    (log_dir / "console.log").write_bytes(
        old + (new_line + "\n").encode()
    )
    store = client.app.state.store  # type: ignore[attr-defined]
    store.set_log_from_offset("alpha", len(old))
    resp = admin.get("/api/bots/alpha/log")
    assert resp.status_code == 200
    assert resp.json()["lines"] == [new_line]
    with admin.websocket_connect("/ws/bots/alpha/log") as ws:
        first = json.loads(ws.receive_text())
    assert first["lines"] == [new_line]


def test_env_key_deletion(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    resp = admin.put(
        "/api/bots/alpha/env",
        json={
            "env": {"DISCORD_TOKEN": "tok", "OTHER": "x"},
            "backend": "fernet",
        },
    )
    assert resp.status_code == 200, resp.text
    resp = admin.delete("/api/bots/alpha/env/OTHER")
    assert resp.status_code == 200
    assert resp.json()["keys"] == ["DISCORD_TOKEN"]
    assert admin.get("/api/bots/alpha/env").json()["keys"] == ["DISCORD_TOKEN"]
    # Deleting a key that is not there is a 404, and the token key can
    # be deleted like any other.
    assert admin.delete("/api/bots/alpha/env/OTHER").status_code == 404
    assert admin.delete("/api/bots/alpha/env/DISCORD_TOKEN").status_code == 200
    assert admin.get("/api/bots/alpha/env").json()["keys"] == []


def test_upload_tree_into_data(env: tuple[TestClient, FakeHelper, Path]) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    resp = admin.post(
        "/api/bots/alpha/files/upload-tree",
        files=[
            ("files", ("install.sh", b"#!/bin/sh\necho hi\n")),
            ("files", ("main.py", b"print('x')\n")),
        ],
        data={"paths": json.dumps(["install.sh", "pkg/main.py"])},
    )
    assert resp.status_code == 200
    assert resp.json()["files"] == 2
    data_dir = root / "bots" / "alpha" / "current"
    assert (data_dir / "install.sh").read_bytes() == b"#!/bin/sh\necho hi\n"
    assert (data_dir / "pkg" / "main.py").read_bytes() == b"print('x')\n"
    # Traversal in a supplied path is refused before anything lands.
    resp = admin.post(
        "/api/bots/alpha/files/upload-tree",
        files=[("files", ("evil", b"x"))],
        data={"paths": json.dumps(["../evil"])},
    )
    assert resp.status_code == 400
    assert not (root / "bots" / "alpha" / "evil").exists()
    # A count mismatch between files and paths is a client error.
    resp = admin.post(
        "/api/bots/alpha/files/upload-tree",
        files=[("files", ("a.txt", b"x"))],
        data={"paths": json.dumps(["a.txt", "b.txt"])},
    )
    assert resp.status_code == 400


def test_deploy_upload_over_cap_is_413(env: tuple[TestClient, FakeHelper, Path]) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    big = b"0" * (50 * 1024 * 1024 + 1024)
    resp = admin.post(
        "/api/bots/alpha/deploy/upload",
        files={"file": ("big.zip", big, "application/zip")},
    )
    assert resp.status_code == 413


def test_upload_tree_over_cap_is_413(env: tuple[TestClient, FakeHelper, Path]) -> None:
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    big = b"0" * (50 * 1024 * 1024 + 1024)
    resp = admin.post(
        "/api/bots/alpha/files/upload-tree",
        files=[("files", ("big.bin", big))],
        data={"paths": json.dumps(["big.bin"])},
    )
    assert resp.status_code == 413
    assert not (root / "bots" / "alpha" / "current" / "big.bin").exists()


def test_console_run_file(env: tuple[TestClient, FakeHelper, Path]) -> None:
    client, fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    data_dir = root / "bots" / "alpha" / "current"
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "install.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    resp = admin.post(
        "/api/bots/alpha/console/run-file", json={"path": "install.sh"}
    )
    assert resp.status_code == 200
    assert resp.json()["command"] == "bash install.sh"
    assert ("alpha", "bash install.sh", True) in fake.sent
    resp = admin.post(
        "/api/bots/alpha/console/run-file", json={"path": "missing.sh"}
    )
    assert resp.status_code == 400
    resp = admin.post("/api/bots/alpha/console/run-file", json={})
    assert resp.status_code == 400


def test_status_measures_disk_once_until_an_action(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    client, fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    admin.get("/api/bots/alpha/status")
    admin.get("/api/bots/alpha/status")
    admin.get("/api/bots/alpha/status")
    assert fake.usage_calls == 1
    # A file write is an action: it refreshes the measurement, and
    # the next status read serves the refreshed value without walking.
    resp = admin.put(
        "/api/bots/alpha/files/content",
        json={"zone": "current", "path": "note.txt", "content": "hello"},
    )
    assert resp.status_code == 200
    assert fake.usage_calls == 2
    data = admin.get("/api/bots/alpha/status").json()
    assert fake.usage_calls == 2
    assert data["disk_bytes"] >= 5


def test_security_headers_present(env: tuple[TestClient, FakeHelper, Path]) -> None:
    client, _fake, root = env
    setup_admin(client, root)
    resp = client.get("/login")
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["referrer-policy"] == "no-referrer"
    assert "max-age=" in resp.headers["strict-transport-security"]
    assert "frame-ancestors 'none'" in resp.headers["content-security-policy"]


def test_syspackages_endpoints_rebuild_and_record(
    env: tuple[TestClient, FakeHelper, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from botmgr import syspackages

    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    store = StateStore(root / "botmgr.db")
    calls: list[list[str]] = []

    def fake_rebuild(root_: Path, bot: str, names: list[str], emit=None):
        calls.append(list(names))
        if emit is not None:
            emit("rebuilt ok\n")
        return True, "rebuilt ok"

    def wait_install(kind: str) -> dict:
        import time as time_module

        for _ in range(100):
            data = admin.get(
                f"/api/bots/alpha/install-log?kind={kind}"
            ).json()
            if not data["running"]:
                return data
            time_module.sleep(0.05)
        raise AssertionError("install job did not finish")

    monkeypatch.setattr(syspackages, "rebuild", fake_rebuild)
    monkeypatch.setattr(
        syspackages,
        "list_installed",
        lambda root_, bot: [{"name": "ffmpeg", "version": "7.1"}],
    )
    resp = admin.post(
        "/api/bots/alpha/syspackages", json={"spec": "ffmpeg, jq"}
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["started"] is True
    log = wait_install("sys")
    assert log["ok"] is True and "rebuilt ok" in log["output"]
    assert calls == [["ffmpeg", "jq"]]
    assert store.list_syspackages("alpha") == ["ffmpeg", "jq"]
    bad = admin.post(
        "/api/bots/alpha/syspackages", json={"spec": "ffmpeg; rm -rf /"}
    )
    assert bad.status_code == 400
    listing = admin.get("/api/bots/alpha/syspackages")
    assert listing.status_code == 200, listing.text
    assert listing.json()["declared"] == ["ffmpeg", "jq"]
    assert listing.json()["installed"] == [{"name": "ffmpeg", "version": "7.1"}]
    removed = admin.request(
        "DELETE", "/api/bots/alpha/syspackages", json={"spec": "jq"}
    )
    assert removed.status_code == 200, removed.text
    assert wait_install("sys")["ok"] is True
    assert calls[-1] == ["ffmpeg"]
    assert store.list_syspackages("alpha") == ["ffmpeg"]


def test_bot_page_install_cards_expose_attach(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    # Regression: installCard() omitted `attach` from its returned
    # object while the page calls pkgCard.attach() at load; the
    # resulting TypeError killed the whole page script, tabs
    # included. The card factory must hand back every method the
    # page calls.
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    page = admin.get("/bots/alpha")
    assert page.status_code == 200, page.text
    assert "return { begin, fail, attach };" in page.text
    assert "pkgCard.attach();" in page.text
    assert "syspkgCard.attach();" in page.text


def test_command_info_expands_friendly_form(
    env: tuple[TestClient, FakeHelper, Path],
) -> None:
    # With a live tree on disk (current/ with its .venv), the
    # standard spelling "python3 main.py" is what the field shows,
    # while "effective" is the expanded absolute command that
    # actually runs.
    client, _fake, root = env
    admin = setup_admin(client, root)
    create_bot(admin, "alpha")
    store = StateStore(root / "botmgr.db")
    release_id = "20261127T010203-ab12"
    bot_dir = root / "bots" / "alpha"
    current = bot_dir / "current"
    (current / "main.py").write_text("print('hi')\n", encoding="utf-8")
    venv_python = current / ".venv" / "bin" / "python"
    venv_python.parent.mkdir(parents=True)
    venv_python.write_text("", encoding="utf-8")
    store.record_release("alpha", release_id, "zip upload")
    store.set_active_release("alpha", release_id)

    info = admin.get("/api/bots/alpha/command")
    assert info.status_code == 200, info.text
    assert info.json()["friendly"] == ["python3", "main.py"]
    assert info.json()["effective"] == info.json()["default"]

    saved = admin.put(
        "/api/bots/alpha/command", json={"command": "python3 main.py"}
    )
    assert saved.status_code == 200, saved.text
    assert saved.json()["override"] == ["python3", "main.py"]
    assert saved.json()["friendly"] == ["python3", "main.py"]
    assert saved.json()["effective"][0].endswith("current/.venv/bin/python")
    assert saved.json()["effective"][1].endswith("current/main.py")
    stored = store.get_bot("alpha")
    assert stored is not None
    # The override is stored exactly as written; the launch config
    # carries the expanded form.
    assert stored.command_override == ("python3", "main.py")
    assert stored.config.command == tuple(saved.json()["effective"])
