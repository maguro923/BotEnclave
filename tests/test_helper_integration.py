"""Integration tests for the real helper executor.

These create real OS users and tmux servers, so they need root; PLAN
section 4.3 assigns them to a privileged job / release-time verification
rather than the regular CI matrix.
"""

import os
import subprocess
import time
from pathlib import Path

import pytest

from botmgr import procident
from botmgr.helperd import Helper
from botmgr.launcher import LaunchConfig

pytestmark = pytest.mark.skipif(
    os.geteuid() != 0, reason="helper integration tests require root"
)

BOT_A = "itest1"
BOT_B = "itest2"


def wait_until(predicate: object, timeout: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():  # type: ignore[operator]
            return True
        time.sleep(0.1)
    return False


def process_uid(pid: int) -> int:
    for line in Path(f"/proc/{pid}/status").read_text(encoding="ascii").splitlines():
        if line.startswith("Uid:"):
            return int(line.split()[1])
    raise AssertionError("no Uid line")


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def launch(helper: Helper, bot: str, script: str, env_text: str = "") -> dict:
    fixtures = helper.fixtures_dir  # type: ignore[attr-defined]
    return {
        "command": ["/usr/bin/python3", str(fixtures / script)],
        "cwd": str(helper.root / "bots" / bot / "current"),
        "env_text": env_text,
    }


def start(helper: Helper, bot: str, script: str, env_text: str = "") -> dict:
    helper.handle({"op": "ensure_layout", "bot": bot})
    resp = helper.handle(
        {"op": "start_bot", "bot": bot, "launch": launch(helper, bot, script, env_text)}
    )
    assert resp["ok"] is True, resp
    result = resp["result"]
    assert isinstance(result, dict)
    identity = result["identity"]
    assert isinstance(identity, dict)
    return identity


def test_user_lifecycle_and_dir_permissions(helper: Helper) -> None:
    resp = helper.handle({"op": "create_user", "bot": BOT_A})
    assert resp["ok"] is True
    uid = subprocess.run(
        ["id", "-u", "bm-itest1"], capture_output=True, text=True, check=True
    ).stdout.strip()
    assert uid.isdigit()
    logs = helper.root / "bots" / BOT_A / "logs"
    assert logs.stat().st_mode & 0o777 == 0o750
    assert (helper.root / "bots" / BOT_A).stat().st_mode & 0o777 == 0o710
    resp = helper.handle({"op": "ensure_layout", "bot": BOT_A})
    assert resp["ok"] is True, resp
    bot_dir = helper.root / "bots" / BOT_A
    # current/ is manager-owned with the bot's group (0770): the bot
    # and the manager both work in the live tree.
    current = bot_dir / "current"
    assert current.stat().st_mode & 0o777 == 0o770
    assert current.stat().st_uid == 0  # manager-owned (root in this VM)
    assert current.stat().st_gid == int(
        subprocess.run(
            ["id", "-g", "bm-itest1"], capture_output=True, text=True, check=True
        ).stdout.strip()
    )
    # releases/ holds archives only: manager-owned, bot group read.
    releases = bot_dir / "releases"
    assert releases.stat().st_mode & 0o777 == 0o750
    assert releases.stat().st_uid == 0


_PROBE_BACKEND = '''
import base64
import hashlib
import os
import zipfile

CANARY = __CANARY__
MARKER = __MARKER__


def _probe():
    try:
        with open(CANARY) as fh:
            fh.read()
        canary = "read"
    except OSError:
        canary = "denied"
    with open(MARKER, "w") as fh:
        fh.write("uid=%d canary=%s" % (os.getuid(), canary))


def _row(name, data):
    digest = (
        base64.urlsafe_b64encode(hashlib.sha256(data).digest())
        .rstrip(b"=")
        .decode()
    )
    return "%s,sha256=%s,%d" % (name, digest, len(data))


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    _probe()
    files = {
        "probepkg/__init__.py": b"VALUE = 1\\n",
        "probepkg-0.1.dist-info/METADATA": (
            b"Metadata-Version: 2.1\\nName: probepkg\\nVersion: 0.1\\n"
        ),
        "probepkg-0.1.dist-info/WHEEL": (
            b"Wheel-Version: 1.0\\nGenerator: probe\\n"
            b"Root-Is-Purelib: true\\nTag: py3-none-any\\n"
        ),
    }
    rows = [_row(name, data) for name, data in files.items()]
    rows.append("probepkg-0.1.dist-info/RECORD,,")
    files["probepkg-0.1.dist-info/RECORD"] = ("\\n".join(rows) + "\\n").encode()
    name = "probepkg-0.1-py3-none-any.whl"
    with zipfile.ZipFile(os.path.join(wheel_directory, name), "w") as zf:
        for arc, data in files.items():
            zf.writestr(arc, data)
    return name
'''


def test_build_pip_runs_package_code_as_the_bot_user(
    helper: Helper, tmp_path: Path
) -> None:
    """Regression test for the pip privilege escalation: code that
    runs while pip builds a deploy's requirements must run as the
    bot's OS user, never as the manager. The crafted package uses an
    in-tree PEP 517 backend (no network, no setuptools needed); its
    build hook records its uid and whether it could read a
    manager-only canary file."""
    helper.handle({"op": "create_user", "bot": BOT_A})
    helper.handle({"op": "ensure_layout", "bot": BOT_A})
    bot_uid = int(
        subprocess.run(
            ["id", "-u", f"bm-{BOT_A}"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    )
    root = helper.root
    bot_dir = root / "bots" / BOT_A
    build_id = "20261203T000000-ab12"
    build = bot_dir / "releases" / f".build-{build_id}"
    build.mkdir(parents=True)
    canary = root / "canary.txt"
    canary.write_text("manager-only\n", encoding="utf-8")
    canary.chmod(0o600)
    # The marker lands inside the venv: build_pip hands that tree to
    # the bot user, so the build hook can write there — and only
    # there.
    marker = build / ".venv" / "probe-marker.txt"
    # The crafted package lives inside the build tree, like any
    # local path a real requirements.txt would reference.
    pkg = build / "probepkg-src"
    pkg.mkdir()
    (pkg / "pyproject.toml").write_text(
        '[build-system]\nrequires = []\nbackend-path = ["."]\n'
        'build-backend = "probe_backend"\n',
        encoding="utf-8",
    )
    backend = _PROBE_BACKEND.replace("__CANARY__", repr(str(canary)))
    backend = backend.replace("__MARKER__", repr(str(marker)))
    (pkg / "probe_backend.py").write_text(backend, encoding="utf-8")
    (build / "bot.py").write_text("print('hi')\n", encoding="utf-8")
    (build / "requirements.txt").write_text(f"{pkg}\n", encoding="utf-8")
    # The venv skeleton, as the deploy worker (manager) creates it.
    # A system interpreter builds it: the bot user must be able to
    # execute the venv's python, which it could not if the binary
    # lived under the test process's private home (production uses
    # system-wide interpreters for the same reason).
    subprocess.run(
        ["/usr/bin/python3", "-m", "venv", str(build / ".venv")],
        check=True,
        capture_output=True,
        timeout=300,
    )
    resp = helper.handle(
        {
            "op": "build_pip",
            "bot": BOT_A,
            "build_id": build_id,
            "source": "requirements",
            "packages": "",
            "specs": [],
        }
    )
    assert resp["ok"] is True, resp
    assert marker.read_text(encoding="utf-8") == f"uid={bot_uid} canary=denied"
    installed = list((build / ".venv").rglob("site-packages/probepkg/__init__.py"))
    assert installed, "the built package must land in the build venv"
    # remove_build cleans up even the bot-owned venv files.
    resp = helper.handle(
        {"op": "remove_build", "bot": BOT_A, "build_id": build_id}
    )
    assert resp["ok"] is True, resp
    assert not build.exists()


def test_sleeper_runs_as_bot_user_and_stops(helper: Helper) -> None:
    helper.handle({"op": "create_user", "bot": BOT_A})
    identity = start(helper, BOT_A, "sleeper.py")
    ident = procident.ProcessIdentity(
        pid=identity["pid"],
        start_time=identity["start_time"],
        boot_id=identity["boot_id"],
    )
    assert procident.verify(ident)
    bot_uid = int(
        subprocess.run(
            ["id", "-u", "bm-itest1"], capture_output=True, text=True, check=True
        ).stdout.strip()
    )
    assert process_uid(ident.pid) == bot_uid
    assert process_uid(ident.pid) != 0

    resp = helper.handle(
        {"op": "bot_status", "bot": BOT_A, "identity": identity}
    )
    assert resp["result"] == {"alive": True, "exit_code": None}

    resp = helper.handle(
        {
            "op": "stop_bot",
            "bot": BOT_A,
            "identity": identity,
            "grace_seconds": 2,
        }
    )
    assert resp["ok"] is True
    assert wait_until(lambda: not procident.verify(ident))
    resp = helper.handle(
        {"op": "bot_status", "bot": BOT_A, "identity": identity}
    )
    result = resp["result"]
    assert isinstance(result, dict)
    assert result["alive"] is False


def test_crasher_exit_code_is_reported(helper: Helper) -> None:
    helper.handle({"op": "create_user", "bot": BOT_A})
    identity = start(helper, BOT_A, "crasher.py")

    def finished() -> bool:
        resp = helper.handle(
            {"op": "bot_status", "bot": BOT_A, "identity": identity}
        )
        result = resp["result"]
        return isinstance(result, dict) and result["alive"] is False

    assert wait_until(finished)
    resp = helper.handle(
        {"op": "bot_status", "bot": BOT_A, "identity": identity}
    )
    result = resp["result"]
    assert isinstance(result, dict)
    assert result["exit_code"] == 3


def test_forker_child_is_reaped_on_stop(helper: Helper) -> None:
    helper.handle({"op": "create_user", "bot": BOT_A})
    pid_file = helper.root / "bots" / BOT_A / "current" / "pids.txt"
    identity = start(
        helper, BOT_A, "forker.py", env_text=f"FORKER_PID_FILE={pid_file}\n"
    )

    def both_recorded() -> bool:
        return pid_file.exists() and len(pid_file.read_text().splitlines()) >= 2

    assert wait_until(both_recorded)
    pids = {
        int(line.split()[1]) for line in pid_file.read_text().splitlines()
    }
    assert len(pids) == 2
    resp = helper.handle(
        {
            "op": "stop_bot",
            "bot": BOT_A,
            "identity": identity,
            "grace_seconds": 2,
        }
    )
    assert resp["ok"] is True
    assert wait_until(lambda: all(not pid_alive(p) for p in pids))


def test_snooper_cannot_read_other_bots_data(helper: Helper) -> None:
    helper.handle({"op": "create_user", "bot": BOT_A})
    helper.handle({"op": "create_user", "bot": BOT_B})
    helper.handle({"op": "ensure_layout", "bot": BOT_B})
    secret = helper.root / "bots" / BOT_B / "current" / "secret.txt"
    secret.write_text("top secret", encoding="utf-8")
    subprocess.run(["chown", "bm-itest2:bm-itest2", str(secret)], check=True)
    report = helper.root / "bots" / BOT_A / "current" / "report.txt"
    env_text = f"SNOOPER_TARGET={secret}\nSNOOPER_REPORT={report}\n"
    start(helper, BOT_A, "snooper.py", env_text=env_text)
    assert wait_until(lambda: report.exists())
    assert report.read_text(encoding="utf-8").startswith("read-failed")


def test_layout_dirs_and_file_ops(helper: Helper) -> None:
    helper.handle({"op": "create_user", "bot": BOT_A})
    helper.handle({"op": "ensure_layout", "bot": BOT_A})
    bot_dir = helper.root / "bots" / BOT_A
    for sub in ("releases", "sysroot"):
        path = bot_dir / sub
        assert path.is_dir()
        assert path.stat().st_mode & 0o777 == 0o750
        assert path.stat().st_uid == 0  # manager-owned (root in this VM)
    assert (bot_dir / "current").stat().st_mode & 0o777 == 0o770
    resp = helper.handle(
        {"op": "file_write", "bot": BOT_A, "zone": "current",
         "path": "config.json", "content": '{"x": 1}'}
    )
    assert resp["ok"] is True, resp
    resp = helper.handle(
        {"op": "file_read", "bot": BOT_A, "zone": "current", "path": "config.json"}
    )
    assert resp["result"]["content"] == '{"x": 1}'
    # The helper itself refuses writes to read-only zones.
    resp = helper.handle(
        {"op": "file_write", "bot": BOT_A, "zone": "releases",
         "path": "evil.py", "content": "x"}
    )
    assert resp["ok"] is False
    assert resp["error"] == "read_only"
    resp = helper.handle(
        {"op": "file_read", "bot": BOT_A, "zone": "current", "path": "../logs/x"}
    )
    assert resp["ok"] is False


def test_dotenv_mode_writes_env_file(helper: Helper) -> None:
    helper.handle({"op": "create_user", "bot": BOT_A})
    helper.handle({"op": "ensure_layout", "bot": BOT_A})
    fixtures = helper.fixtures_dir  # type: ignore[attr-defined]
    launch_payload = {
        "command": ["/usr/bin/python3", str(fixtures / "sleeper.py")],
        "cwd": str(helper.root / "bots" / BOT_A / "current"),
        "env": {"MY_TOKEN": "abc123"},
        "dotenv_mode": True,
    }
    resp = helper.handle(
        {"op": "start_bot", "bot": BOT_A, "launch": launch_payload}
    )
    assert resp["ok"] is True, resp
    identity = resp["result"]["identity"]
    dotenv = helper.root / "bots" / BOT_A / "current" / ".env"
    assert dotenv.read_text(encoding="utf-8") == "MY_TOKEN=abc123\n"
    assert dotenv.stat().st_mode & 0o777 == 0o600
    bot_uid = int(
        subprocess.run(
            ["id", "-u", "bm-itest1"], capture_output=True, text=True, check=True
        ).stdout.strip()
    )
    assert dotenv.stat().st_uid == bot_uid
    helper.handle(
        {"op": "stop_bot", "bot": BOT_A, "identity": identity, "grace_seconds": 2}
    )


def test_systemd_creds_injection_via_helper(helper: Helper) -> None:
    helper.handle({"op": "ensure_layout", "bot": BOT_A})
    from botmgr.envstore import SecretsError, SecretsService
    from botmgr.store import StateStore

    helper.handle({"op": "create_user", "bot": BOT_A})
    store = StateStore(helper.root / "botmgr.db")
    store.register_bot(
        BOT_A,
        LaunchConfig(
            ("python3", "x"), str(helper.root / "bots" / BOT_A / "current"), {}
        ),
    )
    service = SecretsService(helper.root, store)
    try:
        service.set_env(BOT_A, {"MY_TOKEN": "cred-secret-1"}, "systemd-creds")
    except SecretsError as exc:  # host key unavailable in some environments
        pytest.skip(f"systemd-creds unavailable: {exc}")
    fixtures = helper.fixtures_dir  # type: ignore[attr-defined]
    launch_payload = {
        "command": ["/usr/bin/python3", str(fixtures / "envdump.py")],
        "cwd": str(helper.root / "bots" / BOT_A / "current"),
        "env": {},
        "use_credential": True,
    }
    resp = helper.handle(
        {"op": "start_bot", "bot": BOT_A, "launch": launch_payload}
    )
    assert resp["ok"] is True, resp
    identity = resp["result"]["identity"]
    dump = helper.root / "bots" / BOT_A / "current" / "envdump.txt"
    assert wait_until(lambda: dump.exists())
    assert dump.read_text(encoding="utf-8") == "cred-secret-1"
    helper.handle(
        {"op": "stop_bot", "bot": BOT_A, "identity": identity, "grace_seconds": 2}
    )


def _systemd_available() -> bool:
    if os.geteuid() != 0:
        return False
    proc = subprocess.run(
        ["systemctl", "is-system-running"],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout.strip() in ("running", "degraded")


@pytest.mark.skipif(not _systemd_available(), reason="systemd is not running")
def test_bot_via_systemd_unit_with_credential(helper: Helper) -> None:
    """The LoadCredentialEncrypted path end to end: PID 1 decrypts, the
    manager and the helper never see the plaintext (PLAN 3.3)."""
    from botmgr import systemd_units
    from botmgr.envstore import SecretsService
    from botmgr.store import StateStore

    bot = BOT_A
    unit_name = systemd_units.bot_unit_name(bot)
    unit_path = Path("/etc/systemd/system") / unit_name
    helper.handle({"op": "create_user", "bot": bot})
    helper.handle({"op": "ensure_layout", "bot": bot})
    store = StateStore(helper.root / "botmgr.db")
    store.register_bot(
        bot,
        LaunchConfig(
            ("python3", "x"), str(helper.root / "bots" / bot / "current"), {}
        ),
    )
    SecretsService(helper.root, store).set_env(
        bot, {"MY_TOKEN": "unit-secret-7"}, "systemd-creds"
    )
    unit_path.write_text(
        systemd_units.render_bot_unit(
            bot,
            helper.root,
            helper.package_dir,  # type: ignore[attr-defined]
            use_credential=True,
        ),
        encoding="utf-8",
    )
    try:
        verify = subprocess.run(
            ["systemd-analyze", "verify", str(unit_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert verify.returncode == 0, verify.stderr
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        fixtures = helper.fixtures_dir  # type: ignore[attr-defined]
        launch_payload = {
            "command": ["/usr/bin/python3", str(fixtures / "envdump.py")],
            "cwd": str(helper.root / "bots" / bot / "current"),
            "env": {},
            "via_unit": True,
        }
        resp = helper.handle(
            {"op": "start_bot", "bot": bot, "launch": launch_payload}
        )
        assert resp["ok"] is True, resp
        identity = resp["result"]["identity"]
        dump = helper.root / "bots" / bot / "current" / "envdump.txt"
        assert wait_until(lambda: dump.exists())
        assert dump.read_text(encoding="utf-8") == "unit-secret-7"
        # launch.json carries no secret values.
        launch_json = (helper.root / "bots" / bot / "launch.json").read_text()
        assert "unit-secret-7" not in launch_json
        # The console stream still attaches to the unit's tmux server.
        from botmgr.helper import HelperClient, direct_transport

        stream_client = HelperClient(
            direct_transport(helper.root, helper.package_dir)  # type: ignore[attr-defined]
        )
        stream = stream_client.open_console_stream(bot, 80, 24)
        assert stream is not None
        try:
            frame = stream.frames.get(timeout=15)
            assert frame.get("type") == "data"
        finally:
            stream.close()
        resp = helper.handle(
            {
                "op": "stop_bot",
                "bot": bot,
                "identity": identity,
                "grace_seconds": 2,
            }
        )
        assert resp["ok"] is True

        def inactive() -> bool:
            proc = subprocess.run(
                ["systemctl", "is-active", unit_name],
                capture_output=True,
                text=True,
                check=False,
            )
            return proc.stdout.strip() in ("inactive", "failed")

        assert wait_until(inactive)
    finally:
        subprocess.run(
            ["systemctl", "stop", unit_name], capture_output=True, check=False
        )
        unit_path.unlink(missing_ok=True)
        subprocess.run(["systemctl", "daemon-reload"], check=False)


def test_watchdog_reports_eater_over_rss_budget(helper: Helper) -> None:
    from botmgr.console import CaptureController
    from botmgr.helper import HelperClient, direct_transport
    from botmgr.helper_backend import HelperBackend
    from botmgr.launcher import LaunchConfig
    from botmgr.supervisor import Supervisor
    from botmgr.watchdog import Watchdog

    helper.handle({"op": "create_user", "bot": BOT_A})
    fixtures = helper.fixtures_dir  # type: ignore[attr-defined]
    client = HelperClient(direct_transport(helper.root, helper.package_dir))  # type: ignore[attr-defined]
    supervisor = Supervisor(HelperBackend(client))
    supervisor.register(
        BOT_A,
        LaunchConfig(
            ("/usr/bin/python3", str(fixtures / "eater.py"), "64"),
            str(helper.root / "bots" / BOT_A / "current"),
            {},
        ),
    )
    supervisor.start(BOT_A)
    watchdog = Watchdog(
        supervisor,
        client,
        CaptureController(client),
        helper.root,
        rss_limit_bytes=10 * 1024 * 1024,
    )
    try:
        assert wait_until(
            lambda: any("RSS" in e for e in watchdog.step()), timeout=20
        )
    finally:
        supervisor.stop(BOT_A)


def test_panel_written_files_belong_to_the_manager(helper: Helper) -> None:
    import pwd

    helper.handle({"op": "create_user", "bot": BOT_A})
    helper.handle({"op": "ensure_layout", "bot": BOT_A})
    bot_gid = pwd.getpwnam(f"bm-{BOT_A}").pw_gid
    resp = helper.handle(
        {"op": "file_write", "bot": BOT_A, "zone": "current",
         "path": "owned.txt", "content": "x"}
    )
    assert resp["ok"] is True, resp
    written = helper.root / "bots" / BOT_A / "current" / "owned.txt"
    # current/ is the manager's tree shared with the bot's group: a
    # panel-written file belongs to the manager (the data root's
    # owner; root in this VM) with the bot's group, so the bot reads
    # and writes it through the group.
    assert written.stat().st_uid == helper.root.stat().st_uid
    assert written.stat().st_gid == bot_gid
    assert written.stat().st_mode & 0o777 == 0o660
    resp = helper.handle(
        {"op": "file_mkdir", "bot": BOT_A, "zone": "current", "path": "subdir"}
    )
    assert resp["ok"] is True, resp
    made = helper.root / "bots" / BOT_A / "current" / "subdir"
    assert made.stat().st_uid == helper.root.stat().st_uid
    assert made.stat().st_gid == bot_gid
    assert made.stat().st_mode & 0o777 == 0o770



def test_current_zone_writes_belong_to_the_manager(
    helper: Helper, tmp_path: Path
) -> None:
    import pwd as pwd_module

    from botmgr.helperd import SystemExecutor

    # A data root owned by a non-root "manager" uid, so ownership of
    # helper-written files is observable (as root everything would
    # trivially match).
    root = tmp_path / "owned-root"
    root.mkdir()
    os.chown(root, 65534, 65534)
    h = Helper(
        root=root,
        executor=SystemExecutor(root, package_dir=helper.package_dir),  # type: ignore[attr-defined]
    )
    try:
        assert h.handle({"op": "create_user", "bot": BOT_A})["ok"] is True
        assert h.handle({"op": "ensure_layout", "bot": BOT_A})["ok"] is True
        bot_entry = pwd_module.getpwnam("bm-itest1")
        current = root / "bots" / BOT_A / "current"
        assert os.stat(current).st_uid == 65534
        assert os.stat(current).st_gid == bot_entry.pw_gid
        # A new file in current/ belongs to the manager with the bot's
        # group: the deploy pipeline reads the whole tree back, and
        # the bot works in it through the group.
        resp = h.handle(
            {
                "op": "file_write",
                "bot": BOT_A,
                "zone": "current",
                "path": "extra.py",
                "content": "X = 1\n",
            }
        )
        assert resp["ok"] is True, resp
        written = os.stat(current / "extra.py")
        assert written.st_uid == 65534
        assert written.st_gid == bot_entry.pw_gid
        # The retired zones are refused.
        for zone in ("data", "edit"):
            resp = h.handle(
                {
                    "op": "file_write",
                    "bot": BOT_A,
                    "zone": zone,
                    "path": "x.txt",
                    "content": "x",
                }
            )
            assert resp["ok"] is False, zone
    finally:
        h.handle({"op": "delete_bot_files", "bot": BOT_A})
        h.handle({"op": "delete_user", "bot": BOT_A})



def test_delete_removes_tree_and_user_despite_a_live_process(
    helper: Helper,
) -> None:
    """Regression: deleting a bot whose process is still alive (it
    escaped the supervisor's stop, or the stop never landed) used to
    fail at userdel — after the registration was already gone — and
    leave the whole tree for the next bot reusing the name."""
    h = helper
    h.handle({"op": "create_user", "bot": BOT_A})
    identity = start(h, BOT_A, "sleeper.py")
    pid = int(identity["pid"])
    assert pid_alive(pid)
    # No stop: delete with the bot process (and its tmux server) live.
    resp = h.handle({"op": "delete_bot_files", "bot": BOT_A})
    assert resp["ok"] is True, resp
    resp = h.handle({"op": "delete_user", "bot": BOT_A})
    assert resp["ok"] is True, resp
    assert not (h.root / "bots" / BOT_A).exists()
    assert wait_until(lambda: not pid_alive(pid))
    gone = subprocess.run(
        ["id", "-u", "bm-itest1"], capture_output=True, text=True, check=False
    )
    assert gone.returncode != 0


def test_store_credential_encrypts_via_helper(helper: Helper) -> None:
    """The manager cannot encrypt with the host key itself (systemd
    requires interactive authentication from unprivileged callers);
    the helper does it as root, and the result decrypts with the
    matching credential name."""
    h = helper
    h.handle({"op": "create_user", "bot": BOT_A})
    resp = h.handle(
        {"op": "store_credential", "bot": BOT_A, "text": "MY_TOKEN=cred-xyz\n"}
    )
    if resp["ok"] is not True and "systemd-creds" in str(resp.get("message")):
        pytest.skip(f"systemd-creds unavailable: {resp.get('message')}")
    assert resp["ok"] is True, resp
    cred = h.root / "secrets" / f"{BOT_A}.cred"
    assert cred.exists()
    assert cred.stat().st_mode & 0o777 == 0o600
    out = subprocess.run(
        [
            "systemd-creds",
            "decrypt",
            f"--name=botmgr-{BOT_A}",
            str(cred),
            "-",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 0, out.stderr
    assert out.stdout == "MY_TOKEN=cred-xyz\n"
    h.handle({"op": "delete_bot_files", "bot": BOT_A})
    h.handle({"op": "delete_user", "bot": BOT_A})


