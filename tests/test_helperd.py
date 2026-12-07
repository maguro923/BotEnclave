from pathlib import Path

import pytest

from botmgr.helperd import Helper
from botmgr.procident import ProcessIdentity

IDENT = ProcessIdentity(pid=4242, start_time=99, boot_id="boot-1")
IDENT_JSON = {"pid": 4242, "start_time": 99, "boot_id": "boot-1"}


class FakeExecutor:
    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[object, ...]]] = []

    def create_user(self, bot: str) -> None:
        self.calls.append(("create_user", (bot,)))

    def delete_user(self, bot: str) -> None:
        self.calls.append(("delete_user", (bot,)))

    def delete_bot_files(self, bot: str) -> None:
        self.calls.append(("delete_bot_files", (bot,)))

    def store_credential(self, bot: str, text: str) -> None:
        self.calls.append(("store_credential", (bot, text)))

    def rotate_tls(self) -> str:
        self.calls.append(("rotate_tls", ()))
        return "fp:123"

    def set_system_time(self, epoch: float) -> None:
        self.calls.append(("set_system_time", (epoch,)))

    def remove_credential_key(self, bot: str, key: str) -> list[str]:
        self.calls.append(("remove_credential_key", (bot, key)))
        return ["OTHER"]

    def start_bot(self, bot: str, launch: dict[str, object]) -> ProcessIdentity:
        self.calls.append(("start_bot", (bot, launch)))
        return IDENT

    def stop_bot(self, bot: str, identity: ProcessIdentity, grace: float) -> int:
        self.calls.append(("stop_bot", (bot, identity, grace)))
        return -15

    def bot_status(
        self, bot: str, identity: ProcessIdentity
    ) -> tuple[bool, int | None]:
        self.calls.append(("bot_status", (bot, identity)))
        return True, None

    def set_capture(self, bot: str, enabled: bool) -> None:
        self.calls.append(("set_capture", (bot, enabled)))

    def capture_state(self, bot: str) -> bool:
        self.calls.append(("capture_state", (bot,)))
        return True

    def ensure_shell(self, bot: str) -> None:
        self.calls.append(("ensure_shell", (bot,)))

    def shell_run(
        self, bot: str, rel: str, args: str = "", preview: bool = False
    ) -> str:
        self.calls.append(("shell_run", (bot, rel, args, preview)))
        return f"bash {rel}"

    def console_clear_history(self, bot: str) -> None:
        self.calls.append(("console_clear_history", (bot,)))

    def ensure_layout(self, bot: str) -> None:
        self.calls.append(("ensure_layout", (bot,)))

    def publish_current(self, bot: str, build_id: str) -> None:
        self.calls.append(("publish_current", (bot, build_id)))

    def swap_current(self, bot: str, build_id: str) -> None:
        self.calls.append(("swap_current", (bot, build_id)))

    def archive_current(
        self, bot: str, release_id: str, packages: str, meta: str
    ) -> None:
        self.calls.append(("archive_current", (bot, release_id, packages, meta)))

    def disk_usage(self, bot: str) -> int:
        self.calls.append(("disk_usage", (bot,)))
        return 12345

    def store_deploy_log(self, bot: str, release_id: str) -> None:
        self.calls.append(("store_deploy_log", (bot, release_id)))

    def remove_deploy_log(self, bot: str, release_id: str) -> None:
        self.calls.append(("remove_deploy_log", (bot, release_id)))

    def tree_fingerprint(self, bot: str, target: str) -> str | None:
        self.calls.append(("tree_fingerprint", (bot, target)))
        return "fp-deadbeef"

    def build_pip(
        self, bot: str, build_id: str, source: str, packages: str, specs: list[str]
    ) -> None:
        self.calls.append(("build_pip", (bot, build_id, source, packages, specs)))

    def venv_pip(
        self, bot: str, action: str, specs: list[str]
    ) -> dict[str, object]:
        self.calls.append(("venv_pip", (bot, action, specs)))
        return {"returncode": 0, "output": "done"}

    def remove_build(self, bot: str, build_id: str) -> None:
        self.calls.append(("remove_build", (bot, build_id)))

    def install_tree(self, bot: str, source: str) -> dict[str, object]:
        self.calls.append(("install_tree", (bot, source)))
        return {"files": 2, "bytes": 42}

    def file_list(self, bot: str, zone: str, rel: str) -> list[dict[str, object]]:
        self.calls.append(("file_list", (bot, zone, rel)))
        return [{"name": "a.txt", "kind": "file", "size": 3}]

    def file_read(self, bot: str, zone: str, rel: str) -> dict[str, object]:
        self.calls.append(("file_read", (bot, zone, rel)))
        return {"kind": "text", "content": "abc", "size": 3}

    def file_write(self, bot: str, zone: str, rel: str, content: str) -> None:
        self.calls.append(("file_write", (bot, zone, rel, content)))

    def file_mkdir(self, bot: str, zone: str, rel: str) -> None:
        self.calls.append(("file_mkdir", (bot, zone, rel)))

    def file_delete(self, bot: str, zone: str, rel: str) -> None:
        self.calls.append(("file_delete", (bot, zone, rel)))

    def file_rename(self, bot: str, zone: str, src: str, dst: str) -> None:
        self.calls.append(("file_rename", (bot, zone, src, dst)))


@pytest.fixture()
def helper(tmp_path: Path) -> tuple[Helper, FakeExecutor]:
    executor = FakeExecutor()
    return Helper(root=tmp_path, executor=executor), executor


def launch_inside(tmp_path: Path) -> dict[str, object]:
    return {
        "command": ["python3", "bot.py"],
        "cwd": str(tmp_path / "bots" / "alpha" / "current"),
        "env_text": "TOKEN=x\n",
    }


def test_create_user_happy_path(
    helper: tuple[Helper, FakeExecutor],
) -> None:
    h, ex = helper
    resp = h.handle({"op": "create_user", "bot": "alpha"})
    assert resp == {"ok": True, "result": {"user": "bm-alpha"}}
    assert ex.calls == [("create_user", ("alpha",))]


def test_unknown_op_rejected(helper: tuple[Helper, FakeExecutor]) -> None:
    h, ex = helper
    resp = h.handle({"op": "nuke_everything", "bot": "alpha"})
    assert resp["ok"] is False
    assert resp["error"] == "bad_request"
    assert ex.calls == []


def test_non_object_request_rejected(helper: tuple[Helper, FakeExecutor]) -> None:
    h, _ex = helper
    assert h.handle(["create_user"])["ok"] is False
    assert h.handle("create_user")["ok"] is False


@pytest.mark.parametrize(
    "bad_name",
    ["", "../etc", "a/b", "UPPER", "-lead", ".dot", "has space", "x" * 40, "a.b"],
)
def test_bad_bot_names_rejected(
    helper: tuple[Helper, FakeExecutor], bad_name: str
) -> None:
    h, ex = helper
    resp = h.handle({"op": "create_user", "bot": bad_name})
    assert resp["ok"] is False
    assert ex.calls == []


def test_unknown_field_rejected(helper: tuple[Helper, FakeExecutor]) -> None:
    h, ex = helper
    resp = h.handle({"op": "create_user", "bot": "alpha", "shell": "/bin/sh"})
    assert resp["ok"] is False
    assert ex.calls == []


def test_start_bot_happy_path(
    helper: tuple[Helper, FakeExecutor], tmp_path: Path
) -> None:
    h, ex = helper
    resp = h.handle(
        {"op": "start_bot", "bot": "alpha", "launch": launch_inside(tmp_path)}
    )
    assert resp["ok"] is True
    assert resp["result"] == {"identity": IDENT_JSON}
    assert ex.calls[0][0] == "start_bot"


def test_start_bot_cwd_outside_tree_rejected(
    helper: tuple[Helper, FakeExecutor], tmp_path: Path
) -> None:
    h, ex = helper
    launch = launch_inside(tmp_path)
    launch["cwd"] = "/etc"
    resp = h.handle({"op": "start_bot", "bot": "alpha", "launch": launch})
    assert resp["ok"] is False
    assert ex.calls == []


def test_start_bot_cwd_in_other_bots_tree_rejected(
    helper: tuple[Helper, FakeExecutor], tmp_path: Path
) -> None:
    h, ex = helper
    launch = launch_inside(tmp_path)
    launch["cwd"] = str(tmp_path / "bots" / "beta" / "data")
    resp = h.handle({"op": "start_bot", "bot": "alpha", "launch": launch})
    assert resp["ok"] is False
    assert ex.calls == []


def test_start_bot_empty_command_rejected(
    helper: tuple[Helper, FakeExecutor], tmp_path: Path
) -> None:
    h, ex = helper
    launch = launch_inside(tmp_path)
    launch["command"] = []
    resp = h.handle({"op": "start_bot", "bot": "alpha", "launch": launch})
    assert resp["ok"] is False
    assert ex.calls == []


@pytest.mark.parametrize(
    "bad_identity",
    [
        {"pid": 0, "start_time": 1, "boot_id": "b"},
        {"pid": 99_999_999, "start_time": 1, "boot_id": "b"},
        {"pid": 1, "start_time": 0, "boot_id": "b"},
        {"pid": 1, "start_time": 1, "boot_id": ""},
        {"pid": 1, "start_time": 1, "boot_id": "b" * 100},
        {"pid": "1", "start_time": 1, "boot_id": "b"},
        "not-an-object",
    ],
)
def test_stop_bot_bad_identity_rejected(
    helper: tuple[Helper, FakeExecutor], bad_identity: object
) -> None:
    h, ex = helper
    resp = h.handle({"op": "stop_bot", "bot": "alpha", "identity": bad_identity})
    assert resp["ok"] is False
    assert ex.calls == []


def test_stop_bot_grace_out_of_range_rejected(
    helper: tuple[Helper, FakeExecutor],
) -> None:
    h, ex = helper
    resp = h.handle(
        {
            "op": "stop_bot",
            "bot": "alpha",
            "identity": IDENT_JSON,
            "grace_seconds": 3600,
        }
    )
    assert resp["ok"] is False
    assert ex.calls == []


def test_stop_bot_happy_path(helper: tuple[Helper, FakeExecutor]) -> None:
    h, ex = helper
    resp = h.handle({"op": "stop_bot", "bot": "alpha", "identity": IDENT_JSON})
    assert resp == {"ok": True, "result": {"exit_code": -15}}
    assert ex.calls == [("stop_bot", ("alpha", IDENT, 10.0))]


def test_bot_status_happy_path(helper: tuple[Helper, FakeExecutor]) -> None:
    h, _ex = helper
    resp = h.handle({"op": "bot_status", "bot": "alpha", "identity": IDENT_JSON})
    assert resp == {"ok": True, "result": {"alive": True, "exit_code": None}}


def test_set_capture_requires_boolean(helper: tuple[Helper, FakeExecutor]) -> None:
    h, ex = helper
    resp = h.handle({"op": "set_capture", "bot": "alpha", "enabled": "yes"})
    assert resp["ok"] is False
    assert ex.calls == []
    resp = h.handle({"op": "set_capture", "bot": "alpha", "enabled": False})
    assert resp == {"ok": True, "result": {"enabled": False}}
    assert ex.calls == [("set_capture", ("alpha", False))]


def test_ensure_layout_dispatch(
    helper: tuple[Helper, FakeExecutor],
) -> None:
    h, fake = helper
    resp = h.handle({"op": "ensure_layout", "bot": "sleeper"})
    assert resp["ok"] is True
    assert ("ensure_layout", ("sleeper",)) in fake.calls


def test_file_ops_dispatch_and_validation(
    helper: tuple[Helper, FakeExecutor],
) -> None:
    h, fake = helper
    resp = h.handle(
        {"op": "file_list", "bot": "sleeper", "zone": "current", "path": ""}
    )
    assert resp["ok"] is True
    assert resp["result"]["entries"][0]["name"] == "a.txt"
    resp = h.handle(
        {"op": "file_write", "bot": "sleeper", "zone": "current",
         "path": "a.txt", "content": "hello"}
    )
    assert resp["ok"] is True
    assert ("file_write", ("sleeper", "current", "a.txt", "hello")) in fake.calls
    # Bad zone and unknown fields are refused before the executor runs.
    resp = h.handle(
        {"op": "file_list", "bot": "sleeper", "zone": "venvs", "path": ""}
    )
    assert resp["ok"] is False
    resp = h.handle(
        {"op": "file_list", "bot": "sleeper", "zone": "current", "path": "",
         "extra": 1}
    )
    assert resp["ok"] is False
    resp = h.handle(
        {"op": "file_rename", "bot": "sleeper", "zone": "current",
         "path": "a.txt", "to": "b.txt"}
    )
    assert resp["ok"] is True
    assert ("file_rename", ("sleeper", "current", "a.txt", "b.txt")) in fake.calls


def test_still_ours_filters_recycled_and_dead_pids() -> None:
    import subprocess as sp

    from botmgr import procident
    from botmgr.helperd import _still_ours

    proc = sp.Popen(["sleep", "30"])
    try:
        start = procident.start_time_of(proc.pid)
        assert start is not None
        assert _still_ours({proc.pid: start}) == {proc.pid}
        assert _still_ours({proc.pid: start + 1}) == set()  # recycled PID
        assert _still_ours({proc.pid + 100_000: 1}) == set()  # dead PID
    finally:
        proc.kill()
        proc.wait()


def test_start_bot_fifo_removed_when_new_session_raises(tmp_path: Path) -> None:
    import subprocess as sp

    from botmgr.helperd import SystemExecutor

    data_dir = tmp_path / "bots" / "alpha" / "current"
    data_dir.mkdir(parents=True)
    executor = SystemExecutor(tmp_path)

    def fake_tmux(bot: str, *args: str) -> sp.CompletedProcess[str]:
        if args and args[0] == "new-session":
            raise sp.TimeoutExpired(cmd="tmux", timeout=120)
        return sp.CompletedProcess(args=["tmux"], returncode=0, stdout="", stderr="")

    executor._tmux = fake_tmux  # type: ignore[method-assign]
    with pytest.raises(sp.TimeoutExpired):
        executor.start_bot("alpha", {"command": ["python3", "bot.py"], "env": {}})
    assert list(data_dir.glob(".launch-*.fifo")) == []


def test_delete_bot_files_dispatch(
    helper: tuple[Helper, FakeExecutor],
) -> None:
    h, ex = helper
    resp = h.handle({"op": "delete_bot_files", "bot": "alpha"})
    assert resp["ok"] is True, resp
    assert ("delete_bot_files", ("alpha",)) in ex.calls


def test_system_executor_delete_bot_files(tmp_path: Path) -> None:
    from botmgr.helperd import SystemExecutor

    executor = SystemExecutor(tmp_path)
    bot_dir = tmp_path / "bots" / "alpha"
    (bot_dir / "current").mkdir(parents=True)
    (bot_dir / "current" / "state.json").write_text("{}", encoding="utf-8")
    executor.delete_bot_files("alpha")
    assert not bot_dir.exists()
    executor.delete_bot_files("alpha")  # already gone: no-op, no error


def test_system_executor_delete_bot_files_refuses_symlink(tmp_path: Path) -> None:
    from botmgr.helperd import SystemExecutor

    executor = SystemExecutor(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep", encoding="utf-8")
    bots = tmp_path / "bots"
    bots.mkdir()
    (bots / "alpha").symlink_to(outside, target_is_directory=True)
    with pytest.raises(RuntimeError):
        executor.delete_bot_files("alpha")
    assert (outside / "keep.txt").exists()


def test_publish_and_swap_current_dispatch(
    helper: tuple[Helper, FakeExecutor],
) -> None:
    h, ex = helper
    resp = h.handle(
        {"op": "publish_current", "bot": "alpha", "build_id": "20261127T010203-ab12"}
    )
    assert resp["ok"] is True, resp
    assert ("publish_current", ("alpha", "20261127T010203-ab12")) in ex.calls
    resp = h.handle(
        {"op": "swap_current", "bot": "alpha", "build_id": "20261127T010203-ab12"}
    )
    assert resp["ok"] is True, resp
    assert ("swap_current", ("alpha", "20261127T010203-ab12")) in ex.calls
    for op in ("publish_current", "swap_current"):
        bad = h.handle({"op": op, "bot": "alpha", "build_id": "../escape"})
        assert bad["ok"] is False, op
    # The retired ops are unknown now.
    for op in ("publish_release", "point_current", "edit_begin", "edit_discard"):
        resp = h.handle({"op": op, "bot": "alpha"})
        assert resp["ok"] is False, op


def test_archive_current_dispatch(
    helper: tuple[Helper, FakeExecutor],
) -> None:
    h, ex = helper
    resp = h.handle(
        {
            "op": "archive_current",
            "bot": "alpha",
            "release_id": "20261127T010203-ab12",
            "packages": "requests==2.32\n",
            "meta": "{}",
        }
    )
    assert resp["ok"] is True, resp
    assert (
        "archive_current",
        ("alpha", "20261127T010203-ab12", "requests==2.32\n", "{}"),
    ) in ex.calls
    bad = h.handle(
        {
            "op": "archive_current",
            "bot": "alpha",
            "release_id": "../escape",
            "packages": "",
            "meta": "{}",
        }
    )
    assert bad["ok"] is False
    oversized = h.handle(
        {
            "op": "archive_current",
            "bot": "alpha",
            "release_id": "20261127T010203-ab12",
            "packages": "x" * 300_000,
            "meta": "{}",
        }
    )
    assert oversized["ok"] is False


def test_deploy_log_and_fingerprint_dispatch(
    helper: tuple[Helper, FakeExecutor],
) -> None:
    h, ex = helper
    rid = "20261127T010203-ab12"
    resp = h.handle({"op": "store_deploy_log", "bot": "alpha", "release_id": rid})
    assert resp["ok"] is True, resp
    assert ("store_deploy_log", ("alpha", rid)) in ex.calls
    resp = h.handle({"op": "remove_deploy_log", "bot": "alpha", "release_id": rid})
    assert resp["ok"] is True, resp
    assert ("remove_deploy_log", ("alpha", rid)) in ex.calls
    resp = h.handle({"op": "tree_fingerprint", "bot": "alpha", "target": "current"})
    assert resp == {"ok": True, "result": {"fingerprint": "fp-deadbeef"}}
    resp = h.handle({"op": "tree_fingerprint", "bot": "alpha", "target": rid})
    assert resp["ok"] is True, resp
    for op, req in (
        ("store_deploy_log", {"release_id": "../escape"}),
        ("remove_deploy_log", {"release_id": "../escape"}),
        ("tree_fingerprint", {"target": "../escape"}),
    ):
        bad = h.handle({"op": op, "bot": "alpha", **req})
        assert bad["ok"] is False, op


def test_pip_ops_dispatch(helper: tuple[Helper, FakeExecutor]) -> None:
    h, ex = helper
    rid = "20261127T010203-ab12"
    resp = h.handle(
        {
            "op": "build_pip",
            "bot": "alpha",
            "build_id": rid,
            "source": "requirements",
            "packages": "",
            "specs": ["requests>=2"],
        }
    )
    assert resp == {"ok": True, "result": {"built": rid}}
    assert (
        "build_pip",
        ("alpha", rid, "requirements", "", ["requests>=2"]),
    ) in ex.calls
    resp = h.handle(
        {"op": "venv_pip", "bot": "alpha", "action": "install", "specs": ["numpy"]}
    )
    assert resp == {"ok": True, "result": {"returncode": 0, "output": "done"}}
    assert ("venv_pip", ("alpha", "install", ["numpy"])) in ex.calls
    resp = h.handle({"op": "remove_build", "bot": "alpha", "build_id": rid})
    assert resp == {"ok": True, "result": {"removed": rid}}
    assert ("remove_build", ("alpha", rid)) in ex.calls


def test_pip_ops_reject_bad_requests(helper: tuple[Helper, FakeExecutor]) -> None:
    h, _ex = helper
    rid = "20261127T010203-ab12"
    bad_requests: list[dict[str, object]] = [
        # Unknown build source.
        {"op": "build_pip", "bot": "alpha", "build_id": rid, "source": "ftp"},
        # A spec carrying a pip option is refused by validation.
        {
            "op": "build_pip",
            "bot": "alpha",
            "build_id": rid,
            "source": "none",
            "specs": ["--index-url", "https://evil.example"],
        },
        # A direct-URL spec is refused.
        {
            "op": "venv_pip",
            "bot": "alpha",
            "action": "install",
            "specs": ["https://example.com/pkg.tar.gz"],
        },
        # Unknown pip action.
        {"op": "venv_pip", "bot": "alpha", "action": "download", "specs": []},
        # Specs make no sense for list/freeze.
        {"op": "venv_pip", "bot": "alpha", "action": "list", "specs": ["numpy"]},
        # Traversal in the build id.
        {"op": "remove_build", "bot": "alpha", "build_id": "../escape"},
        # Unknown fields are refused.
        {
            "op": "venv_pip",
            "bot": "alpha",
            "action": "freeze",
            "specs": [],
            "shell": "id",
        },
    ]
    for req in bad_requests:
        resp = h.handle(req)
        assert resp["ok"] is False, req


def test_bot_run_env_is_minimal(monkeypatch: pytest.MonkeyPatch) -> None:
    """The environment for bot-user children is built from scratch:
    the manager's PYTHONPATH must not leak into a pip run (pip would
    treat the manager's packages as installed in the bot's venv)."""
    import os
    import pwd

    from botmgr import helperd

    monkeypatch.setenv("PYTHONPATH", "/manager/site-packages")
    monkeypatch.setenv("PYTHONHOME", "/manager")
    entry = pwd.getpwuid(os.getuid())
    env = helperd._bot_run_env(entry)
    assert "PYTHONPATH" not in env
    assert "PYTHONHOME" not in env
    assert env["HOME"] == entry.pw_dir


def test_run_as_user_capture_keeps_stderr_out_of_stdout() -> None:
    """Callers parse the captured stdout (pip list JSON, pip freeze
    lines), so stderr — pip's cache warning is the live example —
    must not pollute it on success; on failure it is appended so
    the error stays visible."""
    import os
    import pwd
    import sys

    from botmgr import helperd

    entry = pwd.getpwuid(os.getuid())
    rc, out = helperd._run_as_user_capture(
        [
            sys.executable,
            "-c",
            "import sys; print('clean'); print('noisy', file=sys.stderr)",
        ],
        entry,
        timeout=30,
    )
    assert rc == 0
    assert out == "clean\n"
    rc, out = helperd._run_as_user_capture(
        [
            sys.executable,
            "-c",
            "import sys; print('boom', file=sys.stderr); sys.exit(3)",
        ],
        entry,
        timeout=30,
    )
    assert rc == 3
    assert "boom" in out


def test_system_executor_deploy_log_ops(tmp_path: Path) -> None:
    from botmgr.helperd import SystemExecutor

    executor = SystemExecutor(tmp_path)
    bot_dir = tmp_path / "bots" / "alpha"
    (bot_dir / "releases").mkdir(parents=True)
    rid = "20261127T010203-ab12"
    (bot_dir / "releases" / f"{rid}.deploy.log").write_text("log\n", encoding="utf-8")
    executor.store_deploy_log("alpha", rid)
    assert (bot_dir / "logs" / f"{rid}.deploy.log").read_text(encoding="utf-8") == "log\n"
    assert not (bot_dir / "releases" / f"{rid}.deploy.log").exists()
    # Storing again with no source is a no-op, not an error.
    executor.store_deploy_log("alpha", rid)
    executor.remove_deploy_log("alpha", rid)
    assert not (bot_dir / "logs" / f"{rid}.deploy.log").exists()


def test_tree_fingerprint_semantics(tmp_path: Path) -> None:
    from botmgr.helperd import tree_fingerprint

    tree = tmp_path / "tree"
    (tree / "sub").mkdir(parents=True)
    (tree / "bot.py").write_text("print(1)\n", encoding="utf-8")
    (tree / "sub" / "mod.py").write_text("x = 1\n", encoding="utf-8")
    base = tree_fingerprint(tree, archive=False)
    # Excluded names never take part.
    (tree / ".venv").mkdir()
    (tree / ".venv" / "junk.py").write_text("junk", encoding="utf-8")
    (tree / ".env").write_text("SECRET=1", encoding="utf-8")
    (tree / "__pycache__").mkdir()
    (tree / "__pycache__" / "bot.cpython-313.pyc").write_bytes(b"\x00")
    assert tree_fingerprint(tree, archive=False) == base
    # A content change changes the fingerprint.
    (tree / "bot.py").write_text("print(2)\n", encoding="utf-8")
    assert tree_fingerprint(tree, archive=False) != base
    # An archive's bookkeeping files are skipped in archive mode only.
    (tree / "packages.txt").write_text("requests==2.32\n", encoding="utf-8")
    (tree / "release.json").write_text("{}", encoding="utf-8")
    assert tree_fingerprint(tree, archive=True) != tree_fingerprint(tree, archive=False)
    edited = tree_fingerprint(tree, archive=True)
    (tree / "packages.txt").write_text("requests==2.33\n", encoding="utf-8")
    assert tree_fingerprint(tree, archive=True) == edited


def test_validate_release_id() -> None:
    from botmgr.helperd import RequestError, validate_release_id

    assert validate_release_id("20261127T010203-ab12") == "20261127T010203-ab12"
    for bad in ("../etc", "20261127T010203", "x", "", None, 42):
        with pytest.raises(RequestError):
            validate_release_id(bad)


def test_system_executor_swap_current(tmp_path: Path) -> None:
    from botmgr.helperd import SystemExecutor

    build_id = "20261127T010203-ab12"
    bot_dir = tmp_path / "bots" / "alpha"
    current = bot_dir / "current"
    current.mkdir(parents=True)
    (current / "old.py").write_text("old", encoding="utf-8")
    build = bot_dir / "releases" / f".build-{build_id}"
    build.mkdir(parents=True)
    (build / "new.py").write_text("new", encoding="utf-8")
    executor = SystemExecutor(tmp_path)
    executor.swap_current("alpha", build_id)
    assert (current / "new.py").read_text(encoding="utf-8") == "new"
    assert not (current / "old.py").exists()
    assert not build.exists()
    # A missing build is refused and the live tree stays untouched.
    with pytest.raises(RuntimeError):
        executor.swap_current("alpha", "20261127T020304-cd34")
    assert (current / "new.py").exists()


def test_system_executor_swap_never_chmods_through_symlinks(
    tmp_path: Path,
) -> None:
    # Regression: the outgoing tree holds a venv whose interpreter is
    # a symlink to a file outside the tree. Deleting the outgoing tree
    # prepares it with a chmod pass; that pass must not follow the
    # link (on the production host it chmodded the system Python to
    # 0600, breaking every later start).
    from botmgr.helperd import SystemExecutor

    outside = tmp_path / "system-python"
    outside.write_text("binary", encoding="utf-8")
    outside.chmod(0o755)
    build_id = "20261127T010203-ab12"
    bot_dir = tmp_path / "bots" / "alpha"
    venv_bin = bot_dir / "current" / ".venv" / "bin"
    venv_bin.mkdir(parents=True)
    (venv_bin / "python").symlink_to(outside)
    (bot_dir / "current" / "old.py").write_text("old", encoding="utf-8")
    build = bot_dir / "releases" / f".build-{build_id}"
    build.mkdir(parents=True)
    (build / "new.py").write_text("new", encoding="utf-8")
    executor = SystemExecutor(tmp_path)
    executor.swap_current("alpha", build_id)
    assert (bot_dir / "current" / "new.py").exists()
    assert outside.stat().st_mode & 0o777 == 0o755


def test_system_executor_archive_current(tmp_path: Path) -> None:
    from botmgr.helperd import SystemExecutor

    release_id = "20261127T010203-ab12"
    bot_dir = tmp_path / "bots" / "alpha"
    current = bot_dir / "current"
    (current / ".venv" / "bin").mkdir(parents=True)
    (current / "main.py").write_text("print(1)", encoding="utf-8")
    (current / "state.db").write_text("runtime", encoding="utf-8")
    (current / ".env").write_text("TOKEN=plain\n", encoding="utf-8")
    (current / ".venv" / "bin" / "python").write_text("", encoding="utf-8")
    (bot_dir / "releases").mkdir(parents=True)
    executor = SystemExecutor(tmp_path)
    executor.archive_current(
        "alpha", release_id, "requests==2.32\n", '{"entry": "main.py"}'
    )
    archive = bot_dir / "releases" / release_id
    # The archive is a manifest plus bookkeeping; the file contents
    # live in the blob store under their hashes.
    from botmgr import relstore

    manifest = relstore.read_manifest(archive)
    assert manifest is not None
    paths = {str(e["path"]) for e in manifest["entries"]}  # type: ignore[union-attr]
    assert paths == {"main.py", "state.db"}
    import hashlib

    main_digest = hashlib.sha256(b"print(1)").hexdigest()
    state_digest = hashlib.sha256(b"runtime").hexdigest()
    assert (bot_dir / "blobs" / main_digest).read_text(encoding="utf-8") == "print(1)"
    assert (bot_dir / "blobs" / state_digest).read_text(encoding="utf-8") == "runtime"
    assert (archive / "packages.txt").read_text(encoding="utf-8") == (
        "requests==2.32\n"
    )
    assert (archive / "release.json").read_text(encoding="utf-8") == (
        '{"entry": "main.py"}'
    )
    # Plaintext secrets and the environment itself are never archived.
    assert not (archive / ".env").exists()
    assert not (archive / ".venv").exists()
    # The live tree is untouched by archiving.
    assert (current / "main.py").exists()



def test_store_credential_dispatches(helper: tuple[Helper, FakeExecutor]) -> None:
    h, fake = helper
    resp = h.handle({"op": "store_credential", "bot": "alpha", "text": "A=1\n"})
    assert resp["ok"] is True
    assert fake.calls == [("store_credential", ("alpha", "A=1\n"))]
    bad = h.handle({"op": "store_credential", "bot": "alpha", "text": 3})
    assert bad["ok"] is False


def test_remove_credential_key_dispatches(
    helper: tuple[Helper, FakeExecutor],
) -> None:
    h, fake = helper
    resp = h.handle(
        {"op": "remove_credential_key", "bot": "alpha", "key": "DISCORD_TOKEN"}
    )
    assert resp["ok"] is True
    assert resp["result"] == {"keys": ["OTHER"]}
    assert fake.calls == [("remove_credential_key", ("alpha", "DISCORD_TOKEN"))]
    bad = h.handle({"op": "remove_credential_key", "bot": "alpha", "key": 3})
    assert bad["ok"] is False


def test_main_resets_umask_inherited_from_manager(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The manager serves with a private umask (its databases hold
    session tokens) and children inherit it — sudo preserves it too.
    The helper entry point must reset its own mask on startup, or
    anything it creates without an explicit mode (and the processes
    it spawns where no PAM stack intervenes) inherits 0077 and files
    the bots or the manager must read come out owner-only."""
    import io
    import os

    from botmgr import helperd

    monkeypatch.setattr("sys.stdin", io.StringIO("not json"))
    monkeypatch.setenv("BOTENCLAVE_ROOT", "/nonexistent-test-root")
    previous = os.umask(0o077)
    try:
        rc = helperd.main(["helperd"])
        current = os.umask(0o022)
        os.umask(current)
    finally:
        os.umask(previous)
    assert rc == 1  # the malformed request is rejected, as before
    assert '"ok": false' in capsys.readouterr().out
    assert current == 0o022


class _StubProc:
    def __init__(self, returncode: int) -> None:
        self.returncode = returncode


class _StubExecutor:
    def __init__(self, results: list[int]) -> None:
        self._results = list(results)

    def _tmux(self, bot: str, *args: str) -> _StubProc:
        return _StubProc(self._results.pop(0) if self._results else 0)


def test_wait_for_session_until_it_appears() -> None:
    from botmgr.helperd import _wait_for_session

    executor = _StubExecutor([1, 1, 0])
    assert (
        _wait_for_session(executor, "alpha", timeout=5, interval=0.01)  # type: ignore[arg-type]
        is True
    )


def test_wait_for_session_times_out() -> None:
    from botmgr.helperd import _wait_for_session

    executor = _StubExecutor([1] * 100)
    assert (
        _wait_for_session(executor, "alpha", timeout=0.05, interval=0.01)  # type: ignore[arg-type]
        is False
    )


def test_install_tree_dispatch(helper: tuple[Helper, FakeExecutor]) -> None:
    h, ex = helper
    resp = h.handle(
        {"op": "install_tree", "bot": "alpha", "source": "/srv/x/tmp/tree-1"}
    )
    assert resp == {"ok": True, "result": {"files": 2, "bytes": 42}}
    assert ex.calls == [("install_tree", ("alpha", "/srv/x/tmp/tree-1"))]
    resp = h.handle({"op": "install_tree", "bot": "alpha"})
    assert resp["ok"] is False


def test_shell_ops_dispatch(helper: tuple[Helper, FakeExecutor]) -> None:
    h, ex = helper
    resp = h.handle({"op": "ensure_shell", "bot": "alpha"})
    assert resp == {"ok": True, "result": {"shell": True}}
    resp = h.handle({"op": "shell_run", "bot": "alpha", "path": "install.sh"})
    assert resp == {"ok": True, "result": {"command": "bash install.sh"}}
    resp = h.handle(
        {
            "op": "shell_run",
            "bot": "alpha",
            "path": "install.sh",
            "args": "--no-install",
            "preview": True,
        }
    )
    assert resp == {"ok": True, "result": {"command": "bash install.sh"}}
    assert ex.calls == [
        ("ensure_shell", ("alpha",)),
        ("shell_run", ("alpha", "install.sh", "", False)),
        ("shell_run", ("alpha", "install.sh", "--no-install", True)),
    ]
    # The snapshot-era console ops no longer exist (the byte stream is
    # the console's only path); they are rejected as unknown ops.
    for op in ("console_send", "console_snapshot", "console_resize"):
        resp = h.handle({"op": op, "bot": "alpha"})
        assert resp["ok"] is False, op


def test_rotate_tls_dispatch(helper: tuple[Helper, FakeExecutor]) -> None:
    h, ex = helper
    resp = h.handle({"op": "rotate_tls"})
    assert resp == {"ok": True, "result": {"fingerprint": "fp:123"}}
    assert ex.calls == [("rotate_tls", ())]
    resp = h.handle({"op": "rotate_tls", "bot": "alpha"})
    assert resp["ok"] is False


def test_system_executor_shell_run_args_and_preview(tmp_path: Path) -> None:
    import subprocess as sp

    from botmgr.helperd import SystemExecutor

    executor = SystemExecutor(tmp_path)
    data = tmp_path / "bots" / "alpha" / "current"
    data.mkdir(parents=True)
    (data / "install.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    calls: list[tuple[str, ...]] = []

    def fake_tmux(bot: str, *args: str) -> sp.CompletedProcess[str]:
        calls.append(args)
        return sp.CompletedProcess(args=["tmux"], returncode=0, stdout="", stderr="")

    executor._tmux = fake_tmux  # type: ignore[method-assign]
    # Preview composes the line (arguments quoted as single tokens)
    # and types nothing.
    line = executor.shell_run(
        "alpha", "install.sh", "--no-install 'a b'", preview=True
    )
    assert line == "bash install.sh --no-install 'a b'"
    assert calls == []
    # A real run types the same line into the shell session.
    line = executor.shell_run("alpha", "install.sh", "--no-install")
    assert line == "bash install.sh --no-install"
    sent = [c for c in calls if "send-keys" in c]
    assert any("bash install.sh --no-install" in part for c in sent for part in c)


def test_set_system_time_dispatch_and_validation(
    helper: tuple[Helper, FakeExecutor],
) -> None:
    helper, fake = helper
    ok = helper.handle({"op": "set_system_time", "epoch": 1799999999.0})
    assert ok["ok"] is True
    assert fake.calls[-1] == ("set_system_time", (1799999999.0,))

    too_old = helper.handle({"op": "set_system_time", "epoch": 1000.0})
    assert too_old["ok"] is False
    not_a_number = helper.handle({"op": "set_system_time", "epoch": "soon"})
    assert not_a_number["ok"] is False
    extra = helper.handle(
        {"op": "set_system_time", "epoch": 1799999999.0, "bot": "x"}
    )
    assert extra["ok"] is False
