"""Deploy pipeline tests (PLAN 2.6): zip end-to-end, GC, rollback,
hostile archives, URL/branch validation, and a git clone over a local
git-daemon (the API-layer validator rejects local paths, so the worker's
clone is exercised through the git:// transport instead).
"""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import time
import zipfile
from pathlib import Path
from typing import Any

import pytest

from botmgr.deploy import (
    DeployError,
    DeployService,
    validate_branch,
    validate_git_url,
)
from botmgr.helper import HelperClient
from botmgr.launcher import LaunchConfig
from botmgr.procident import current_boot_id
from botmgr.store import StateStore
from botmgr.supervisor import Supervisor

BOT_PY = "import time\nprint('hello from bot')\n"


def make_zip(path: Path, files: dict[str, str]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return path


class FakeTransport:
    def __init__(self, root: Path) -> None:
        self.root = root
        self._pid = 20000
        self.published: list[tuple[str, str]] = []

    def __call__(self, request: dict[str, Any]) -> dict[str, Any]:
        op = request["op"]
        bot = request.get("bot")
        if op == "ensure_layout":
            bot_dir = self.root / "bots" / str(bot)
            for sub in ("releases", "sysroot", "current", "blobs"):
                (bot_dir / sub).mkdir(parents=True, exist_ok=True)
            (bot_dir / "logs").mkdir(parents=True, exist_ok=True)
            return {"ok": True, "result": {"ready": True}}
        if op == "publish_current":
            self.published.append((str(bot), str(request["build_id"])))
            return {"ok": True, "result": {"published": request["build_id"]}}
        if op == "swap_current":
            import os
            import shutil

            bot_dir = self.root / "bots" / str(bot)
            build = bot_dir / "releases" / f".build-{request['build_id']}"
            current = bot_dir / "current"
            outgoing = bot_dir / "releases" / ".outgoing-test"
            if current.exists():
                os.replace(current, outgoing)
            os.replace(build, current)
            shutil.rmtree(outgoing, ignore_errors=True)
            return {"ok": True, "result": {"current": request["build_id"]}}
        if op == "archive_current":
            import shutil

            from botmgr import relstore

            bot_dir = self.root / "bots" / str(bot)
            target = bot_dir / "releases" / str(request["release_id"])
            shutil.rmtree(target, ignore_errors=True)
            target.mkdir(parents=True)
            entries, digest, _new = relstore.archive_tree(
                bot_dir / "current", bot_dir / "blobs"
            )
            relstore.write_manifest(target, entries, digest)
            (target / "packages.txt").write_text(
                str(request["packages"]), encoding="utf-8"
            )
            (target / "release.json").write_text(
                str(request["meta"]), encoding="utf-8"
            )
            return {"ok": True, "result": {"archived": request["release_id"]}}
        if op == "store_deploy_log":
            bot_dir = self.root / "bots" / str(bot)
            source = bot_dir / "releases" / f"{request['release_id']}.deploy.log"
            if source.is_file():
                (bot_dir / "logs").mkdir(parents=True, exist_ok=True)
                source.replace(bot_dir / "logs" / source.name)
            return {"ok": True, "result": {"stored": request["release_id"]}}
        if op == "remove_deploy_log":
            path = (
                self.root / "bots" / str(bot) / "logs"
                / f"{request['release_id']}.deploy.log"
            )
            path.unlink(missing_ok=True)
            return {"ok": True, "result": {"removed": request["release_id"]}}
        if op == "tree_fingerprint":
            from botmgr import relstore
            from botmgr.helperd import tree_fingerprint as _fp

            target = str(request["target"])
            bot_dir = self.root / "bots" / str(bot)
            if target == "current" or target.startswith(".build-"):
                tree = (
                    bot_dir / "current"
                    if target == "current"
                    else bot_dir / "releases" / target
                )
                fingerprint = _fp(tree, archive=False) if tree.is_dir() else None
            else:
                tree = bot_dir / "releases" / target
                stored = relstore.manifest_tree_hash(tree) if tree.is_dir() else None
                fingerprint = (
                    stored
                    if stored is not None
                    else (_fp(tree, archive=True) if tree.is_dir() else None)
                )
            return {"ok": True, "result": {"fingerprint": fingerprint}}
        if op == "start_bot":
            self._pid += 1
            return {
                "ok": True,
                "result": {
                    "identity": {
                        "pid": self._pid,
                        "start_time": 99,
                        "boot_id": current_boot_id(),
                    }
                },
            }
        if op == "stop_bot":
            return {"ok": True, "result": {"exit_code": 0}}
        if op == "bot_status":
            return {"ok": True, "result": {"alive": True, "exit_code": None}}
        if op == "capture_state":
            return {"ok": True, "result": {"enabled": True}}
        if op == "set_capture":
            return {"ok": True, "result": {}}
        if op == "build_pip":
            err = _fake_build_pip(self.root, request)
            if err is not None:
                return {"ok": False, "error": "build_failed", "message": err}
            return {"ok": True, "result": {"built": request["build_id"]}}
        if op == "venv_pip":
            return {"ok": True, "result": _fake_venv_pip(self.root, request)}
        if op == "remove_build":
            import shutil as _shutil

            _shutil.rmtree(
                self.root
                / "bots"
                / str(bot)
                / "releases"
                / f".build-{request['build_id']}",
                ignore_errors=True,
            )
            return {"ok": True, "result": {"removed": request["build_id"]}}
        return {"ok": False, "error": "bad_op", "message": str(op)}


def _fake_run_pip(python: Path, args: list[str]) -> tuple[int, str]:
    """The fake helper runs pip in-process, as the current user (the
    real helper runs it as the bot's OS user)."""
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


def _fake_build_pip(root: Path, request: dict[str, Any]) -> str | None:
    bot_root = root / "bots" / str(request["bot"])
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
            rc, out = _fake_run_pip(python, args)
            log.write(out)
            if rc != 0:
                shutil.rmtree(build, ignore_errors=True)
                return f"command failed ({rc}): {python}"
    return None


def _fake_venv_pip(root: Path, request: dict[str, Any]) -> dict[str, Any]:
    from botmgr.packages import package_name

    python = (
        root / "bots" / str(request["bot"]) / "current" / ".venv" / "bin" / "python"
    )
    action = str(request["action"])
    if not python.exists():
        if action == "list":
            return {"returncode": 0, "output": "[]"}
        if action == "freeze":
            return {"returncode": 0, "output": ""}
        return {"returncode": 1, "output": "no virtual environment"}
    specs = [str(s) for s in request.get("specs", [])]
    if action == "install":
        args = ["install", *specs]
    elif action == "uninstall":
        args = ["uninstall", "-y", *[package_name(s) for s in specs]]
    elif action == "list":
        args = ["list", "--format=json"]
    else:
        args = ["freeze"]
    rc, out = _fake_run_pip(python, args)
    if action in ("install", "uninstall"):
        out = out[-4000:]
    return {"returncode": rc, "output": out}


@pytest.fixture()
def service(tmp_path: Path) -> tuple[DeployService, StateStore, Supervisor, Path]:
    from botmgr.helper_backend import HelperBackend

    store = StateStore(tmp_path / "botmgr.db")
    client = HelperClient(FakeTransport(tmp_path))
    supervisor = Supervisor(HelperBackend(client), store=store)
    (tmp_path / "bots" / "alpha" / "current").mkdir(parents=True)
    supervisor.register(
        "alpha",
        LaunchConfig(
            ("python3", "bot.py"),
            str(tmp_path / "bots" / "alpha" / "current"),
            {},
        ),
    )
    return DeployService(tmp_path, store, supervisor, client), store, supervisor, tmp_path


def test_zip_deploy_pipeline_and_rollback(
    service: tuple[DeployService, StateStore, Supervisor, Path],
) -> None:
    deploy, store, _supervisor, root = service
    zip1 = make_zip(root / "v1.zip", {"bot.py": BOT_PY})
    result = deploy.deploy_zip("alpha", zip1, "v1.zip")
    bot_dir = root / "bots" / "alpha"
    current = bot_dir / "current"
    assert current.is_dir() and not current.is_symlink()
    assert (current / "bot.py").read_text(encoding="utf-8") == BOT_PY
    active = store.active_release("alpha")
    assert active is not None and active.release_id == result.release_id
    config = store.get_bot("alpha").config  # type: ignore[union-attr]
    assert config.command[0].endswith("current/.venv/bin/python")
    assert config.command[1].endswith("current/bot.py")
    assert (current / ".venv" / "bin" / "python").exists()

    zip2 = make_zip(root / "v2.zip", {"bot.py": BOT_PY + "# v2\n"})
    second = deploy.deploy_zip("alpha", zip2, "v2.zip")
    assert second.release_id != result.release_id
    assert (current / "bot.py").read_text(encoding="utf-8") == BOT_PY + "# v2\n"
    # The outgoing state was archived with its environment freeze:
    # a manifest over the blob store, not a copy of the tree.
    archive = bot_dir / "releases" / result.release_id
    assert (archive / "manifest.json").exists()
    assert (archive / "packages.txt").exists()
    assert (archive / "release.json").exists()
    assert not (archive / "bot.py").exists()
    import hashlib

    digest = hashlib.sha256(BOT_PY.encode()).hexdigest()
    assert (bot_dir / "blobs" / digest).read_text(encoding="utf-8") == BOT_PY

    rolled = deploy.rollback("alpha", result.release_id)
    assert rolled.release_id == result.release_id
    assert store.active_release("alpha").release_id == result.release_id  # type: ignore[union-attr]
    assert (current / "bot.py").read_text(encoding="utf-8") == BOT_PY
    # The consumed archive is gone; the state it replaced was archived
    # in turn, so the rollback can itself be undone.
    assert not archive.exists()
    assert (bot_dir / "releases" / second.release_id / "manifest.json").exists()
    forward = deploy.rollback("alpha", second.release_id)
    assert forward.release_id == second.release_id
    assert (current / "bot.py").read_text(encoding="utf-8") == BOT_PY + "# v2\n"


def test_deploy_log_is_filed_under_logs(
    service: tuple[DeployService, StateStore, Supervisor, Path],
) -> None:
    deploy, _store, _supervisor, root = service
    zip1 = make_zip(root / "v1.zip", {"bot.py": BOT_PY})
    result = deploy.deploy_zip("alpha", zip1, "v1.zip")
    bot_dir = root / "bots" / "alpha"
    log = bot_dir / "logs" / f"{result.release_id}.deploy.log"
    assert log.is_file()
    assert not (bot_dir / "releases" / f"{result.release_id}.deploy.log").exists()
    assert "entry: bot.py" in deploy.deploy_log("alpha", result.release_id)
    # A log left in the legacy location is still readable.
    legacy = bot_dir / "releases" / "legacy.deploy.log"
    legacy.write_text("old log\n", encoding="utf-8")
    assert deploy.deploy_log("alpha", "legacy") == "old log"


def test_save_release_snapshots_current(
    service: tuple[DeployService, StateStore, Supervisor, Path],
) -> None:
    deploy, store, _supervisor, root = service
    zip1 = make_zip(root / "v1.zip", {"bot.py": BOT_PY})
    deploy.deploy_zip("alpha", zip1, "v1.zip")
    bot_dir = root / "bots" / "alpha"
    # No archives yet: the button applies.
    assert deploy.save_state("alpha") == {"show": True, "reason": "no-releases"}
    saved = deploy.save_release("alpha")
    assert saved.source_ref == "manual"
    assert not saved.active
    archive = bot_dir / "releases" / saved.release_id
    assert (archive / "manifest.json").exists()
    assert (archive / "packages.txt").exists()
    assert (archive / "release.json").exists()
    # The live tree is untouched and now matches the newest archive.
    assert (bot_dir / "current" / "bot.py").exists()
    assert deploy.save_state("alpha") == {"show": False, "reason": "up-to-date"}
    # An edit makes it differ again.
    (bot_dir / "current" / "bot.py").write_text(BOT_PY + "# edited\n", encoding="utf-8")
    assert deploy.save_state("alpha") == {"show": True, "reason": "differs"}
    # Releases cannot be deleted: the snapshot and its record stay.
    assert store.get_release("alpha", saved.release_id) is not None
    assert archive.exists()


def test_all_archives_are_kept(
    service: tuple[DeployService, StateStore, Supervisor, Path],
) -> None:
    deploy, store, _supervisor, root = service
    ids = []
    for i in range(7):
        zip_path = make_zip(root / f"v{i}.zip", {"bot.py": BOT_PY})
        ids.append(deploy.deploy_zip("alpha", zip_path, f"v{i}.zip").release_id)
    # No archive is ever collected: all seven states remain, the
    # active one first, and identical trees share one blob.
    records = store.list_releases("alpha")
    assert [r.release_id for r in records] == list(reversed(ids))
    bot_dir = root / "bots" / "alpha"
    for rid in ids[:-1]:
        assert (bot_dir / "releases" / rid / "manifest.json").exists()
    import hashlib

    digest = hashlib.sha256(BOT_PY.encode()).hexdigest()
    assert [p.name for p in (bot_dir / "blobs").iterdir()] == [digest]


def test_rollback_validation(
    service: tuple[DeployService, StateStore, Supervisor, Path],
) -> None:
    deploy, store, _supervisor, root = service
    zip1 = make_zip(root / "v1.zip", {"bot.py": BOT_PY})
    first = deploy.deploy_zip("alpha", zip1, "v1.zip")
    zip2 = make_zip(root / "v2.zip", {"bot.py": BOT_PY + "# v2\n"})
    second = deploy.deploy_zip("alpha", zip2, "v2.zip")
    # The active state is not a rollback target.
    with pytest.raises(DeployError):
        deploy.rollback("alpha", second.release_id)
    # Unknown ids are refused.
    with pytest.raises(DeployError):
        deploy.rollback("alpha", "20260101T000000-dead")
    # Both records survive everything: releases are never deleted.
    assert store.get_release("alpha", first.release_id) is not None
    assert store.active_release("alpha").release_id == second.release_id  # type: ignore[union-attr]


def test_manual_files_in_current_are_archived_on_deploy(
    service: tuple[DeployService, StateStore, Supervisor, Path],
) -> None:
    deploy, store, _supervisor, root = service
    zip1 = make_zip(root / "v1.zip", {"bot.py": BOT_PY})
    first = deploy.deploy_zip("alpha", zip1, "v1.zip")
    bot_dir = root / "bots" / "alpha"
    # Files written straight into current/ (panel edits, runtime
    # state) belong to the live state and are archived with it.
    (bot_dir / "current" / "config.yml").write_text(
        "key: value\n", encoding="utf-8"
    )
    (bot_dir / "current" / ".env").write_text("TOKEN=plain\n", encoding="utf-8")
    zip2 = make_zip(root / "v2.zip", {"bot.py": BOT_PY + "# v2\n"})
    deploy.deploy_zip("alpha", zip2, "v2.zip")
    archive = bot_dir / "releases" / first.release_id
    from botmgr import relstore

    manifest = relstore.read_manifest(archive)
    assert manifest is not None
    paths = {str(e["path"]) for e in manifest["entries"]}  # type: ignore[union-attr]
    assert "config.yml" in paths
    # ...except plaintext secrets, which are never archived.
    assert ".env" not in paths
    assert store.active_release("alpha") is not None


def test_hostile_zips_rejected(
    service: tuple[DeployService, StateStore, Supervisor, Path],
) -> None:
    deploy, store, _supervisor, root = service
    slip = make_zip(root / "slip.zip", {"../evil.py": "x", "bot.py": BOT_PY})
    with pytest.raises(DeployError):
        deploy.deploy_zip("alpha", slip, "slip.zip")
    assert store.list_releases("alpha") == []
    assert not (root / "bots" / "alpha" / "evil.py").exists()
    assert not (root / "evil.py").exists()

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("bot.py", BOT_PY)
        info = zipfile.ZipInfo("link.py")
        info.external_attr = 0o120777 << 16
        zf.writestr(info, "/etc/passwd")
    link_zip = root / "link.zip"
    link_zip.write_bytes(buffer.getvalue())
    with pytest.raises(DeployError):
        deploy.deploy_zip("alpha", link_zip, "link.zip")
    assert store.list_releases("alpha") == []


def test_validate_git_url_and_branch() -> None:
    assert validate_git_url("https://github.com/x/y.git")
    assert validate_git_url("https://user:tok@github.com/x/y.git")
    assert validate_git_url("ssh://git@github.com/x/y.git")
    assert validate_git_url("git@github.com:x/y.git")
    for bad in (
        "file:///etc/passwd",
        "/tmp/repo",
        "http://github.com/x/y.git",
        "-oProxyCommand=id",
        "",
        "https://exa mple.com/x.git",
    ):
        with pytest.raises(DeployError):
            validate_git_url(bad)
    assert validate_branch("main") == "main"
    assert validate_branch("feature/x-1.2") == "feature/x-1.2"
    assert validate_branch(None) is None
    for bad in ("-x", "a..b", "/abs", "trail/", "x.lock"):
        with pytest.raises(DeployError):
            validate_branch(bad)


def test_git_deploy_via_daemon(
    service: tuple[DeployService, StateStore, Supervisor, Path],
    tmp_path: Path,
) -> None:
    deploy, store, _supervisor, root = service
    src = tmp_path / "src"
    src.mkdir()
    (src / "bot.py").write_text(BOT_PY, encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(src)], check=True)
    subprocess.run(["git", "-C", str(src), "add", "."], check=True)
    subprocess.run(
        [
            "git", "-C", str(src),
            "-c", "user.email=t@example.com", "-c", "user.name=t",
            "commit", "-qm", "init",
        ],
        check=True,
    )
    (src / ".git" / "git-daemon-export-ok").touch()
    daemon = subprocess.Popen(
        [
            "git", "daemon", "--export-all", f"--base-path={tmp_path}",
            "--port=19418", "--reuseaddr",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(0.7)
        # deploy_git itself would reject git:// at the API validator
        # (https/ssh only, PLAN 3.4); drive the worker path directly to
        # exercise clone + build + switch end to end.
        result = deploy._deploy(
            "alpha",
            {"kind": "git", "url": "git://127.0.0.1:19418/src", "branch": None},
            source_ref="git:HEAD",
            restart=True,
        )
    finally:
        daemon.terminate()
    active = store.active_release("alpha")
    assert active is not None and active.release_id == result.release_id
    deployed = root / "bots" / "alpha" / "current" / "bot.py"
    assert deployed.read_text(encoding="utf-8") == BOT_PY


def _patch_helperd_gid(monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    from types import SimpleNamespace

    import botmgr.helperd as helperd_mod

    monkeypatch.setattr(
        helperd_mod.pwd,
        "getpwnam",
        lambda name: SimpleNamespace(pw_gid=os.getgid()),
    )


def _build_tree(root: Path, bot: str, build_id: str) -> Path:
    build = root / "bots" / bot / "releases" / f".build-{build_id}"
    (build / ".venv" / "bin").mkdir(parents=True)
    return build


def test_publish_current_group_access(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from botmgr.helperd import SystemExecutor

    build_id = "20261127T000000-ab12"
    build = _build_tree(tmp_path, "alpha", build_id)
    script = build / ".venv" / "bin" / "python"
    script.write_text("#!/bin/sh\n", encoding="utf-8")
    script.chmod(0o700)
    plain = build / "bot.py"
    plain.write_text("x", encoding="utf-8")
    plain.chmod(0o600)
    _patch_helperd_gid(monkeypatch)
    SystemExecutor(tmp_path).publish_current("alpha", build_id)
    # current/ is manager-owned with the bot's group: both sides read
    # and write, executables stay executable.
    assert build.stat().st_mode & 0o777 == 0o770
    assert script.stat().st_mode & 0o777 == 0o770
    assert plain.stat().st_mode & 0o777 == 0o660


def test_publish_current_never_follows_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from botmgr.helperd import SystemExecutor

    build_id = "20261127T000000-ab12"
    build = _build_tree(tmp_path, "alpha", build_id)
    outside = tmp_path / "interpreter"
    outside.write_text("#!/bin/sh\n", encoding="utf-8")
    outside.chmod(0o644)
    (build / ".venv" / "bin" / "python").symlink_to(outside)  # like a venv's python
    _patch_helperd_gid(monkeypatch)
    SystemExecutor(tmp_path).publish_current("alpha", build_id)
    assert outside.stat().st_mode & 0o777 == 0o644


def test_deploy_publishes_via_helper(
    service: tuple[DeployService, StateStore, Supervisor, Path],
) -> None:
    deploy, _store, _supervisor, root = service
    zip_path = make_zip(root / "pub.zip", {"bot.py": BOT_PY})
    result = deploy.deploy_zip("alpha", zip_path, "pub.zip")
    transport = deploy._client._transport  # type: ignore[attr-defined]
    # Publishing names the build tree by its provisional id; the
    # release itself is recorded under its content hash.
    assert len(transport.published) == 1
    bot, build_id = transport.published[0]
    assert bot == "alpha"
    import re

    assert re.fullmatch(r"\d{8}T\d{6}-[0-9a-f]+", build_id)
    assert re.fullmatch(r"[0-9a-f]{16}", result.release_id)


def test_fetch_git_rewrites_credentialed_remote(tmp_path: Path) -> None:
    import io

    import botmgr.deploy as deploy_mod

    calls: list[list[str]] = []

    def fake_run_logged(argv: list[str], log: object, timeout: int, **kw: object) -> None:
        calls.append(argv)

    original = deploy_mod._run_logged
    deploy_mod._run_logged = fake_run_logged  # type: ignore[assignment]
    try:
        deploy_mod.fetch_git(
            "https://user:SECRET@github.com/owner/repo.git",
            None,
            tmp_path / "dest",
            io.StringIO(),
        )
    finally:
        deploy_mod._run_logged = original  # type: ignore[assignment]
    set_url = [c for c in calls if "set-url" in c]
    assert len(set_url) == 1
    assert set_url[0][-1] == "https://github.com/owner/repo.git"
    assert all("SECRET" not in part for c in set_url for part in c)


def test_activate_failure_keeps_the_new_state_current(
    service: tuple[DeployService, StateStore, Supervisor, Path],
    tmp_path: Path,
) -> None:
    deploy, store, supervisor, root = service
    zip1 = make_zip(tmp_path / "v1.zip", {"bot.py": BOT_PY})
    first = deploy.deploy_zip("alpha", zip1, "v1.zip")
    assert store.active_release("alpha").release_id == first.release_id  # type: ignore[union-attr]
    supervisor.start("alpha")  # the bot is running when v2 arrives

    def boom(bot: str) -> None:
        raise RuntimeError("spawn exploded")

    supervisor.start = boom  # type: ignore[method-assign]
    zip2 = make_zip(tmp_path / "v2.zip", {"bot.py": BOT_PY + "# v2\n"})
    with pytest.raises(DeployError, match="could not be restarted"):
        deploy.deploy_zip("alpha", zip2, "v2.zip")
    # The swap already happened, so the new state stays current and
    # its record stays active; the previous state is archived and a
    # rollback remains possible.
    active = store.active_release("alpha")
    assert active is not None and active.release_id != first.release_id
    current = root / "bots" / "alpha" / "current"
    assert (current / "bot.py").read_text(encoding="utf-8") == BOT_PY + "# v2\n"
    assert (root / "bots" / "alpha" / "releases" / first.release_id).is_dir()


def test_worker_timeout_kills_tree_and_cleans_up(
    service: tuple[DeployService, StateStore, Supervisor, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json as json_mod
    import subprocess as sp

    import botmgr.deploy as deploy_mod

    deploy, _store, _supervisor, root = service
    sleeper = sp.Popen(["sleep", "60"], start_new_session=True)

    class FakePopen:
        pid = sleeper.pid

        def __init__(self, argv: list[str], **kw: object) -> None:
            self._job = json_mod.loads(Path(argv[-1]).read_text(encoding="utf-8"))

        def communicate(self, timeout: float | None = None) -> tuple[str, str]:
            bot_dir = (
                Path(str(self._job["root"])) / "bots" / str(self._job["bot"])
            )
            rid = str(self._job["release_id"])
            (bot_dir / "releases" / f".build-{rid}").mkdir(
                parents=True, exist_ok=True
            )
            raise sp.TimeoutExpired(cmd="worker", timeout=timeout or 0)

        def wait(self) -> int:
            return 0

    monkeypatch.setattr(deploy_mod.subprocess, "Popen", FakePopen)
    zip_path = make_zip(tmp_path / "slow.zip", {"bot.py": BOT_PY})
    try:
        with pytest.raises(DeployError, match="timed out"):
            deploy.deploy_zip("alpha", zip_path, "slow.zip")
        # The kill is a signal and the fake's wait() cannot reap the
        # real sleeper, so its death can lag the killpg briefly on a
        # loaded runner; poll for it with a deadline instead of
        # asserting in the same instant.
        deadline = time.monotonic() + 5.0
        while sleeper.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert sleeper.poll() is not None  # the whole tree was killed
        bot_dir = root / "bots" / "alpha"
        assert list((bot_dir / "releases").iterdir()) == []
    finally:
        if sleeper.poll() is None:
            sleeper.kill()


def test_stale_job_files_are_swept_on_deploy(
    service: tuple[DeployService, StateStore, Supervisor, Path],
    tmp_path: Path,
) -> None:
    import os

    deploy, _store, _supervisor, root = service
    tmp_dir = root / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    stale = tmp_dir / "stale.json"
    stale.write_text("{}", encoding="utf-8")
    old = time.time() - 100_000
    os.utime(stale, (old, old))
    fresh = tmp_dir / "fresh.json"
    fresh.write_text("{}", encoding="utf-8")
    zip_path = make_zip(tmp_path / "ok.zip", {"bot.py": BOT_PY})
    deploy.deploy_zip("alpha", zip_path, "ok.zip")
    assert not stale.exists()  # a dead manager's job file (with credentials)
    assert fresh.exists()




def test_run_logged_children_do_not_inherit_pythonpath(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The deploy worker's children (venv creation, pip installs of
    requirements.txt) must not inherit the manager's PYTHONPATH, or
    pip skips requirements the manager's own environment satisfies."""
    import io

    import botmgr.deploy as deploy_mod

    seen: dict[str, object] = {}

    class _Proc:
        pid = 424242

        def wait(self, timeout: float | None = None) -> int:
            return 0

    def fake_popen(argv: list[str], **kwargs: object) -> _Proc:
        seen.update(kwargs)
        return _Proc()

    monkeypatch.setattr(deploy_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setenv("PYTHONPATH", "/manager/site-packages")
    deploy_mod._run_logged(["true"], io.StringIO(), timeout=10)
    env = seen.get("env")
    assert isinstance(env, dict)
    assert "PYTHONPATH" not in env
    assert env.get("GIT_SSH_COMMAND") == "ssh -o BatchMode=yes -o ConnectTimeout=15"




def test_run_logged_timeout_kills_the_process_group(tmp_path: Path) -> None:
    """On timeout the whole group dies: a grandchild (like the ssh a
    git clone spawns) must not outlive the deploy that started it."""
    import sys
    import time

    import botmgr.deploy as deploy_mod

    marker = tmp_path / "grandchild-wrote"
    grandchild = (
        "import time; "
        f"time.sleep(2); open({str(marker)!r}, 'w').write('x')"
    )
    parent = (
        "import subprocess, sys, time; "
        f"subprocess.Popen([sys.executable, '-c', {grandchild!r}]); "
        "time.sleep(30)"
    )
    with (tmp_path / "deploy.log").open("w") as log, pytest.raises(
        deploy_mod.DeployError
    ):
        deploy_mod._run_logged([sys.executable, "-c", parent], log, timeout=1)
    time.sleep(3)
    assert not marker.exists()


def test_build_release_uses_the_pinned_interpreter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import botmgr.deploy as deploy_mod

    calls: list[list[str]] = []

    def fake_run(argv: list[str], log: object, timeout: float) -> None:
        calls.append(argv)

    monkeypatch.setattr(deploy_mod, "_run_logged", fake_run)
    zip_path = make_zip(
        tmp_path / "src.zip", {"bot.py": "print('hi')\n"}
    )
    job: dict[str, object] = {
        "root": str(tmp_path),
        "bot": "alpha",
        "release_id": "r1",
        "kind": "zip",
        "zip_path": str(zip_path),
        "extra_packages": [],
        "python_path": "/opt/pythons/python3.13",
    }
    result = deploy_mod.build_release(job)
    assert result["entry"] == "bot.py"
    build_venv = (
        tmp_path / "bots" / "alpha" / "releases" / ".build-r1" / ".venv"
    )
    assert calls[0][0] == "/opt/pythons/python3.13"  # py_compile
    assert calls[1][0] == "/opt/pythons/python3.13"  # venv creation
    assert calls[1][1:] == ["-m", "venv", str(build_venv)]

    calls.clear()
    job2 = dict(job)
    job2["release_id"] = "r2"
    del job2["python_path"]
    deploy_mod.build_release(job2)
    import sys

    assert calls[0][0] == sys.executable  # default: the manager's Python
    assert calls[1][0] == sys.executable
