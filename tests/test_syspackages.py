"""System packages (method B): name validation, sysroot rebuild with
a faked apt/dpkg layer, manifest handling, and the environment the
launcher and the console shell derive from a sysroot."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from botmgr import syspackages
from botmgr.helperd import SystemExecutor


def test_validate_name_accepts_debian_names() -> None:
    for name in ("ffmpeg", "libopus0", "g++", "python3.11", "a", "0ad"):
        assert syspackages.validate_name(name) == name


def test_validate_name_rejects_anything_else() -> None:
    for name in ("FFmpeg", "-ffmpeg", "ffmpeg;rm", "ff mpeg", "../x", "", "a."):
        with pytest.raises(syspackages.SyspackageError):
            syspackages.validate_name(name)


def test_split_names() -> None:
    assert syspackages.split_names("ffmpeg, tesseract-ocr　jq") == [
        "ffmpeg",
        "tesseract-ocr",
        "jq",
    ]
    assert syspackages.split_names("  ") == []


def _fake_sysroot(bot_home: Path) -> Path:
    tree = bot_home / "sysroot" / "tree"
    (tree / "usr" / "bin").mkdir(parents=True)
    (tree / "usr" / "games").mkdir(parents=True)
    (tree / "usr" / "lib" / syspackages._multiarch()).mkdir(parents=True)
    (tree / "usr" / "share").mkdir(parents=True)
    return tree


def test_env_for_lists_existing_dirs_only(tmp_path: Path) -> None:
    sysroot = _fake_sysroot(tmp_path)
    env = syspackages.env_for(sysroot)
    assert env["PATH"].split(":")[0] == str(sysroot / "usr" / "bin")
    assert str(sysroot / "usr" / "games") in env["PATH"]
    assert env["LD_LIBRARY_PATH"].split(":")[0] == str(
        sysroot / "usr" / "lib" / syspackages._multiarch()
    )
    assert env["XDG_DATA_DIRS"] == str(sysroot / "usr" / "share")
    assert syspackages.env_for(tmp_path / "missing") == {}


def test_merge_env_prepends_and_preserves(tmp_path: Path) -> None:
    home = tmp_path / "bots" / "alpha"
    _fake_sysroot(home)
    base = {"PATH": "/usr/bin", "LD_LIBRARY_PATH": "/host/lib", "HOME": "/x"}
    merged = syspackages.merge_env(base, home)
    assert merged["PATH"].startswith(str(home / "sysroot" / "tree" / "usr" / "bin"))
    assert merged["PATH"].endswith(":/usr/bin")
    assert merged["LD_LIBRARY_PATH"].endswith(":/host/lib")
    assert merged["HOME"] == "/x"
    assert base["PATH"] == "/usr/bin"  # base untouched


def test_merge_env_without_sysroot_is_a_copy(tmp_path: Path) -> None:
    base = {"PATH": "/usr/bin"}
    merged = syspackages.merge_env(base, tmp_path / "bots" / "ghost")
    assert merged == base and merged is not base


def _fake_apt_ok(args: list[str], timeout: int, env: dict[str, str], emit=None):
    if "update" in args:
        state = next(a.split("=", 1)[1] for a in args if a.startswith("Dir::State="))
        lists = Path(state) / "lists"
        lists.mkdir(parents=True, exist_ok=True)
        (lists / "fake_binary-amd64_Packages").write_text("Package: fakepkg\n")
        return subprocess.CompletedProcess(args, 0, "", "")
    cache = next(a.split("=", 1)[1] for a in args if a.startswith("Dir::Cache="))
    deb = Path(cache) / "archives" / "fakepkg_1.2-3_amd64.deb"
    deb.parent.mkdir(parents=True, exist_ok=True)
    deb.write_bytes(b"fake")
    return subprocess.CompletedProcess(args, 0, "downloaded", "")


def _fake_dpkg(args: list[str], **kwargs: object):
    if args[1] == "-x":
        target = Path(args[3])
        (target / "usr" / "bin").mkdir(parents=True, exist_ok=True)
        tool = target / "usr" / "bin" / "faketool"
        tool.write_text("#!/bin/sh\n")
        suid = target / "usr" / "bin" / "suidtool"
        suid.write_text("x")
        suid.chmod(0o4755)
        return subprocess.CompletedProcess(args, 0, "", "")
    field = args[3]
    return subprocess.CompletedProcess(
        args, 0, "fakepkg\n" if field == "Package" else "1.2-3\n", ""
    )


def _prepare_base(root: Path, bot: str) -> None:
    # What the helper's ensure_layout does on a real install.
    syspackages.sysroot_dir(root, bot).mkdir(parents=True, exist_ok=True)


def test_rebuild_success_installs_and_records_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare_base(tmp_path, "alpha")
    monkeypatch.setattr(syspackages, "_run", _fake_apt_ok)
    monkeypatch.setattr(syspackages.subprocess, "run", _fake_dpkg)
    ok, output = syspackages.rebuild(tmp_path, "alpha", ["fakepkg"])
    assert ok, output
    tree = syspackages.tree_dir(tmp_path, "alpha")
    assert (tree / "usr" / "bin" / "faketool").exists()
    # setuid bits are stripped during the rebuild.
    mode = (tree / "usr" / "bin" / "suidtool").stat().st_mode
    assert mode & 0o6000 == 0
    assert syspackages.list_installed(tmp_path, "alpha") == [
        {"name": "fakepkg", "version": "1.2-3"}
    ]


def test_rebuild_interns_files_into_the_shared_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from botmgr import pkgstore

    monkeypatch.setattr(syspackages, "_run", _fake_apt_ok)
    monkeypatch.setattr(syspackages.subprocess, "run", _fake_dpkg)
    inodes = []
    for bot in ("alpha", "beta"):
        _prepare_base(tmp_path, bot)
        ok, output = syspackages.rebuild(tmp_path, bot, ["fakepkg"])
        assert ok, output
        tool = syspackages.tree_dir(tmp_path, bot) / "usr" / "bin" / "faketool"
        info = tool.lstat()
        inodes.append((info.st_dev, info.st_ino))
    # Both bots' trees link the one physical copy in the store.
    assert inodes[0] == inodes[1]
    assert inodes[0] in pkgstore.store_inodes(tmp_path)


def test_rebuild_failure_keeps_previous_sysroot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare_base(tmp_path, "alpha")
    tree = syspackages.tree_dir(tmp_path, "alpha")
    tree.mkdir(parents=True)
    (tree / "marker").write_text("old")

    def failing_apt(args: list[str], timeout: int, env: dict[str, str], emit=None):
        if "update" in args:
            return _fake_apt_ok(args, timeout, env, emit)
        return subprocess.CompletedProcess(args, 100, "", "E: not found")

    monkeypatch.setattr(syspackages, "_run", failing_apt)
    ok, output = syspackages.rebuild(tmp_path, "alpha", ["nosuchpkg"])
    assert not ok and "not found" in output
    assert (tree / "marker").read_text() == "old"


def test_rebuild_with_no_names_clears(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare_base(tmp_path, "alpha")
    monkeypatch.setattr(syspackages, "_run", _fake_apt_ok)
    monkeypatch.setattr(syspackages.subprocess, "run", _fake_dpkg)
    assert syspackages.rebuild(tmp_path, "alpha", ["fakepkg"])[0]
    ok, _output = syspackages.rebuild(tmp_path, "alpha", [])
    assert ok
    assert not syspackages.tree_dir(tmp_path, "alpha").exists()
    assert syspackages.list_installed(tmp_path, "alpha") == []


def test_list_installed_tolerates_a_broken_manifest(tmp_path: Path) -> None:
    manifest = syspackages.manifest_path(tmp_path, "alpha")
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text("{not json")
    assert syspackages.list_installed(tmp_path, "alpha") == []



def _shell_env(command: list[str]) -> dict[str, str]:
    assert command[0] == "/usr/bin/env"
    assert command[-1] == "/bin/sh"
    # The manager's interpreter paths must not leak into the shell.
    assert command[1:5] == ["-u", "PYTHONPATH", "-u", "PYTHONHOME"]
    return dict(item.split("=", 1) for item in command[5:-1])


def test_shell_command_uses_sysroot_when_present(tmp_path: Path) -> None:
    executor = SystemExecutor(tmp_path)
    home = tmp_path / "bots" / "alpha"
    _fake_sysroot(home)
    env = _shell_env(executor._shell_command("alpha"))
    assert "PATH" in env
    assert "LD_LIBRARY_PATH" in env


def test_shell_command_without_venv_or_sysroot(tmp_path: Path) -> None:
    executor = SystemExecutor(tmp_path)
    env = _shell_env(executor._shell_command("alpha"))
    current = tmp_path / "bots" / "alpha" / "current"
    assert env["HOME"] == str(current)
    assert env["PATH"] == "/usr/local/bin:/usr/bin:/bin"
    assert "VIRTUAL_ENV" not in env


def test_shell_command_prefers_the_bots_venv(tmp_path: Path) -> None:
    executor = SystemExecutor(tmp_path)
    home = tmp_path / "bots" / "alpha"
    venv = home / "current" / ".venv"
    (venv / "bin").mkdir(parents=True)
    env = _shell_env(executor._shell_command("alpha"))
    assert env["VIRTUAL_ENV"] == str(venv)
    assert env["PATH"].split(":")[0] == str(venv / "bin")
    # With a sysroot too, the order stays venv, sysroot, host.
    tree = _fake_sysroot(home)
    env = _shell_env(executor._shell_command("alpha"))
    parts = env["PATH"].split(":")
    assert parts[0] == str(venv / "bin")
    assert parts[1] == str(tree / "usr" / "bin")
    assert parts[-3:] == ["/usr/local/bin", "/usr/bin", "/bin"]


def test_apt_options_pin_state_and_skip_unused_indexes(tmp_path: Path) -> None:
    options = syspackages._apt_options(tmp_path, tmp_path / "cache")
    joined = " ".join(options)
    assert f"Dir::State={tmp_path / '.apt-state'}" in joined
    # IPv4 pinning is the adaptive fallback, not the default.
    assert "Acquire::ForceIPv4=true" not in joined
    forced = " ".join(
        syspackages._apt_options(tmp_path, tmp_path / "cache", force_ipv4=True)
    )
    assert "Acquire::ForceIPv4=true" in forced
    # Only Packages indexes are fetched: no translations, no
    # AppStream / command-not-found data.
    assert "Acquire::Languages=none" in joined
    assert "DEP-11::DefaultEnabled=false" in joined
    assert "CNF::DefaultEnabled=false" in joined


def test_rebuild_requires_a_prepared_base(tmp_path: Path) -> None:
    ok, output = syspackages.rebuild(tmp_path, "alpha", ["jq"])
    assert not ok and "not been prepared" in output


def test_rebuild_retries_update_over_ipv4(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare_base(tmp_path, "alpha")
    calls: list[list[str]] = []

    def flaky_apt(args: list[str], timeout: int, env: dict[str, str], emit=None):
        calls.append(args)
        if "update" in args and not any("ForceIPv4" in a for a in args):
            return subprocess.CompletedProcess(args, 100, "", "network unreachable")
        return _fake_apt_ok(args, timeout, env, emit)

    monkeypatch.setattr(syspackages, "_run", flaky_apt)
    monkeypatch.setattr(syspackages.subprocess, "run", _fake_dpkg)
    ok, output = syspackages.rebuild(tmp_path, "alpha", ["fakepkg"])
    assert ok, output
    updates = [a for a in calls if "update" in a]
    assert len(updates) == 2
    assert any("ForceIPv4" in a for a in updates[1])
    # The download step reuses the address family that worked.
    downloads = [a for a in calls if "install" in a]
    assert downloads and any("ForceIPv4" in a for a in downloads[0])


def test_rebuild_streams_output_to_emit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare_base(tmp_path, "alpha")
    chunks: list[str] = []

    def streaming_apt(args: list[str], timeout: int, env: dict[str, str], emit=None):
        if emit is not None:
            emit("Get:1 http://example.invalid fake\n")
        return _fake_apt_ok(args, timeout, env, emit)

    monkeypatch.setattr(syspackages, "_run", streaming_apt)
    monkeypatch.setattr(syspackages.subprocess, "run", _fake_dpkg)
    ok, _output = syspackages.rebuild(
        tmp_path, "alpha", ["fakepkg"], emit=chunks.append
    )
    assert ok
    assert any("Get:1" in chunk for chunk in chunks)
    assert any("extracting" in chunk for chunk in chunks)
