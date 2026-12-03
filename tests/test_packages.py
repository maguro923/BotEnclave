"""Unit tests for the per-bot extra-packages module."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from botmgr import packages


@pytest.mark.parametrize(
    "spec",
    [
        "requests",
        "discord.py",
        "discord.py>=2.3",
        "requests==2.32.3",
        "uvicorn[standard]",
        "pydantic~=2.9",
        "package-name!=1.0",
        "a",
    ],
)
def test_validate_spec_accepts(spec: str) -> None:
    assert packages.validate_spec(spec) == spec.strip()


@pytest.mark.parametrize(
    "spec",
    [
        "",
        "   ",
        "-e git+https://example.com/repo",
        "--index-url https://evil.example",
        "requests flask",
        "requests; rm -rf /",
        "requests && curl evil",
        "https://example.com/pkg.tar.gz",
        "/local/path/pkg",
        "requests>=",
        "x" * 200,
    ],
)
def test_validate_spec_rejects(spec: str) -> None:
    with pytest.raises(packages.PackageError):
        packages.validate_spec(spec)


def test_package_name() -> None:
    assert packages.package_name("discord.py>=2.3") == "discord.py"
    assert packages.package_name("uvicorn[standard]") == "uvicorn"
    with pytest.raises(packages.PackageError):
        packages.package_name("--bad")


class _RecordingClient:
    """Duck-typed HelperClient: records venv_pip calls."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, list[str] | None]] = []

    def venv_pip(
        self, bot: str, action: str, specs: list[str] | None = None
    ) -> tuple[int, str]:
        self.calls.append((bot, action, specs))
        return 0, "ok\n"


def test_install_delegates_to_the_helper() -> None:
    client = _RecordingClient()
    emitted: list[str] = []
    ok, output = packages.install(client, "alpha", "requests>=2", emit=emitted.append)  # type: ignore[arg-type]
    assert ok and output == "ok"
    assert client.calls == [("alpha", "install", ["requests>=2"])]
    assert emitted == ["ok\n"]
    ok, _ = packages.uninstall(client, "alpha", "requests>=2")  # type: ignore[arg-type]
    assert ok
    assert client.calls[-1] == ("alpha", "uninstall", ["requests>=2"])


def test_install_without_venv_reports_clearly() -> None:
    from botmgr.helper import HelperError

    class FailingClient:
        def venv_pip(
            self, bot: str, action: str, specs: list[str] | None = None
        ) -> tuple[int, str]:
            raise HelperError(
                "internal",
                "this bot has no virtual environment yet; deploy a release first",
            )

    client = FailingClient()
    ok, output = packages.install(client, "alpha", "requests")  # type: ignore[arg-type]
    assert not ok
    assert "no virtual environment" in output
    assert packages.list_installed(client, "alpha") == []  # type: ignore[arg-type]


def _local_client(root: Path, monkeypatch: pytest.MonkeyPatch):  # type: ignore[no-untyped-def]
    """A HelperClient talking to a real SystemExecutor in-process,
    with the bot user resolved to the current user (no bm-* accounts
    exist on a test machine)."""
    import os
    import pwd

    from botmgr.helper import HelperClient
    from botmgr.helperd import Helper, SystemExecutor

    entry = pwd.getpwuid(os.getuid())
    monkeypatch.setattr(SystemExecutor, "_bot_entry", lambda self, bot: entry)
    helper = Helper(root=root, executor=SystemExecutor(root))
    return HelperClient(lambda request: helper.handle(request))


def test_list_installed_reads_pip_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    venv = root / "bots" / "alpha" / "current" / ".venv"
    venv.parent.mkdir(parents=True)
    subprocess.run(
        [sys.executable, "-m", "venv", str(venv)],
        check=True,
        capture_output=True,
        timeout=300,
    )
    installed = packages.list_installed(_local_client(root, monkeypatch), "alpha")
    names = {entry["name"].lower() for entry in installed}
    assert "pip" in names
    assert all(entry["version"] for entry in installed)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("requests", ["requests"]),
        ("requests, discord.py>=2.3", ["requests", "discord.py>=2.3"]),
        ("requests discord.py", ["requests", "discord.py"]),
        ("requests、numpy， scipy", ["requests", "numpy", "scipy"]),
        ("  requests ,, flask  ", ["requests", "flask"]),
        ("", []),
    ],
)
def test_split_specs(text: str, expected: list[str]) -> None:
    assert packages.split_specs(text) == expected
    for part in expected:
        assert packages.validate_spec(part) == part



