"""Per-bot extra packages: panel-installed pip packages layered on top
of the current tree's requirements.txt.

Isolation model: a bot only ever runs from the venv inside its own
current/ tree, and pip is only ever pointed at that one venv's
interpreter. An install for one bot therefore cannot affect another
bot. (A rollback rebuilds the venv from the archived state's frozen
package list, so panel installs made after that state was archived
are not carried into it.)

Specs are deliberately conservative: a distribution name, optional
extras, and at most one version constraint. Anything that could be
read as a pip option (leading dashes, URLs, paths, multiple tokens)
is rejected, and pip is always invoked without a shell.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

_SPEC_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?P<extras>\[[A-Za-z0-9][A-Za-z0-9,._-]*\])?"
    r"(?P<constraint>\s*(===?|>=?|<=?|~=|!=)\s*[A-Za-z0-9][A-Za-z0-9._*!+-]*)?$"
)

MAX_SPEC_LENGTH = 128
PIP_TIMEOUT_SECONDS = 600


class PackageError(Exception):
    """Raised when a package spec is not acceptable."""


def validate_spec(spec: str) -> str:
    cleaned = spec.strip()
    if len(cleaned) > MAX_SPEC_LENGTH or _SPEC_RE.match(cleaned) is None:
        raise PackageError(f"invalid package spec: {spec!r}")
    return cleaned


def split_specs(text: str) -> list[str]:
    """Split a batch entry into individual specs.

    Separators are whitespace and commas (ASCII or fullwidth), so
    "requests, discord.py>=2 numpy" is three specs. A single spec
    never contains those characters (validate_spec rejects them), so
    splitting first and validating each part is unambiguous.
    """
    parts = re.split(r"[\s,、，]+", text.strip())
    return [part for part in parts if part]


def package_name(spec: str) -> str:
    match = _SPEC_RE.match(spec.strip())
    if match is None:
        raise PackageError(f"invalid package spec: {spec!r}")
    return match.group("name")


def pip_env() -> dict[str, str]:
    """Environment for pip subprocesses: the manager's own environment
    minus the interpreter path overrides.

    The manager runs with PYTHONPATH pointing at its own site-packages
    (that is how the system python finds the botmgr package). A pip
    child inheriting it would see the MANAGER's packages as installed
    in the bot's venv: `pip list` would report them, and `pip install`
    would skip any requirement they happen to satisfy — leaving the
    bot's venv silently incomplete. The bot's python must resolve
    packages from its venv alone.
    """
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    return env


def _reset_umask() -> None:
    # pip installs into a bot's live venv from the manager process,
    # which serves with a private umask; files pip created under it
    # would be unreadable by the bot. The child resets the mask so
    # installed packages keep the conventional modes.
    os.umask(0o022)


def _run_pip(
    venv_dir: Path,
    args: list[str],
    timeout: int = PIP_TIMEOUT_SECONDS,
    emit: Callable[[str], None] | None = None,
) -> tuple[bool, str]:
    python = venv_dir / "bin" / "python"
    if not python.exists():
        return False, "this bot has no virtual environment yet; deploy a release first"
    command = [str(python), "-m", "pip", *args, "--disable-pip-version-check"]
    if emit is not None:
        # Streamed variant for the panel's live install log: output
        # is forwarded line by line as pip produces it.
        popen = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=pip_env(),
            # Same trade-off as the blocking path below: the umask
            # reset must happen in the child (see _reset_umask).
            preexec_fn=_reset_umask,  # noqa: PLW1509
        )
        lines: list[str] = []
        started = time.monotonic()
        assert popen.stdout is not None
        for line in popen.stdout:
            lines.append(line)
            emit(line)
            if time.monotonic() - started > timeout:
                popen.kill()
                popen.wait()
                return False, f"pip timed out after {timeout}s"
        popen.wait()
        return popen.returncode == 0, "".join(lines).strip()[-4000:]
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=pip_env(),
            preexec_fn=_reset_umask,
        )
    except subprocess.TimeoutExpired:
        return False, f"pip timed out after {timeout}s"
    output = (proc.stdout + proc.stderr).strip()
    return proc.returncode == 0, output[-4000:]


def install(
    venv_dir: Path, spec: str, emit: Callable[[str], None] | None = None
) -> tuple[bool, str]:
    return _run_pip(venv_dir, ["install", validate_spec(spec)], emit=emit)


def uninstall(
    venv_dir: Path, spec: str, emit: Callable[[str], None] | None = None
) -> tuple[bool, str]:
    return _run_pip(venv_dir, ["uninstall", "-y", package_name(spec)], emit=emit)


def list_installed(venv_dir: Path) -> list[dict[str, str]]:
    python = venv_dir / "bin" / "python"
    if not python.exists():
        return []
    try:
        proc = subprocess.run(
            [
                str(python),
                "-m",
                "pip",
                "list",
                "--format=json",
                "--disable-pip-version-check",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            env=pip_env(),
        )
    except subprocess.TimeoutExpired:
        return []
    if proc.returncode != 0:
        return []
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, list):
        return []
    return [
        {"name": str(item.get("name", "")), "version": str(item.get("version", ""))}
        for item in data
        if isinstance(item, dict)
    ]
