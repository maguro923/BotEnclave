"""Per-bot extra packages: panel-installed pip packages layered on top
of the current tree's requirements.txt.

Isolation model: a bot only ever runs from the venv inside its own
current/ tree, and pip is only ever pointed at that one venv's
interpreter. An install for one bot therefore cannot affect another
bot. (A rollback rebuilds the venv from the archived state's frozen
package list, so panel installs made after that state was archived
are not carried into it.)

pip itself always runs as the bot's OS user, through the privileged
helper (botmgr.helperd venv_pip): pip builds sdist packages by
executing their setup code, and the venv lives in the bot-writable
current/ tree, so the venv's python must never execute with the
manager's privileges.

Specs are deliberately conservative: a distribution name, optional
extras, and at most one version constraint. Anything that could be
read as a pip option (leading dashes, URLs, paths, multiple tokens)
is rejected, and pip is always invoked without a shell.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable

from botmgr.helper import HelperClient, HelperError

_SPEC_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?P<extras>\[[A-Za-z0-9][A-Za-z0-9,._-]*\])?"
    r"(?P<constraint>\s*(===?|>=?|<=?|~=|!=)\s*[A-Za-z0-9][A-Za-z0-9._*!+-]*)?$"
)

MAX_SPEC_LENGTH = 128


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


def _emit_output(emit: Callable[[str], None] | None, output: str) -> None:
    # The helper runs pip to completion and returns its output; the
    # panel's install log is fed from it afterwards, line by line,
    # instead of streaming live while pip runs.
    if emit is None:
        return
    for line in output.splitlines(keepends=True):
        emit(line)


def install(
    client: HelperClient,
    bot: str,
    spec: str,
    emit: Callable[[str], None] | None = None,
) -> tuple[bool, str]:
    try:
        returncode, output = client.venv_pip(
            bot, "install", [validate_spec(spec)]
        )
    except HelperError as exc:
        return False, exc.message
    _emit_output(emit, output)
    return returncode == 0, output.strip()


def uninstall(
    client: HelperClient,
    bot: str,
    spec: str,
    emit: Callable[[str], None] | None = None,
) -> tuple[bool, str]:
    try:
        returncode, output = client.venv_pip(
            bot, "uninstall", [validate_spec(spec)]
        )
    except HelperError as exc:
        return False, exc.message
    _emit_output(emit, output)
    return returncode == 0, output.strip()


def list_installed(client: HelperClient, bot: str) -> list[dict[str, str]]:
    try:
        returncode, output = client.venv_pip(bot, "list")
    except HelperError:
        return []
    if returncode != 0:
        return []
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, list):
        return []
    return [
        {"name": str(item.get("name", "")), "version": str(item.get("version", ""))}
        for item in data
        if isinstance(item, dict)
    ]
