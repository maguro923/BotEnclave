import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from botmgr.launcher import (
    LaunchConfig,
    config_from_json,
    parse_env_text,
    run,
    sanitize_env,
    venv_env,
)


def test_parse_env_text_basic() -> None:
    text = "TOKEN=abc123\nOTHER=hello world\n"
    assert parse_env_text(text) == {"TOKEN": "abc123", "OTHER": "hello world"}


def test_parse_env_text_skips_comments_and_blanks() -> None:
    text = "# a comment\n\n  \nKEY=value\n"
    assert parse_env_text(text) == {"KEY": "value"}


def test_parse_env_text_export_prefix() -> None:
    assert parse_env_text("export KEY=value\n") == {"KEY": "value"}


def test_parse_env_text_quotes() -> None:
    text = "SINGLE='a # not comment'\nDOUBLE=\"line1\\nline2\"\n"
    assert parse_env_text(text) == {
        "SINGLE": "a # not comment",
        "DOUBLE": "line1\nline2",
    }


def test_parse_env_text_unquoted_inline_comment() -> None:
    assert parse_env_text("KEY=value # trailing\n") == {"KEY": "value"}


def test_parse_env_text_value_may_contain_equals() -> None:
    assert parse_env_text("KEY=a=b=c\n") == {"KEY": "a=b=c"}


def test_parse_env_text_rejects_malformed_line() -> None:
    with pytest.raises(ValueError):
        parse_env_text("NOT_AN_ASSIGNMENT\n")


def test_sanitize_env_drops_interpreter_control_variables() -> None:
    env = {
        "DISCORD_TOKEN": "x",
        "PYTHONPATH": "/evil",
        "PYTHONSTARTUP": "/evil.py",
        "LD_PRELOAD": "/evil.so",
        "NODE_OPTIONS": "--require /evil.js",
    }
    cleaned = sanitize_env(env)
    assert cleaned["DISCORD_TOKEN"] == "x"
    for key in ("PYTHONPATH", "PYTHONSTARTUP", "LD_PRELOAD", "NODE_OPTIONS"):
        assert key not in cleaned


def test_sanitize_env_provides_default_path() -> None:
    cleaned = sanitize_env({"A": "1"})
    assert cleaned["PATH"] == os.defpath


def test_venv_env_prefers_the_bots_venv(tmp_path: Path) -> None:
    venv = tmp_path / ".venv"
    (venv / "bin").mkdir(parents=True)
    merged = venv_env({"PATH": "/usr/bin:/bin"}, tmp_path)
    assert merged["PATH"].split(":")[0] == str(venv / "bin")
    assert merged["VIRTUAL_ENV"] == str(venv)
    assert merged["PATH"].endswith("/usr/bin:/bin")


def test_venv_env_without_a_venv_is_a_no_op(tmp_path: Path) -> None:
    env = {"PATH": "/usr/bin:/bin"}
    assert venv_env(env, tmp_path) == env


def test_run_puts_the_venv_first_in_the_bot_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    current = tmp_path / "current"
    (current / ".venv" / "bin").mkdir(parents=True)
    captured: dict[str, object] = {}
    monkeypatch.setattr(os, "chdir", lambda _path: None)
    monkeypatch.setattr(
        os,
        "execvpe",
        lambda file, args, env: captured.setdefault("env", env),
    )
    run(
        LaunchConfig(
            command=("python3", "bot.py"),
            cwd=str(current),
            env={"PATH": "/usr/bin:/bin"},
        )
    )
    env = captured["env"]
    assert isinstance(env, dict)
    assert env["PATH"].split(":")[0] == str(current / ".venv" / "bin")
    assert env["VIRTUAL_ENV"] == str(current / ".venv")


def test_config_from_json_merges_env_text_and_env() -> None:
    raw = json.dumps(
        {
            "command": ["python", "bot.py"],
            "cwd": "/srv/bot/data",
            "env_text": "A=from_text\nB=from_text\n",
            "env": {"B": "from_dict"},
            "rlimits": {"nofile": 2048},
        }
    ).encode()
    cfg = config_from_json(raw)
    assert cfg.command == ("python", "bot.py")
    assert cfg.cwd == "/srv/bot/data"
    assert cfg.env == {"A": "from_text", "B": "from_dict"}
    assert cfg.rlimit_nofile == 2048
    assert cfg.rlimit_nproc is None


def test_config_from_json_rejects_empty_command() -> None:
    raw = json.dumps({"command": [], "cwd": "/tmp"}).encode()
    with pytest.raises(ValueError):
        config_from_json(raw)


def test_shim_delivers_environment_through_fifo(tmp_path: Path) -> None:
    fifo = tmp_path / "launch.fifo"
    os.mkfifo(fifo, 0o600)
    child_code = (
        "import os, resource;"
        "print('TOKEN=' + os.environ.get('TOKEN', 'missing'));"
        "print('HAS_PYTHONPATH=' + str('PYTHONPATH' in os.environ));"
        "print('CWD=' + os.getcwd());"
        "print('NOFILE=' + str(resource.getrlimit(resource.RLIMIT_NOFILE)[0]))"
    )
    payload = json.dumps(
        {
            "command": [sys.executable, "-c", child_code],
            "cwd": str(tmp_path),
            "env_text": "TOKEN=sekrit\nPYTHONPATH=/evil\n",
            "rlimits": {"nofile": 256},
        }
    ).encode()

    proc = subprocess.Popen(
        [sys.executable, "-m", "botmgr.launcher", str(fifo)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    def writer() -> None:
        with open(fifo, "wb") as fh:
            fh.write(payload)

    thread = threading.Thread(target=writer)
    thread.start()
    out, err = proc.communicate(timeout=30)
    thread.join(timeout=5)
    assert proc.returncode == 0, err
    lines = dict(line.split("=", 1) for line in out.strip().splitlines())
    assert lines["TOKEN"] == "sekrit"
    assert lines["HAS_PYTHONPATH"] == "False"
    assert lines["CWD"] == str(tmp_path)
    assert lines["NOFILE"] == "256"
    assert not fifo.exists(), "shim must remove the FIFO after reading it"


def test_env_round_trip_survives_splitlines_characters() -> None:
    from botmgr.launcher import format_env_text

    env = {
        "PLAIN": "a\x0bb\x0cc",
        "QUOTED": "x\u2028y\x85z",
    }
    assert parse_env_text(format_env_text(env)) == env


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b'["python3"]',
        b'{"command": "python3 bot.py", "cwd": "/x"}',
        b'{"command": ["python3", 3], "cwd": "/x"}',
        b'{"command": ["python3"]}',
        b'{"command": ["python3"], "cwd": ""}',
        b'{"command": ["python3"], "cwd": "/x", "env_text": 5}',
        b'{"command": ["python3"], "cwd": "/x", "env": {"A": 1}}',
        b'{"command": ["python3"], "cwd": "/x", "rlimits": []}',
        b'{"command": ["python3"], "cwd": "/x", "rlimits": {"nofile": 0}}',
        b'{"command": ["python3"], "cwd": "/x", "rlimits": {"nofile": -3}}',
        b'{"command": ["python3"], "cwd": "/x", "rlimits": {"nproc": "many"}}',
    ],
)
def test_config_from_json_rejects_invalid_configs(raw: bytes) -> None:
    with pytest.raises((ValueError, TypeError)):
        config_from_json(raw)


def test_config_from_json_accepts_rlimits() -> None:
    config = config_from_json(
        b'{"command": ["python3"], "cwd": "/x",'
        b' "rlimits": {"nofile": 1024, "nproc": 64}}'
    )
    assert config.rlimit_nofile == 1024
    assert config.rlimit_nproc == 64


def _bot_dir(tmp_path: Path, *, with_venv: bool = True) -> Path:
    bot_dir = tmp_path / "bots" / "alpha"
    current = bot_dir / "current"
    current.mkdir(parents=True)
    (current / "main.py").write_text("print('current')\n", encoding="utf-8")
    if with_venv:
        venv_python = current / ".venv" / "bin" / "python"
        venv_python.parent.mkdir(parents=True)
        venv_python.write_text("", encoding="utf-8")
    return bot_dir


def test_expand_command_python3_means_venv_and_current_script(
    tmp_path: Path,
) -> None:
    from botmgr.launcher import expand_command

    bot_dir = _bot_dir(tmp_path)
    expanded = expand_command(bot_dir, ("python3", "main.py", "--flag"))
    assert expanded[0].endswith("current/.venv/bin/python")
    assert expanded[1].endswith("current/main.py")
    assert expanded[2] == "--flag"
    # Idempotent: expanding the expanded form changes nothing.
    assert expand_command(bot_dir, expanded) == expanded


def test_expand_command_script_outside_current_is_not_resolved(
    tmp_path: Path,
) -> None:
    from botmgr.launcher import expand_command

    bot_dir = _bot_dir(tmp_path)
    (bot_dir / "current" / "main.py").unlink()
    archive = bot_dir / "releases" / "20261127T010203-ab12"
    archive.mkdir(parents=True)
    (archive / "main.py").write_text("print('archive')\n", encoding="utf-8")
    expanded = expand_command(bot_dir, ("python3", "main.py"))
    # Archives are history, not a script source: the relative path
    # stays as written.
    assert expanded[1] == "main.py"


def test_expand_command_without_venv_keeps_system_python(
    tmp_path: Path,
) -> None:
    from botmgr.launcher import expand_command

    bot_dir = _bot_dir(tmp_path, with_venv=False)
    expanded = expand_command(bot_dir, ("python3", "main.py"))
    assert expanded[0] == "python3"
    assert expanded[1] == str(bot_dir / "current" / "main.py")


def test_expand_command_leaves_other_commands_alone(tmp_path: Path) -> None:
    from botmgr.launcher import expand_command

    bot_dir = _bot_dir(tmp_path)
    assert expand_command(bot_dir, ()) == ()
    assert expand_command(bot_dir, ("node", "main.py")) == ("node", "main.py")
    absolute = ("/usr/bin/python3", "/opt/x.py")
    assert expand_command(bot_dir, absolute) == absolute


def test_expand_command_module_form_expands_interpreter_only(
    tmp_path: Path,
) -> None:
    from botmgr.launcher import expand_command

    bot_dir = _bot_dir(tmp_path)
    expanded = expand_command(bot_dir, ("python3", "-m", "http.server"))
    assert expanded[0].endswith("current/.venv/bin/python")
    assert expanded[1:] == ("-m", "http.server")
