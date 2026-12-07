"""Execution smoke test for the bot detail page's inline JavaScript.

Python-side checks (ruff, mypy, the API tests) cannot see the
templates' JavaScript at all. A runtime error during page load
kills every later script block on the page — tabs included — while
the HTML and APIs stay perfectly healthy, so this test executes
the rendered page in jsdom (tests/js/bot_detail_smoke.mjs), clicks
every tab, and fails on any synchronous script error.

The test skips itself when node/npm are unavailable or jsdom
cannot be installed, so a sandbox without them never breaks the
suite; CI runners have both.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_app import FakeHelper, create_bot, setup_admin

import botmgr
from botmgr.app import AppConfig, create_app

_SMOKE_SCRIPT = Path(__file__).parent / "js" / "bot_detail_smoke.mjs"
_STATUS_SMOKE_SCRIPT = Path(__file__).parent / "js" / "server_status_smoke.mjs"
_AUDIT_SMOKE_SCRIPT = Path(__file__).parent / "js" / "audit_smoke.mjs"


@pytest.fixture(scope="module")
def node_env(tmp_path_factory: pytest.TempPathFactory) -> Path:
    node = shutil.which("node")
    npm = shutil.which("npm")
    if node is None or npm is None:
        pytest.skip("node/npm not available for the template JS smoke test")
    work = tmp_path_factory.mktemp("jsdom")
    shutil.copy(_SMOKE_SCRIPT, work / "bot_detail_smoke.mjs")
    shutil.copy(_STATUS_SMOKE_SCRIPT, work / "server_status_smoke.mjs")
    shutil.copy(_AUDIT_SMOKE_SCRIPT, work / "audit_smoke.mjs")
    try:
        subprocess.run(
            [npm, "init", "-y"],
            cwd=work,
            capture_output=True,
            timeout=120,
            check=True,
        )
        subprocess.run(
            [npm, "install", "jsdom", "--no-audit", "--no-fund"],
            cwd=work,
            capture_output=True,
            timeout=300,
            check=True,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        pytest.skip(f"jsdom could not be installed: {exc}")
    return work


def test_bot_detail_page_scripts_run_and_tabs_switch(
    node_env: Path, tmp_path: Path
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    app = create_app(
        AppConfig(
            root=root,
            secret="test-secret",
            cookie_secure=False,
            transport_override=FakeHelper(root),
        )
    )
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        admin = setup_admin(client, root)
        create_bot(admin, "alpha")
        page = admin.get("/bots/alpha")
        assert page.status_code == 200, page.status_code
    page_file = tmp_path / "page.html"
    page_file.write_text(page.text, encoding="utf-8")
    package_dir = Path(botmgr.__file__).parent
    proc = subprocess.run(
        ["node", "bot_detail_smoke.mjs", str(page_file), str(package_dir)],
        cwd=node_env,
        check=False,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.stdout.strip(), f"smoke script produced no output: {proc.stderr}"
    verdict = json.loads(proc.stdout.strip().splitlines()[-1])
    assert verdict["ok"], verdict


def test_server_status_page_scripts_run(node_env: Path, tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    app = create_app(
        AppConfig(
            root=root,
            secret="test-secret",
            cookie_secure=False,
            transport_override=FakeHelper(root),
        )
    )
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        admin = setup_admin(client, root)
        page = admin.get("/")
        assert page.status_code == 200, page.status_code
    page_file = tmp_path / "status_page.html"
    page_file.write_text(page.text, encoding="utf-8")
    proc = subprocess.run(
        ["node", "server_status_smoke.mjs", str(page_file)],
        cwd=node_env,
        check=False,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.stdout.strip(), f"smoke script produced no output: {proc.stderr}"
    verdict = json.loads(proc.stdout.strip().splitlines()[-1])
    assert verdict["ok"], verdict


def test_audit_page_pager_and_search(node_env: Path, tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    app = create_app(
        AppConfig(
            root=root,
            secret="test-secret",
            cookie_secure=False,
            transport_override=FakeHelper(root),
        )
    )
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        admin = setup_admin(client, root)
        page = admin.get("/audit")
        assert page.status_code == 200, page.status_code
    page_file = tmp_path / "audit_page.html"
    page_file.write_text(page.text, encoding="utf-8")
    proc = subprocess.run(
        ["node", "audit_smoke.mjs", str(page_file)],
        cwd=node_env,
        check=False,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.stdout.strip(), f"smoke script produced no output: {proc.stderr}"
    verdict = json.loads(proc.stdout.strip().splitlines()[-1])
    assert verdict["ok"], verdict

