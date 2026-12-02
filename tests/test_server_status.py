from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_app import FakeHelper, invite_and_login, setup_admin

from botmgr.app import AppConfig, create_app


@pytest.fixture()
def env(tmp_path: Path) -> tuple[TestClient, Path]:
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
        yield client, tmp_path


def test_server_status_page_and_api_for_admin(
    env: tuple[TestClient, Path],
) -> None:
    client, root = env
    admin = setup_admin(client, root)
    page = admin.get("/")
    assert page.status_code == 200
    assert "chart-cpu" in page.text
    assert "chart.umd.min.js" in page.text
    legacy = admin.get("/server-status", follow_redirects=False)
    assert legacy.status_code == 303
    assert legacy.headers["location"] == "/"
    assert admin.get("/bots").status_code == 200
    resp = admin.get("/api/server-status?range=1h")
    assert resp.status_code == 200
    data = resp.json()
    assert data["range"] == "1h"
    assert "ts" in data["series"]
    assert "cpu" in data["series"]
    for key in ("24h", "7d", "30d"):
        assert admin.get(f"/api/server-status?range={key}").status_code == 200
    assert admin.get("/api/server-status?range=3h").status_code == 400


def test_server_status_is_admin_only(env: tuple[TestClient, Path]) -> None:
    client, root = env
    admin = setup_admin(client, root)
    guest = invite_and_login(admin, client, "guest@example.com")
    assert guest.get("/api/server-status").status_code in (400, 401, 403)
    # Guests land on the bot list instead of the status page.
    resp = guest.get("/", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"] == "/bots"
    assert guest.get("/bots").status_code == 200
    anon = TestClient(client.app, client=("127.0.0.1", 50000))  # type: ignore[arg-type]
    assert anon.get("/api/server-status").status_code in (400, 401, 403)


def test_nav_shows_server_status_first_for_admin(
    env: tuple[TestClient, Path],
) -> None:
    client, root = env
    admin = setup_admin(client, root)
    page = admin.get("/bots")
    assert page.status_code == 200
    nav = page.text.split("<nav>", 1)[1].split("</nav>", 1)[0]
    assert nav.index('href="/"') < nav.index('href="/bots"')
    guest = invite_and_login(admin, client, "guest2@example.com")
    guest_page = guest.get("/bots")
    guest_nav = guest_page.text.split("<nav>", 1)[1].split("</nav>", 1)[0]
    assert 'href="/"' not in guest_nav
