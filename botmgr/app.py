"""BotEnclave web application.

Assembles the auth package and the supervision core into the FastAPI app:
dashboard, bot detail (log view + interactive console), user management.
Every bot-addressed route goes through the single `bot_access` dependency,
which is the one place ownership is checked (PLAN sections 3.2 and 2.6);
a startup scan refuses to boot if a bot route lacks it.

Blocking work (helper subprocess calls, file tails) always runs in the
thread pool, never on the event loop.
"""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets as stdlib_secrets
import shlex
import shutil
import signal
import threading
import time
import zoneinfo
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import (
    Depends,
    FastAPI,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.types import ASGIApp, Receive, Scope, Send

logger = logging.getLogger(__name__)

from botmgr import fileops, packages, procident, syspackages
from botmgr.access import AccessConfig, AccessMiddleware
from botmgr.audit import AuditLog, AuditMirror, client_ip_context
from botmgr.auth.deps import AuthBundle, build_auth, init_auth_db
from botmgr.auth.models import User
from botmgr.auth.routes import build_auth_router, setup_token_path
from botmgr.auth.service import AuthService
from botmgr.console import CaptureController
from botmgr.deploy import DeployError, DeployService
from botmgr.envstore import SecretsError, SecretsService
from botmgr.helper import (
    HelperClient,
    HelperError,
    Transport,
    direct_transport,
    sudo_transport,
)
from botmgr.helper_backend import HelperBackend
from botmgr.helperd import BOT_NAME_RE
from botmgr.hostmetrics import RANGES as METRIC_RANGES
from botmgr.hostmetrics import HostMetrics
from botmgr.i18n import STRINGS, normalize_language, translator_for
from botmgr.launcher import LaunchConfig
from botmgr.logtail import LogFollower, read_segment
from botmgr.masking import mask_lines
from botmgr.pythons import (
    SUPPORTED_VERSIONS,
    InstallError,
    default_version,
    detect_interpreters,
    install_python,
    is_supported,
    managed_dir,
)
from botmgr.reconcile import reconcile
from botmgr.secrets import decrypt_text, encrypt_text, load_or_create_cipher
from botmgr.state import RESTART_POLICIES, BotState, InvalidTransition
from botmgr.store import StateStore, StoredBot
from botmgr.supervisor import BusyError, NoCommandError, SecretPendingError, Supervisor
from botmgr.timeutil import (
    DEFAULT_NTP_SERVER,
    configured_tz,
    configured_tz_name,
    format_ts,
    gmt_offset_label,
    ntp_status,
    sntp_server_time,
)
from botmgr.watchdog import Watchdog
from botmgr.webhooks import WebhookSecrets

CSRF_COOKIE = "botenclave_csrf"
CSRF_HEADER = "x-csrf-token"

AUDIT_PAGE_SIZE = 15


def _is_failure_action(action: str) -> bool:
    return action == "login.failure" or action.endswith((".failed", "_failed"))

_NTP_HOST_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def _valid_ntp_server(value: str) -> bool:
    """An NTP server is an IP address or a plain hostname — nothing
    that could smuggle options or whitespace into a query."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return _NTP_HOST_RE.match(value) is not None
AUTH_COOKIE = "botenclave_auth"
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_UPLOAD_FILES = 2000
MAX_WEBHOOK_BYTES = 1024 * 1024

BASE_DIR = Path(__file__).parent
WATCHDOG_INTERVAL_SECONDS = 5.0


@dataclass
class AppConfig:
    root: Path
    secret: str
    cookie_secure: bool = True
    transport: str = "direct"
    helper_entry: str = "/usr/local/lib/botenclave/helper"
    package_dir: Path | None = None
    transport_override: Transport | None = field(default=None, repr=False)
    # Guest quotas (PLAN 3.2); admins are exempt.
    guest_max_bots: int = 5
    guest_max_disk_bytes: int = 1 << 30
    audit_retention_days: int = 180
    bot_runtime: str = "helper"
    # Client allowlist for the panel itself (botmgr.access). The
    # default admits loopback only.
    access: AccessConfig = field(default_factory=AccessConfig)


def authorize(user: User, stored: StoredBot | None) -> StoredBot:
    """The single ownership check. Guests touching another user's bot get
    a 404, so the response never confirms the bot exists."""
    if stored is None:
        raise HTTPException(status_code=404, detail="no such bot")
    if user.is_superuser or stored.owner_id == user.id:
        return stored
    raise HTTPException(status_code=404, detail="no such bot")


def visible_bots(user: User, bots: list[StoredBot]) -> list[StoredBot]:
    if user.is_superuser:
        return bots
    return [b for b in bots if b.owner_id == user.id]


def _format_duration(seconds: float) -> str:
    total = int(seconds)
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {rem // 60}m"
    return f"{rem // 60}m"


def _format_bytes(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


def _uptime_fields(
    state_value: str, identity: procident.ProcessIdentity | None
) -> tuple[float | None, str | None]:
    """(seconds, text) a bot has been continuously running, or
    (None, None) when it is not running (or its process identity is
    unknown). Shared by the status endpoint, the bot list and the
    overview feed so all three report uptime the same way."""
    if state_value != "running" or identity is None:
        return None, None
    ago = procident.started_seconds_ago(identity)
    if ago is None:
        return None, None
    return ago, _format_duration(ago)


def assert_bot_routes_guarded(
    app: FastAPI, guard: object, exempt_paths: frozenset[str] = frozenset()
) -> None:
    """Startup check: every route addressing a bot must depend on the
    guard, so a future route cannot forget the ownership check. Exempt
    paths (the HMAC-signed git webhook) carry their own authentication
    and are listed explicitly by the caller."""

    def walk(dependant: Any) -> list[object]:
        found: list[object] = []
        for dep in dependant.dependencies:
            found.append(dep.call)
            found.extend(walk(dep))
        return found

    for route in app.routes:
        path = getattr(route, "path", "")
        if "{bot_id}" in path and path not in exempt_paths:
            dependant = getattr(route, "dependant", None)
            calls = walk(dependant) if dependant is not None else []
            if guard not in calls:
                raise RuntimeError(
                    f"bot route without ownership guard: {path}"
                )


class _ClientIpMiddleware:
    """ASGI middleware publishing the connection's peer address to
    the audit log's context, so entries written while serving a
    request (HTTP or WebSocket) record where it came from. The peer
    is the direct connection, never a forwarding header: the panel
    is served directly, with no reverse proxy in between."""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in ("http", "websocket"):
            client = scope.get("client")
            token = client_ip_context.set(client[0] if client else "")
            try:
                await self._app(scope, receive, send)
            finally:
                client_ip_context.reset(token)
        else:
            await self._app(scope, receive, send)


def create_app(config: AppConfig) -> FastAPI:
    root = config.root
    root.mkdir(parents=True, exist_ok=True)
    # Bot users must be able to traverse the deployment root to reach
    # their own folders (the same reason bots/ itself is 0711, PLAN 2.4);
    # a private umask would otherwise make every start fail.
    root.chmod(0o711)
    bundle: AuthBundle = build_auth(root, config.secret, config.cookie_secure)
    service = AuthService(bundle)
    store = StateStore(root / "botmgr.db")
    if config.transport_override is not None:
        transport = config.transport_override
    elif config.transport == "sudo":
        transport = sudo_transport(config.helper_entry, root, config.package_dir)
    else:
        transport = direct_transport(root, config.package_dir)
    client = HelperClient(transport)
    secrets_service = SecretsService(root, store, client=client)
    supervisor = Supervisor(
        HelperBackend(client, via_unit=config.bot_runtime == "systemd"),
        store=store,
        env_provider=secrets_service.resolve,
    )
    capture = CaptureController(client)
    usage: dict[str, int] = {}
    watchdog = Watchdog(
        supervisor,
        client,
        capture,
        root,
        usage_sink=lambda bot, n: usage.__setitem__(bot, n),
    )
    audit = AuditLog(root / "audit.log", mirror=AuditMirror(root / "botmgr.db"))
    host_metrics = HostMetrics(root / "botmgr.db", root)

    async def refresh_usage(bot: str) -> None:
        """Re-measure a bot's disk usage after an action that changed
        its files (start, stop, deploy, upload, file edits). Between
        actions the status endpoint serves the last measurement and
        the watchdog re-measures only hourly, so an idle panel costs
        no tree walks."""
        try:
            usage[bot] = await run_in_threadpool(client.disk_usage, bot)
        except Exception:  # noqa: BLE001, S110 - usage is advisory only
            pass

    deploy_service = DeployService(root, store, supervisor, client)
    webhook_secrets = WebhookSecrets(root)
    templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

    def page_context(
        extra: dict[str, Any] | None = None, *, lang: str | None = None
    ) -> dict[str, Any]:
        language = normalize_language(
            lang if lang is not None else store.get_setting("language")
        )
        context: dict[str, Any] = {
            "lang": language,
            "t": translator_for(language),
            "i18n": STRINGS[language],
        }
        if extra:
            context.update(extra)
        return context

    current_user = bundle.current_user
    current_user_optional = bundle.fastapi_users.current_user(
        optional=True, active=True
    )

    async def bot_access(
        bot_id: str, user: User = Depends(current_user)  # type: ignore[arg-type]
    ) -> StoredBot:
        stored = await run_in_threadpool(store.get_bot, bot_id)
        return authorize(user, stored)

    def guest_quota_error(user: User, *, adding_bot: bool = False) -> str | None:
        """Guest quotas (PLAN 3.2): bot count and total disk usage.
        Admins are exempt; memory/RSS stay advisory by design."""
        if user.is_superuser:
            return None
        owned = [b for b in store.load_all() if b.owner_id == user.id]
        if adding_bot and len(owned) >= config.guest_max_bots:
            return f"bot quota reached ({config.guest_max_bots} bots)"
        total = sum(usage.get(b.bot_id, 0) for b in owned)
        if total >= config.guest_max_disk_bytes:
            return "disk quota exceeded"
        return None

    def mask_for(bot: str) -> list[str]:
        try:
            resolution = secrets_service.resolve(bot)
        except SecretsError:
            return []
        if not resolution.env:
            return []
        return list(resolution.env.values())

    def fmt_ts(epoch: float) -> str:
        """Every displayed timestamp: configured zone, one format."""
        return format_ts(epoch, configured_tz(store.get_setting("timezone")))

    def visible_audit(user: User) -> list[dict[str, object]]:
        entries = audit.read_all()
        if not user.is_superuser:
            own = {b.bot_id for b in store.load_all() if b.owner_id == user.id}
            entries = [e for e in entries if e.get("target") in own]
        formatted: list[dict[str, object]] = []
        for entry in entries:
            ts_raw = entry.get("ts")
            ts = float(ts_raw) if isinstance(ts_raw, int | float) else 0.0
            formatted.append({**entry, "time": fmt_ts(ts)})
        return formatted

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):  # type: ignore[no-untyped-def]
        lock_fd = open(root / "manager.lock", "a+")  # noqa: SIM115, ASYNC230
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise RuntimeError(
                "another BotEnclave manager is already running for this root"
            ) from None
        await init_auth_db(bundle)
        if config.audit_retention_days > 0:
            dropped = await run_in_threadpool(
                audit.purge,
                time.time() - config.audit_retention_days * 86400,
            )
            if dropped:
                audit.record("system", "audit.purge", "", f"dropped={dropped}")
        report = await run_in_threadpool(reconcile, supervisor, store, client, capture)
        for bot in report.found_dead:
            audit.record("system", "reconcile.found_dead", bot)
        for stored_bot in store.load_all():
            if not stored_bot.autostart:
                continue
            bot = stored_bot.bot_id
            if supervisor.state(bot) not in (BotState.STOPPED, BotState.ATTENTION):
                continue
            if not deploy_service.command_info(bot)["effective"]:
                # Autostart was on but the command is gone (or was
                # never set): not a failure, just nothing to start.
                audit.record("system", "bot.autostart_skipped", bot, "no launch command")
                continue
            try:
                await run_in_threadpool(supervisor.start, bot)
                audit.record("system", "bot.autostart", bot)
            except Exception as exc:  # noqa: BLE001 - one bot must not block boot
                audit.record("system", "bot.autostart_failed", bot, str(exc))
        if await service.count_users() == 0:
            token_path = setup_token_path(root)
            if not token_path.exists():
                token_path.write_text(
                    stdlib_secrets.token_urlsafe(24), encoding="ascii"
                )
                token_path.chmod(0o600)
            logger.info(
                "first-run setup: open /setup and use the token stored in %s",
                token_path,
            )
        task = asyncio.create_task(_watchdog_loop(watchdog, audit))
        tls_task = asyncio.create_task(_tls_rotation_loop(root, audit, client))
        metrics_task = asyncio.create_task(_metrics_loop(host_metrics))
        app.state.lock_fd = lock_fd
        try:
            yield
        finally:
            task.cancel()
            tls_task.cancel()
            metrics_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            with contextlib.suppress(asyncio.CancelledError):
                await tls_task
            with contextlib.suppress(asyncio.CancelledError):
                await metrics_task
            host_metrics.close()
            store.close()
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            lock_fd.close()

    app = FastAPI(title="BotEnclave", lifespan=lifespan)
    app.add_middleware(AccessMiddleware, config=config.access)
    app.add_middleware(_ClientIpMiddleware)

    @app.middleware("http")
    async def csrf_middleware(request: Request, call_next):  # type: ignore[no-untyped-def]
        # Double-submit cookie on every mutating API call (PLAN 2.5).
        # Login is excluded (no session exists yet; SameSite=Lax plus the
        # JSON content type cover it), as are signed webhooks.
        path = request.url.path
        mutating = request.method in ("POST", "PUT", "PATCH", "DELETE")
        protected = path.startswith(("/api/", "/admin/", "/auth/")) and path != (
            "/auth/login"
        )
        if mutating and protected:
            cookie = request.cookies.get(CSRF_COOKIE)
            header = request.headers.get(CSRF_HEADER)
            if (
                not cookie
                or not header
                or not hmac.compare_digest(cookie, header)
            ):
                return JSONResponse(
                    {"detail": "CSRF token missing or invalid"}, status_code=403
                )
        response = await call_next(request)
        set_cookie = response.headers.get("set-cookie", "")
        if (AUTH_COOKIE in request.cookies or AUTH_COOKIE in set_cookie) and (
            CSRF_COOKIE not in request.cookies
        ):
            response.set_cookie(
                CSRF_COOKIE,
                stdlib_secrets.token_urlsafe(24),
                httponly=False,
                samesite="lax",
                secure=config.cookie_secure,
                path="/",
            )
        return response

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):  # type: ignore[no-untyped-def]
        response = await call_next(request)
        headers = response.headers
        headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        headers.setdefault("X-Content-Type-Options", "nosniff")
        headers.setdefault("X-Frame-Options", "DENY")
        headers.setdefault("Referrer-Policy", "no-referrer")
        # The panel's pages use inline scripts/styles by design; the
        # policy still confines every load and connection to the panel
        # itself (plus its own wss: sockets) and forbids framing.
        headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "font-src 'self' data:; connect-src 'self' wss:; "
            "frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        )
        return response

    async def check_origin(websocket: WebSocket) -> None:
        # CSWSH guard (PLAN 2.5): a present Origin must match the Host.
        origin = websocket.headers.get("origin")
        if origin and urlparse(origin).netloc != websocket.headers.get("host", ""):
            raise HTTPException(status_code=403, detail="origin mismatch")

    app.include_router(
        build_auth_router(
            bundle,
            service,
            audit_sink=audit.record,
            language_sink=lambda lang: store.set_setting("language", lang),
        )
    )

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        # Minimal unauthenticated liveness signal (PLAN 5.2).
        return {"status": "ok"}
    app.mount(
        "/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static"
    )

    # -- pages ---------------------------------------------------------------
    @app.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request, "login.html", page_context())

    @app.get("/setup", response_class=HTMLResponse)
    async def setup_page(request: Request) -> HTMLResponse:
        requested = request.query_params.get("lang")
        return templates.TemplateResponse(
            request,
            "setup.html",
            page_context(lang=requested if requested in STRINGS else None),
        )

    @app.get("/", response_class=HTMLResponse)
    async def root_page(
        request: Request,
        user: User | None = Depends(current_user_optional),
    ) -> Response:
        if user is None:
            if await service.count_users() == 0:
                return RedirectResponse("/setup", status_code=303)
            return RedirectResponse("/login", status_code=303)
        if not user.is_superuser:
            return RedirectResponse("/bots", status_code=303)
        return templates.TemplateResponse(
            request,
            "server_status.html",
            page_context({"user": user}),
        )

    @app.get("/bots", response_class=HTMLResponse)
    async def dashboard(
        request: Request,
        user: User | None = Depends(current_user_optional),
    ) -> Response:
        if user is None:
            if await service.count_users() == 0:
                return RedirectResponse("/setup", status_code=303)
            return RedirectResponse("/login", status_code=303)
        bots = visible_bots(user, store.load_all())
        rows: list[dict[str, object]] = []
        for b in bots:
            state_value = supervisor.state(b.bot_id).value
            _seconds, uptime_text = _uptime_fields(state_value, b.identity)
            disk = usage.get(b.bot_id)
            rows.append(
                {
                    "id": b.bot_id,
                    "state": state_value,
                    "secret_backend": b.secret_backend,
                    "dotenv_mode": b.dotenv_mode,
                    "has_command": bool(
                        deploy_service.command_info(b.bot_id)["effective"]
                    ),
                    "disk_text": _format_bytes(disk) if disk is not None else None,
                    "uptime_text": uptime_text,
                }
            )
        return templates.TemplateResponse(
            request,
            "dashboard.html",
            page_context({"user": user, "bots": rows}),
        )

    @app.get("/bots/{bot_id}", response_class=HTMLResponse)
    async def bot_detail(
        request: Request,
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> HTMLResponse:
        state = supervisor.state(stored.bot_id)
        active = store.active_release(stored.bot_id)
        uptime_text: str | None = None
        if state.value == "running" and stored.identity is not None:
            ago = procident.started_seconds_ago(stored.identity)
            if ago is not None:
                uptime_text = _format_duration(ago)
        return templates.TemplateResponse(
            request,
            "bot_detail.html",
            page_context({
                "user": user,
                "bot": stored.bot_id,
                "state": state.value,
                "release_id": active.release_id if active else None,
                "disk_text": _format_bytes(usage.get(stored.bot_id, 0)),
                "uptime_text": uptime_text,
            }),
        )

    @app.get("/users", response_class=HTMLResponse)
    async def users_page(
        request: Request, admin: User = Depends(bundle.current_admin)  # type: ignore[arg-type]
    ) -> HTMLResponse:
        users = await service.list_users()
        return templates.TemplateResponse(
            request, "users.html", page_context({"user": admin, "users": users})
        )

    @app.get("/account", response_class=HTMLResponse)
    async def account_page(
        request: Request, user: User = Depends(current_user)  # type: ignore[arg-type]
    ) -> HTMLResponse:
        return templates.TemplateResponse(
            request, "account.html", page_context({"user": user})
        )

    @app.get("/settings", response_class=HTMLResponse)
    async def settings_page(
        request: Request, admin: User = Depends(bundle.current_admin)  # type: ignore[arg-type]
    ) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            "settings.html",
            page_context({
                "user": admin,
                "timezone": configured_tz_name(store.get_setting("timezone")),
                "timezones": [
                    (name, gmt_offset_label(name))
                    for name in sorted(zoneinfo.available_timezones())
                ],
                "ntp_server": store.get_setting("ntp_server") or DEFAULT_NTP_SERVER,
                "bot_runtime": config.bot_runtime,
            }),
        )

    @app.post("/api/settings")
    async def update_settings(
        body: dict[str, Any], admin: User = Depends(bundle.current_admin)  # type: ignore[arg-type]
    ) -> dict[str, str]:
        language = body.get("language")
        timezone = body.get("timezone")
        ntp_server = body.get("ntp_server")
        if language is None and timezone is None and ntp_server is None:
            raise HTTPException(
                status_code=400, detail="nothing to update"
            )
        if language is not None:
            if language not in STRINGS:
                raise HTTPException(
                    status_code=400, detail="unsupported language"
                )
            store.set_setting("language", str(language))
            audit.record(admin.email, "settings.language", "", str(language))
        if timezone is not None:
            name = str(timezone)
            try:
                zoneinfo.ZoneInfo(name)
            except (zoneinfo.ZoneInfoNotFoundError, ValueError):
                raise HTTPException(
                    status_code=400, detail="unknown timezone"
                ) from None
            store.set_setting("timezone", name)
            audit.record(admin.email, "settings.timezone", "", name)
        if ntp_server is not None:
            server = str(ntp_server).strip()
            if not _valid_ntp_server(server):
                raise HTTPException(
                    status_code=400, detail="invalid NTP server"
                )
            store.set_setting("ntp_server", server)
            audit.record(admin.email, "settings.ntp_server", "", server)
        return {
            "status": "ok",
            "language": store.get_setting("language") or "en",
            "timezone": configured_tz_name(store.get_setting("timezone")),
            "ntp_server": store.get_setting("ntp_server") or DEFAULT_NTP_SERVER,
        }

    @app.post("/api/settings/ntp-sync")
    async def ntp_sync(
        admin: User = Depends(bundle.current_admin),  # type: ignore[arg-type]
    ) -> dict[str, object]:
        host = store.get_setting("ntp_server") or DEFAULT_NTP_SERVER
        server_time = await run_in_threadpool(sntp_server_time, host)
        if server_time is None:
            raise HTTPException(
                status_code=502, detail="could not reach the NTP server"
            )
        offset_ms = (server_time - time.time()) * 1000.0
        try:
            await run_in_threadpool(client.set_system_time, server_time)
        except HelperError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from None
        audit.record(
            admin.email,
            "settings.ntp_sync",
            "",
            f"server={host} offset_ms={offset_ms:.0f}",
        )
        return {
            "status": "ok",
            "time": fmt_ts(time.time()),
            "timezone": configured_tz_name(store.get_setting("timezone")),
        }

    @app.get("/server-status")
    async def server_status_redirect(
        admin: User = Depends(bundle.current_admin),  # type: ignore[arg-type]
    ) -> RedirectResponse:
        return RedirectResponse("/", status_code=303)

    @app.get("/api/server-status")
    async def server_status_api(
        admin: User = Depends(bundle.current_admin),  # type: ignore[arg-type]
        range_key: str = Query(default="1h", alias="range"),
    ) -> dict[str, Any]:
        if range_key not in METRIC_RANGES:
            raise HTTPException(status_code=400, detail="unknown range")
        current = await run_in_threadpool(host_metrics.current)
        series = await run_in_threadpool(host_metrics.history, range_key)
        return {"current": current, "range": range_key, "series": series}

    @app.get("/api/time")
    async def time_info(
        user: User = Depends(current_user),  # type: ignore[arg-type]
    ) -> dict[str, object]:
        now = time.time()
        return {
            "time": fmt_ts(now),
            "epoch": now,
            "timezone": configured_tz_name(store.get_setting("timezone")),
            "ntp": await run_in_threadpool(ntp_status),
        }

    # -- bot API ---------------------------------------------------------------
    @app.get("/api/bots")
    async def list_bots(user: User = Depends(current_user)) -> list[dict[str, object]]:  # type: ignore[arg-type]
        bots = visible_bots(user, store.load_all())
        rows: list[dict[str, object]] = []
        for b in bots:
            state_value = supervisor.state(b.bot_id).value
            uptime_seconds, uptime_text = _uptime_fields(state_value, b.identity)
            disk = usage.get(b.bot_id)
            rows.append(
                {
                    "id": b.bot_id,
                    "state": state_value,
                    "secret_backend": b.secret_backend,
                    "dotenv_mode": b.dotenv_mode,
                    "disk_bytes": disk,
                    "disk_text": _format_bytes(disk) if disk is not None else None,
                    "uptime_seconds": uptime_seconds,
                    "uptime_text": uptime_text,
                }
            )
        return rows

    @app.post("/api/bots")
    async def create_bot(
        body: dict[str, Any], user: User = Depends(current_user)  # type: ignore[arg-type]
    ) -> dict[str, str]:
        name = body.get("name")
        command = body.get("command")
        if not isinstance(name, str) or not BOT_NAME_RE.match(name):
            raise HTTPException(status_code=400, detail="invalid bot name")
        # The launch command is optional at creation: a bot can be
        # registered first and given a command later (after its files
        # are uploaded and installed). It simply cannot start until
        # then; the supervisor enforces that.
        if command is None:
            command = []
        if not isinstance(command, list) or not all(
            isinstance(part, str) for part in command
        ):
            raise HTTPException(status_code=400, detail="command must be a list of strings")
        existing = store.get_bot(name)
        if existing is not None:
            if user.is_superuser or existing.owner_id == user.id:
                raise HTTPException(status_code=409, detail="bot already exists")
            # Another user's bot: answer exactly like a validation
            # failure so the name's existence is not confirmed.
            raise HTTPException(status_code=400, detail="invalid bot name")
        quota = guest_quota_error(user, adding_bot=True)
        if quota is not None:
            raise HTTPException(status_code=403, detail=quota)
        python_version = body.get("python_version")
        if python_version is not None and not is_supported(python_version):
            raise HTTPException(
                status_code=400,
                detail=f"unsupported Python version: {python_version!r}",
            )

        def do_create() -> None:
            if python_version is not None:
                install_python(python_version, root)
            client.create_user(name)
            client.ensure_layout(name)
            supervisor.register(
                name,
                LaunchConfig(
                    command=tuple(command),
                    cwd=str(root / "bots" / name / "current"),
                    env={},
                ),
                owner_id=user.id,
            )
            if python_version is not None:
                store.set_python_version(name, python_version)

        try:
            await run_in_threadpool(do_create)
        except InstallError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from None
        audit.record(user.email, "bot.create", name)
        return {"id": name, "state": "stopped"}

    @app.delete("/api/bots/{bot_id}")
    async def delete_bot(
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, str]:
        bot = stored.bot_id

        def do_delete() -> None:
            if supervisor.state(bot).value not in ("stopped", "attention"):
                with contextlib.suppress(Exception):
                    supervisor.stop(bot)
            # System teardown first, registration last: if the file
            # or user removal fails, the bot stays registered and
            # visible so the operator can retry, instead of leaving
            # an orphaned tree that the next bot with the same name
            # would silently inherit.
            client.delete_bot_files(bot)
            client.delete_user(bot)
            supervisor.unregister(bot)
            store.remove_bot(bot)
            secrets_service.delete(bot)
            webhook_secrets.delete(bot)

        await run_in_threadpool(do_delete)
        audit.record(user.email, "bot.delete", bot)
        return {"status": "ok"}

    @app.post("/api/bots/{bot_id}/start")
    async def start_bot(
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, str]:
        quota = guest_quota_error(user)
        if quota is not None:
            raise HTTPException(status_code=403, detail=quota)
        try:
            await run_in_threadpool(supervisor.start, stored.bot_id)
        except BusyError:
            raise HTTPException(status_code=409, detail="operation in progress") from None
        except InvalidTransition:
            raise HTTPException(status_code=409, detail="bot cannot be started now") from None
        except NoCommandError:
            raise HTTPException(
                status_code=400,
                detail="no launch command is set for this bot",
            ) from None
        except SecretPendingError:
            audit.record(user.email, "bot.start.secret_pending", stored.bot_id)
            return {"state": "secret-pending"}
        audit.record(user.email, "bot.start", stored.bot_id)
        await refresh_usage(stored.bot_id)
        return {"state": supervisor.state(stored.bot_id).value}

    @app.post("/api/bots/{bot_id}/stop")
    async def stop_bot(
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, str]:
        try:
            await run_in_threadpool(supervisor.stop, stored.bot_id)
        except BusyError:
            raise HTTPException(status_code=409, detail="operation in progress") from None
        except InvalidTransition:
            raise HTTPException(status_code=409, detail="bot cannot be stopped now") from None
        audit.record(user.email, "bot.stop", stored.bot_id)
        await refresh_usage(stored.bot_id)
        return {"state": supervisor.state(stored.bot_id).value}

    @app.get("/api/bots/{bot_id}/log")
    async def bot_log(
        lines: int = 200,
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        path = root / "bots" / stored.bot_id / "logs" / "console.log"
        segment, _end = await run_in_threadpool(
            read_segment,
            path,
            stored.log_from_offset,
            max(1, min(lines, 2000)),
        )
        return {"lines": mask_lines(segment, mask_for(stored.bot_id))}

    @app.post("/api/bots/{bot_id}/console/run-file")
    async def console_run_file(
        payload: dict[str, object],
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, str]:
        """Run one file from current/ in the bot's operator shell (for
        install scripts). The command is typed into the shell session;
        its output is watched there, in the console's shell view."""
        bot = stored.bot_id
        rel = payload.get("path")
        if not isinstance(rel, str) or not rel:
            raise HTTPException(status_code=400, detail="path is required")
        args = payload.get("args", "")
        if not isinstance(args, str):
            raise HTTPException(status_code=400, detail="args must be a string")
        preview = payload.get("preview", False)
        if not isinstance(preview, bool):
            raise HTTPException(status_code=400, detail="preview must be a boolean")
        try:
            command = await run_in_threadpool(
                client.shell_run, bot, rel, args, preview
            )
        except HelperError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        if not preview:
            audit.record(user.email, "console.run_file", bot, rel)
        return {"command": command}

    # -- environment / secrets (values are never re-displayed, PLAN 3.3) -------
    @app.get("/api/bots/{bot_id}/env")
    async def get_env(
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        return {
            "backend": stored.secret_backend,
            "keys": secrets_service.keys(stored.bot_id),
            "dotenv_mode": stored.dotenv_mode,
        }

    @app.put("/api/bots/{bot_id}/env")
    async def put_env(
        body: dict[str, Any],
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        bot = stored.bot_id
        env = body.get("env")
        backend = body.get("backend", stored.secret_backend)
        if (
            not isinstance(env, dict)
            or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in env.items()
            )
            or not isinstance(backend, str)
        ):
            raise HTTPException(status_code=400, detail="env must be an object of strings")
        warnings: list[str] = []
        token = env.get("DISCORD_TOKEN")
        bot_identity: dict[str, str] | None = None
        if token:
            digest = secrets_service.fingerprint(token)
            other = store.token_hash_owner(digest)
            if other is not None and other != bot:
                warnings.append(
                    f"the same DISCORD_TOKEN is already registered to bot '{other}'"
                )
            bot_identity = await _verify_discord_token(token)
            if bot_identity is None:
                warnings.append("DISCORD_TOKEN could not be verified with Discord")
        try:
            await run_in_threadpool(secrets_service.set_env, bot, env, backend)
        except SecretsError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        audit.record(
            user.email,
            "env.update",
            bot,
            f"backend={backend} keys={len(env)}",
        )
        return {"status": "ok", "warnings": warnings, "bot_identity": bot_identity}

    @app.delete("/api/bots/{bot_id}/env/{key}")
    async def delete_env_key(
        key: str,
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        bot = stored.bot_id
        if key not in secrets_service.keys(bot):
            raise HTTPException(status_code=404, detail="no such key")
        try:
            remaining = await run_in_threadpool(
                secrets_service.remove_key, bot, key
            )
        except SecretsError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        audit.record(user.email, "env.remove_key", bot, f"key={key}")
        return {"status": "ok", "keys": remaining}

    @app.post("/api/bots/{bot_id}/dotenv-mode")
    async def set_dotenv_mode(
        body: dict[str, Any],
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        enabled = body.get("enabled")
        if not isinstance(enabled, bool):
            raise HTTPException(status_code=400, detail="enabled must be a boolean")
        store.set_dotenv_mode(stored.bot_id, enabled)
        audit.record(
            user.email, "env.dotenv_mode", stored.bot_id, f"enabled={enabled}"
        )
        return {"dotenv_mode": enabled}

    # -- deploy / releases -------------------------------------------------------
    @app.post("/api/bots/{bot_id}/deploy/git")
    async def deploy_git(
        body: dict[str, Any],
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        quota = guest_quota_error(user)
        if quota is not None:
            raise HTTPException(status_code=403, detail=quota)
        bot = stored.bot_id
        url = body.get("url")
        branch = body.get("branch")
        if not isinstance(url, str) or not (
            branch is None or isinstance(branch, str)
        ):
            raise HTTPException(status_code=400, detail="url and branch required")
        cipher = load_or_create_cipher(root)
        url_enc = encrypt_text(cipher, url)
        try:
            result = await run_in_threadpool(
                deploy_service.deploy_git,
                bot,
                url,
                branch,
                url_enc=url_enc,
            )
        except DeployError as exc:
            audit.record(user.email, "deploy.git.failed", bot, _safe_detail(exc))
            raise HTTPException(status_code=400, detail=str(exc)) from None
        audit.record(user.email, "deploy.git", bot, f"release={result.release_id}")
        await refresh_usage(bot)
        return {
            "release_id": result.release_id,
            "entry": result.entry,
            "state": result.state,
        }

    @app.post("/api/bots/{bot_id}/deploy/upload")
    async def deploy_upload(
        file: UploadFile = File(...),
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        quota = guest_quota_error(user)
        if quota is not None:
            raise HTTPException(status_code=403, detail=quota)
        bot = stored.bot_id
        filename = Path(file.filename or "upload.zip").name
        tmp_dir = root / "tmp"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        tmp_path = tmp_dir / f"upload-{stdlib_secrets.token_hex(6)}.zip"
        data = bytearray()
        size = 0
        too_large = False
        # Past the cap the body is still drained (up to a bound), so the
        # 413 reaches the client instead of a connection cut mid-upload.
        while chunk := await file.read(65536):
            size += len(chunk)
            if size > MAX_UPLOAD_BYTES:
                too_large = True
            if not too_large:
                data += chunk
            if size > 4 * MAX_UPLOAD_BYTES:
                break
        if too_large:
            raise HTTPException(status_code=413, detail="upload too large")
        await run_in_threadpool(tmp_path.write_bytes, bytes(data))
        try:
            result = await run_in_threadpool(
                deploy_service.deploy_zip, bot, tmp_path, filename
            )
        except DeployError as exc:
            audit.record(user.email, "deploy.upload.failed", bot, _safe_detail(exc))
            raise HTTPException(status_code=400, detail=str(exc)) from None
        finally:
            tmp_path.unlink(missing_ok=True)
        audit.record(user.email, "deploy.upload", bot, f"release={result.release_id}")
        await refresh_usage(bot)
        return {
            "release_id": result.release_id,
            "entry": result.entry,
            "state": result.state,
        }

    @app.post("/api/bots/{bot_id}/files/upload-tree")
    async def upload_tree(
        files: list[UploadFile] = File(...),
        paths: str = Form(...),
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        """Upload individual files or a whole folder into current/.

        Unlike the zip deploy (an immutable release), these files land
        in the bot's working directory, where install scripts and
        hand-placed code live. The browser supplies each file's
        relative path (a folder pick provides webkitRelativePath
        values); every path is validated with the file manager's rules
        before anything is staged."""
        quota = guest_quota_error(user)
        if quota is not None:
            raise HTTPException(status_code=403, detail=quota)
        bot = stored.bot_id
        try:
            rel_paths = json.loads(paths)
        except ValueError:
            raise HTTPException(
                status_code=400, detail="paths must be a JSON list"
            ) from None
        if (
            not isinstance(rel_paths, list)
            or len(rel_paths) != len(files)
            or not (1 <= len(files) <= MAX_UPLOAD_FILES)
        ):
            raise HTTPException(
                status_code=400, detail="files and paths do not line up"
            )
        staged: list[tuple[list[str], UploadFile]] = []
        for rel, upload in zip(rel_paths, files, strict=True):
            if not isinstance(rel, str):
                raise HTTPException(status_code=400, detail="paths must be strings")
            try:
                parts = fileops._split(rel)
            except fileops.FileOpError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from None
            if not parts:
                raise HTTPException(status_code=400, detail="a file path is required")
            staged.append((parts, upload))
        tmp_dir = root / "tmp"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        stage_dir = tmp_dir / f"tree-{stdlib_secrets.token_hex(6)}"
        stage_dir.mkdir()
        total = 0
        too_large = False
        try:
            for parts, upload in staged:
                data = bytearray()
                while chunk := await upload.read(65536):
                    total += len(chunk)
                    if total > MAX_UPLOAD_BYTES:
                        too_large = True
                    if not too_large:
                        data += chunk
                    if total > 4 * MAX_UPLOAD_BYTES:
                        break
                if too_large:
                    if total > 4 * MAX_UPLOAD_BYTES:
                        break
                    continue
                dest = stage_dir.joinpath(*parts)
                dest.parent.mkdir(parents=True, exist_ok=True)
                await run_in_threadpool(dest.write_bytes, bytes(data))
            if too_large:
                raise HTTPException(status_code=413, detail="upload too large")
            result = await run_in_threadpool(client.install_tree, bot, str(stage_dir))
        except HelperError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        finally:
            shutil.rmtree(stage_dir, ignore_errors=True)
        audit.record(user.email, "files.upload_tree", bot, f"files={result['files']}")
        await refresh_usage(bot)
        return {"files": result["files"], "bytes": result["bytes"]}

    @app.get("/api/bots/{bot_id}/releases")
    async def list_releases(
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> list[dict[str, object]]:
        return [
            {
                "release_id": r.release_id,
                "source_ref": r.source_ref,
                "created_at": r.created_at,
                "active": r.active,
                "comment": r.comment,
            }
            for r in deploy_service.releases(stored.bot_id)
        ]

    @app.get("/api/bots/{bot_id}/releases/save-state")
    async def release_save_state(
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        return await run_in_threadpool(
            deploy_service.save_state, stored.bot_id
        )

    @app.post("/api/bots/{bot_id}/releases/save")
    async def release_save(
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, str]:
        quota = guest_quota_error(user)
        if quota is not None:
            raise HTTPException(status_code=403, detail=quota)
        bot = stored.bot_id
        try:
            record = await run_in_threadpool(deploy_service.save_release, bot)
        except DeployError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        audit.record(user.email, "deploy.release_save", bot, f"release={record.release_id}")
        return {"release_id": record.release_id}

    @app.get("/api/bots/{bot_id}/releases/{release_id}/log")
    async def release_log(
        release_id: str,
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, str]:
        known = {r.release_id for r in deploy_service.releases(stored.bot_id)}
        if release_id not in known:
            raise HTTPException(status_code=404, detail="no such release")
        log = await run_in_threadpool(
            deploy_service.deploy_log, stored.bot_id, release_id
        )
        masked = mask_lines(log.splitlines(), mask_for(stored.bot_id))
        return {"log": "\n".join(masked)}

    @app.post("/api/bots/{bot_id}/rollback")
    async def rollback(
        payload: dict[str, object],
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        quota = guest_quota_error(user)
        if quota is not None:
            raise HTTPException(status_code=403, detail=quota)
        bot = stored.bot_id
        release_id = payload.get("release_id")
        if not isinstance(release_id, str) or not release_id:
            raise HTTPException(status_code=400, detail="release_id is required")
        try:
            result = await run_in_threadpool(
                deploy_service.rollback, bot, release_id
            )
        except DeployError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        audit.record(user.email, "deploy.rollback", bot, f"release={result.release_id}")
        return {
            "release_id": result.release_id,
            "entry": result.entry,
            "state": result.state,
        }

    @app.put("/api/bots/{bot_id}/releases/{release_id}/comment")
    async def release_comment(
        release_id: str,
        payload: dict[str, object],
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, str]:
        bot = stored.bot_id
        comment = payload.get("comment")
        if not isinstance(comment, str) or len(comment.strip()) > 500:
            raise HTTPException(
                status_code=400,
                detail="comment must be a string of at most 500 characters",
            )
        if store.get_release(bot, release_id) is None:
            raise HTTPException(status_code=404, detail="no such release")
        store.set_release_comment(bot, release_id, comment.strip())
        audit.record(
            user.email, "deploy.release_comment", bot, f"release={release_id}"
        )
        return {"release_id": release_id, "comment": comment.strip()}

    # -- extra packages --------------------------------------------------------------
    def _require_venv(bot: str) -> None:
        venv_python = root / "bots" / bot / "current" / ".venv" / "bin" / "python"
        if not venv_python.exists():
            raise HTTPException(
                status_code=400,
                detail="this bot has no virtual environment yet; deploy first",
            )

    # -- package installs: background jobs with a live log ----------------------
    # Installs can run for minutes (a sysroot rebuild fetches indexes
    # and packages), so the mutating package routes start a background
    # job and the panel polls the install-log endpoint for streamed
    # output instead of holding one request open until it finishes.
    _install_jobs: dict[tuple[str, str], dict[str, Any]] = {}
    _install_lock = threading.Lock()
    _INSTALL_LOG_CAP = 200_000

    def _start_install_job(
        bot: str, kind: str, work: Callable[[Callable[[str], None]], bool]
    ) -> bool:
        """Start work(emit) on a thread; False when one is already
        running for this bot and kind."""
        key = (bot, kind)
        with _install_lock:
            current = _install_jobs.get(key)
            if current is not None and current["running"]:
                return False
            job: dict[str, Any] = {"running": True, "ok": None, "chunks": []}
            _install_jobs[key] = job

        def emit(text: str) -> None:
            with _install_lock:
                chunks: list[str] = job["chunks"]
                chunks.append(text)
                total = sum(len(chunk) for chunk in chunks)
                while total > _INSTALL_LOG_CAP and len(chunks) > 1:
                    total -= len(chunks.pop(0))

        def runner() -> None:
            ok = False
            try:
                ok = work(emit)
            except Exception as exc:  # noqa: BLE001 - reported in the log
                emit(f"\n{exc}\n")
            with _install_lock:
                job["running"] = False
                job["ok"] = ok

        threading.Thread(target=runner, daemon=True).start()
        return True

    def _refresh_usage_sync(bot: str) -> None:
        try:
            usage[bot] = client.disk_usage(bot)
        except Exception:  # noqa: BLE001, S110 - usage is advisory only
            pass

    @app.get("/api/bots/{bot_id}/install-log")
    async def install_log(
        kind: str,
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        if kind not in ("pip", "sys"):
            raise HTTPException(status_code=400, detail="unknown install kind")
        with _install_lock:
            job = _install_jobs.get((stored.bot_id, kind))
            if job is None:
                return {"running": False, "ok": None, "output": ""}
            return {
                "running": bool(job["running"]),
                "ok": job["ok"],
                "output": "".join(job["chunks"]),
            }

    @app.delete("/api/bots/{bot_id}/install-log")
    async def install_log_clear(
        kind: str,
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        if kind not in ("pip", "sys"):
            raise HTTPException(status_code=400, detail="unknown install kind")
        with _install_lock:
            job = _install_jobs.get((stored.bot_id, kind))
            if job is not None and not job["running"]:
                _install_jobs.pop((stored.bot_id, kind), None)
        return {"cleared": True}

    @app.get("/api/bots/{bot_id}/packages")
    async def packages_list(
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        bot = stored.bot_id
        venv = root / "bots" / bot / "current" / ".venv"
        installed: list[dict[str, str]] = []
        if (venv / "bin" / "python").exists():
            installed = await run_in_threadpool(
                packages.list_installed, client, bot
            )
        return {"extras": store.list_packages(bot), "installed": installed}

    @app.post("/api/bots/{bot_id}/packages")
    async def packages_install(
        payload: dict[str, object],
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        quota = guest_quota_error(user)
        if quota is not None:
            raise HTTPException(status_code=403, detail=quota)
        bot = stored.bot_id
        try:
            specs = [
                packages.validate_spec(part)
                for part in packages.split_specs(str(payload.get("spec", "")))
            ]
        except packages.PackageError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        if not specs:
            raise HTTPException(status_code=400, detail="no package specified")
        _require_venv(bot)
        email = user.email

        def work(emit: Callable[[str], None]) -> bool:
            for spec in specs:
                ok, output = packages.install(client, bot, spec, emit=emit)
                if not ok:
                    emit(f"\n{spec}: {output or 'pip install failed'}\n")
                    return False
                store.add_package(bot, spec)
                audit.record(email, "package.install", bot, spec)
            _refresh_usage_sync(bot)
            return True

        if not _start_install_job(bot, "pip", work):
            raise HTTPException(
                status_code=409, detail="an install is already running"
            )
        return {"started": True, "specs": specs}

    @app.delete("/api/bots/{bot_id}/packages")
    async def packages_remove(
        payload: dict[str, object],
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        quota = guest_quota_error(user)
        if quota is not None:
            raise HTTPException(status_code=403, detail=quota)
        bot = stored.bot_id
        try:
            spec = packages.validate_spec(str(payload.get("spec", "")))
        except packages.PackageError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        _require_venv(bot)
        email = user.email

        def work(emit: Callable[[str], None]) -> bool:
            ok, output = packages.uninstall(client, bot, spec, emit=emit)
            if not ok:
                emit(f"\n{output or 'pip uninstall failed'}\n")
                return False
            store.remove_package(bot, spec)
            audit.record(email, "package.remove", bot, spec)
            _refresh_usage_sync(bot)
            return True

        if not _start_install_job(bot, "pip", work):
            raise HTTPException(
                status_code=409, detail="an install is already running"
            )
        return {"started": True, "spec": spec}

    # -- system packages -------------------------------------------------------------
    @app.get("/api/bots/{bot_id}/syspackages")
    async def syspackages_list(
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        bot = stored.bot_id
        return {
            "declared": store.list_syspackages(bot),
            "installed": syspackages.list_installed(root, bot),
        }

    @app.post("/api/bots/{bot_id}/syspackages")
    async def syspackages_install(
        payload: dict[str, object],
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        quota = guest_quota_error(user)
        if quota is not None:
            raise HTTPException(status_code=403, detail=quota)
        bot = stored.bot_id
        try:
            names = [
                syspackages.validate_name(part)
                for part in syspackages.split_names(str(payload.get("spec", "")))
            ]
        except syspackages.SyspackageError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        if not names:
            raise HTTPException(status_code=400, detail="no package specified")
        declared = sorted(set(store.list_syspackages(bot)) | set(names))
        email = user.email

        def work(emit: Callable[[str], None]) -> bool:
            client.ensure_layout(bot)
            ok, output = syspackages.rebuild(root, bot, declared, emit=emit)
            if not ok:
                emit(f"\n{output or 'system package install failed'}\n")
                return False
            for name in names:
                store.add_syspackage(bot, name)
                audit.record(email, "syspackage.install", bot, name)
            _refresh_usage_sync(bot)
            return True

        if not _start_install_job(bot, "sys", work):
            raise HTTPException(
                status_code=409, detail="an install is already running"
            )
        return {"started": True, "names": names}

    @app.delete("/api/bots/{bot_id}/syspackages")
    async def syspackages_remove(
        payload: dict[str, object],
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        quota = guest_quota_error(user)
        if quota is not None:
            raise HTTPException(status_code=403, detail=quota)
        bot = stored.bot_id
        try:
            name = syspackages.validate_name(str(payload.get("spec", "")))
        except syspackages.SyspackageError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        declared = [n for n in store.list_syspackages(bot) if n != name]
        email = user.email

        def work(emit: Callable[[str], None]) -> bool:
            client.ensure_layout(bot)
            ok, output = syspackages.rebuild(root, bot, declared, emit=emit)
            if not ok:
                emit(f"\n{output or 'system package removal failed'}\n")
                return False
            store.remove_syspackage(bot, name)
            audit.record(email, "syspackage.remove", bot, name)
            _refresh_usage_sync(bot)
            return True

        if not _start_install_job(bot, "sys", work):
            raise HTTPException(
                status_code=409, detail="an install is already running"
            )
        return {"started": True, "name": name}

    # -- launch command --------------------------------------------------------------
    @app.get("/api/bots/{bot_id}/command")
    async def command_get(
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        return deploy_service.command_info(stored.bot_id)

    @app.put("/api/bots/{bot_id}/command")
    async def command_put(
        payload: dict[str, object],
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        bot = stored.bot_id
        raw = str(payload.get("command", ""))
        try:
            parts = shlex.split(raw)
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail=f"cannot parse command: {exc}"
            ) from None
        if not parts or not parts[0].strip():
            raise HTTPException(status_code=400, detail="command is empty")
        store.set_command_override(bot, parts)
        await run_in_threadpool(deploy_service.apply_command, bot)
        audit.record(user.email, "bot.command", bot, shlex.join(parts))
        return deploy_service.command_info(bot)

    @app.delete("/api/bots/{bot_id}/command")
    async def command_reset(
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        bot = stored.bot_id
        store.set_command_override(bot, None)
        await run_in_threadpool(deploy_service.apply_command, bot)
        audit.record(user.email, "bot.command_reset", bot, "")
        return deploy_service.command_info(bot)

    # -- restart policy and autostart ------------------------------------------------
    @app.get("/api/bots/{bot_id}/restart-policy")
    async def restart_policy_get(
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        return {"policy": stored.restart_policy}

    @app.put("/api/bots/{bot_id}/restart-policy")
    async def restart_policy_put(
        payload: dict[str, object],
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        bot = stored.bot_id
        policy = payload.get("policy")
        if policy not in RESTART_POLICIES:
            raise HTTPException(
                status_code=400,
                detail=f"policy must be one of {', '.join(RESTART_POLICIES)}",
            )
        store.set_restart_policy(bot, str(policy))
        with contextlib.suppress(Exception):
            supervisor.set_restart_policy(bot, str(policy))
        audit.record(user.email, "bot.restart_policy", bot, str(policy))
        return {"policy": policy}

    def python_choices() -> dict[str, object]:
        installed = [
            i.version for i in detect_interpreters(managed_dir(root))
        ]
        return {
            "default": default_version(),
            "installed": installed,
            "installable": [
                v for v in SUPPORTED_VERSIONS if v not in installed
            ],
        }

    @app.get("/api/pythons")
    async def pythons_list(
        user: User = Depends(current_user),  # type: ignore[arg-type]
    ) -> dict[str, object]:
        return python_choices()

    @app.get("/api/bots/{bot_id}/python-version")
    async def python_version_get(
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        return {"version": stored.python_version, **python_choices()}

    @app.put("/api/bots/{bot_id}/python-version")
    async def python_version_put(
        payload: dict[str, object],
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        bot = stored.bot_id
        raw = payload.get("version")
        version: str | None = None
        if raw is not None:
            if not is_supported(raw):
                raise HTTPException(
                    status_code=400,
                    detail=f"unsupported Python version: {raw!r}",
                )
            assert isinstance(raw, str)
            version = raw
            try:
                await run_in_threadpool(install_python, version, root)
            except InstallError as exc:
                raise HTTPException(
                    status_code=502, detail=str(exc)
                ) from None
        store.set_python_version(bot, version)
        audit.record(user.email, "bot.python_version", bot, str(version or ""))
        return {"version": version}

    @app.get("/api/bots/{bot_id}/autostart")
    async def autostart_get(
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        return {"autostart": stored.autostart}

    @app.put("/api/bots/{bot_id}/autostart")
    async def autostart_put(
        payload: dict[str, object],
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        bot = stored.bot_id
        enabled = payload.get("autostart")
        if not isinstance(enabled, bool):
            raise HTTPException(status_code=400, detail="autostart must be a boolean")
        if enabled and not deploy_service.command_info(bot)["effective"]:
            raise HTTPException(
                status_code=400,
                detail="autostart needs a launch command; set one first",
            )
        store.set_autostart(bot, enabled)
        audit.record(user.email, "bot.autostart", bot, str(enabled).lower())
        return {"autostart": enabled}

    # -- live status (polled every second by the bot page) ---------------------------
    @app.get("/api/bots/{bot_id}/status")
    async def bot_status(
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        bot = stored.bot_id
        state = supervisor.state(bot)
        uptime_seconds: float | None = None
        uptime_text: str | None = None
        if state.value == "running" and stored.identity is not None:
            uptime_seconds = procident.started_seconds_ago(stored.identity)
            if uptime_seconds is not None:
                uptime_text = _format_duration(uptime_seconds)
        # Disk usage is measured on actions (and hourly by the
        # watchdog), not per poll: this endpoint is hit every second
        # while the page is open, and a tree walk per poll is exactly
        # the churn the action-based refresh exists to avoid. Only a
        # bot with no measurement yet is measured here, once.
        disk_bytes = usage.get(bot)
        if disk_bytes is None:
            await refresh_usage(bot)
            disk_bytes = usage.get(bot, 0)
        active = store.active_release(bot)
        return {
            "state": state.value,
            "uptime_seconds": uptime_seconds,
            "uptime_text": uptime_text,
            "disk_bytes": disk_bytes,
            "disk_text": _format_bytes(disk_bytes),
            "release_id": active.release_id if active else None,
        }

    # -- webhook secret ------------------------------------------------------------
    @app.get("/api/bots/{bot_id}/webhook")
    async def webhook_status(
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        return {"configured": webhook_secrets.has_secret(stored.bot_id)}

    @app.post("/api/bots/{bot_id}/webhook-secret")
    async def webhook_rotate(
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, str]:
        secret = webhook_secrets.rotate(stored.bot_id)
        audit.record(user.email, "webhook.rotate", stored.bot_id)
        return {"secret": secret}

    # -- file management (PLAN 2.8) --------------------------------------------------
    def _file_error(exc: HelperError) -> HTTPException:
        status = {
            "bad_path": 400,
            "bad_zone": 400,
            "protected": 400,
            "read_only": 400,
            "symlink": 400,
            "escape": 400,
            "not_dir": 404,
            "not_file": 404,
            "missing": 404,
            "too_large": 413,
            "exists": 409,
            "is_dir": 400,
        }.get(exc.code, 400)
        return HTTPException(status_code=status, detail=exc.message)

    @app.get("/api/bots/{bot_id}/files")
    async def files_list(
        zone: str = "current",
        path: str = "",
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        try:
            entries = await run_in_threadpool(
                client.file_list, stored.bot_id, zone, path
            )
        except HelperError as exc:
            raise _file_error(exc) from None
        return {"entries": entries}

    @app.get("/api/bots/{bot_id}/files/content")
    async def files_read(
        zone: str = "current",
        path: str = "",
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, object]:
        try:
            return await run_in_threadpool(
                client.file_read, stored.bot_id, zone, path
            )
        except HelperError as exc:
            raise _file_error(exc) from None

    @app.get("/api/bots/{bot_id}/files/download")
    async def files_download(
        zone: str = "current",
        path: str = "",
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> Response:
        import base64
        from urllib.parse import quote

        try:
            result = await run_in_threadpool(
                client.file_read, stored.bot_id, zone, path
            )
        except HelperError as exc:
            raise _file_error(exc) from None
        if result.get("kind") == "text":
            data = str(result["content"]).encode()
        else:
            data = base64.b64decode(str(result["content_b64"]))
        name = Path(path).name or "download"
        # RFC 5987: a raw non-ASCII name cannot be encoded into the
        # header (Starlette raises) — send an ASCII fallback plus the
        # percent-encoded UTF-8 form.
        fallback = (
            name.encode("ascii", "ignore").decode().replace('"', "_").replace("\\", "_")
            or "download"
        )
        disposition = (
            f'attachment; filename="{fallback}"; '
            f"filename*=UTF-8''{quote(name)}"
        )
        return Response(
            content=data,
            media_type="application/octet-stream",
            headers={"Content-Disposition": disposition},
        )

    @app.put("/api/bots/{bot_id}/files/content")
    async def files_write(
        body: dict[str, Any],
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, str]:
        zone = body.get("zone", "current")
        path = body.get("path")
        content = body.get("content")
        if not isinstance(path, str) or not isinstance(content, str):
            raise HTTPException(status_code=400, detail="path and content required")
        try:
            await run_in_threadpool(
                client.file_write, stored.bot_id, zone, path, content
            )
        except HelperError as exc:
            raise _file_error(exc) from None
        audit.record(user.email, "file.write", stored.bot_id, f"{zone}:{path}")
        await refresh_usage(stored.bot_id)
        return {"status": "ok"}

    @app.post("/api/bots/{bot_id}/files/mkdir")
    async def files_mkdir(
        body: dict[str, Any],
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, str]:
        zone = body.get("zone", "current")
        try:
            await run_in_threadpool(
                client.file_mkdir,
                stored.bot_id,
                zone,
                body.get("path", ""),
            )
        except HelperError as exc:
            raise _file_error(exc) from None
        audit.record(
            user.email, "file.mkdir", stored.bot_id, f"{zone}:{body.get('path', '')}"
        )
        return {"status": "ok"}

    @app.delete("/api/bots/{bot_id}/files")
    async def files_delete(
        zone: str = "current",
        path: str = "",
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, str]:
        try:
            await run_in_threadpool(
                client.file_delete, stored.bot_id, zone, path
            )
        except HelperError as exc:
            raise _file_error(exc) from None
        audit.record(user.email, "file.delete", stored.bot_id, f"{zone}:{path}")
        await refresh_usage(stored.bot_id)
        return {"status": "ok"}

    @app.post("/api/bots/{bot_id}/files/rename")
    async def files_rename(
        body: dict[str, Any],
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
    ) -> dict[str, str]:
        try:
            await run_in_threadpool(
                client.file_rename,
                stored.bot_id,
                body.get("zone", "current"),
                body.get("path", ""),
                body.get("to", ""),
            )
        except HelperError as exc:
            raise _file_error(exc) from None
        audit.record(
            user.email,
            "file.rename",
            stored.bot_id,
            f"{body.get('path', '')} -> {body.get('to', '')}",
        )
        await refresh_usage(stored.bot_id)
        return {"status": "ok"}

    # -- git webhook (signed, per-bot secret; PLAN 2.5) --------------------------------
    @app.post("/webhooks/git/{bot_id}")
    async def git_webhook(bot_id: str, request: Request) -> Response:
        body = await request.body()
        if len(body) > MAX_WEBHOOK_BYTES:
            raise HTTPException(status_code=413, detail="payload too large")
        verified = webhook_secrets.verify(
            bot_id,
            request.headers.get("x-botenclave-timestamp"),
            request.headers.get("x-botenclave-signature"),
            body,
        )
        stored = store.get_bot(bot_id)
        if not verified or stored is None:
            raise HTTPException(status_code=401, detail="signature verification failed")
        source = store.get_source(bot_id)
        try:
            payload = json.loads(body)
        except ValueError:
            payload = {}
        repo = payload.get("repo") if isinstance(payload, dict) else None
        branch = payload.get("branch") if isinstance(payload, dict) else None
        url: str | None = None
        if source is not None and source[0] == "git" and source[1]:
            try:
                url = decrypt_text(load_or_create_cipher(root), source[1])
            except Exception:  # noqa: BLE001
                url = None
        branch_ok = source is not None and (
            source[2] is None or branch is None or branch == source[2]
        )
        if url is None or repo != url or not branch_ok:
            audit.record("webhook", "webhook.rejected", bot_id, "repo/branch mismatch")
            raise HTTPException(status_code=400, detail="repo/branch mismatch")
        audit.record("webhook", "webhook.accepted", bot_id)

        def run_deploy() -> None:
            try:
                result = deploy_service.deploy_git(
                    bot_id,
                    url,
                    source[2] if source else None,
                    url_enc=source[1] if source else None,
                )
                audit.record(
                    "webhook", "deploy.git", bot_id, f"release={result.release_id}"
                )
            except Exception as exc:  # noqa: BLE001 - background: record, never raise
                audit.record(
                    "webhook", "deploy.git.failed", bot_id, _safe_detail(exc)
                )

        threading.Thread(target=run_deploy, daemon=True).start()
        return JSONResponse({"status": "accepted"}, status_code=202)

    # -- audit viewing (admin: all; guests: their own bots only, PLAN 3.6) -------
    def _audit_filter_time(raw: str) -> float | None:
        """Parse a ``from``/``to`` filter value (ISO local time in the
        configured zone) into an epoch; empty means unbounded."""
        raw = raw.strip()
        if not raw:
            return None
        tz = configured_tz(store.get_setting("timezone"))
        for fmt in ("%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
            try:
                parsed = datetime.strptime(raw, fmt)
            except ValueError:
                continue
            return parsed.replace(tzinfo=tz).timestamp()
        raise HTTPException(status_code=400, detail="invalid time filter")

    @app.get("/api/audit")
    async def audit_list(
        page: int = 1,
        q: str = "",
        from_: str = Query(default="", alias="from"),
        to: str = "",
        user: User = Depends(current_user),  # type: ignore[arg-type]
    ) -> dict[str, object]:
        entries = visible_audit(user)
        start = _audit_filter_time(from_)
        end = _audit_filter_time(to)
        needle = q.strip().lower()
        filtered: list[dict[str, object]] = []
        for entry in entries:
            ts_raw = entry.get("ts")
            ts = float(ts_raw) if isinstance(ts_raw, int | float) else 0.0
            if start is not None and ts < start:
                continue
            if end is not None and ts > end:
                continue
            if needle:
                haystack = " ".join(
                    str(entry.get(key, ""))
                    for key in ("actor", "action", "target", "detail", "ip")
                ).lower()
                # "failure" and "failed" both mean the whole failure
                # set: the action codes spell it both ways
                # (login.failure vs deploy.git.failed).
                failure_match = needle in ("failure", "failed") and (
                    _is_failure_action(str(entry.get("action", "")))
                )
                if needle not in haystack and not failure_match:
                    continue
            filtered.append(entry)
        filtered.reverse()
        total = len(filtered)
        pages = max(1, (total + AUDIT_PAGE_SIZE - 1) // AUDIT_PAGE_SIZE)
        page = min(max(1, page), pages)
        offset = (page - 1) * AUDIT_PAGE_SIZE
        return {
            "entries": filtered[offset : offset + AUDIT_PAGE_SIZE],
            "total": total,
            "page": page,
            "pages": pages,
        }

    @app.get("/audit", response_class=HTMLResponse)
    async def audit_page(
        request: Request, user: User = Depends(current_user)  # type: ignore[arg-type]
    ) -> HTMLResponse:
        return templates.TemplateResponse(
            request, "audit.html", page_context({"user": user})
        )

    @app.get("/deploys", response_class=HTMLResponse)
    async def deploys_page(
        request: Request, user: User = Depends(current_user)  # type: ignore[arg-type]
    ) -> HTMLResponse:
        dated: list[tuple[float, dict[str, object]]] = []
        for bot in visible_bots(user, store.load_all()):
            for record in store.list_releases(bot.bot_id):
                dated.append((record.created_at, {
                    "bot": bot.bot_id,
                    "release_id": record.release_id,
                    "source_ref": record.source_ref,
                    "created": fmt_ts(record.created_at),
                    "active": record.active,
                }))
        dated.sort(key=lambda item: item[0], reverse=True)
        rows = [row for _ts, row in dated[:100]]
        return templates.TemplateResponse(
            request,
            "deploys.html",
            page_context({"user": user, "rows": rows}),
        )

    # -- admin: user deletion with bot transfer --------------------------------
    @app.delete("/admin/users/{user_id}")
    async def delete_user(
        user_id: int,
        mode: str = "transfer",
        admin: User = Depends(bundle.current_admin),  # type: ignore[arg-type]
    ) -> dict[str, str]:
        target = await service.get_user(user_id)
        if target is None:
            raise HTTPException(status_code=404, detail="no such user")
        if target.is_superuser and await service.admin_count() <= 1:
            raise HTTPException(status_code=400, detail="cannot delete the last admin")
        owned = [b for b in store.load_all() if b.owner_id == user_id]
        if mode == "transfer":
            for bot in owned:
                store.set_owner(bot.bot_id, admin.id)
        elif mode == "delete":
            for bot in owned:

                def do_delete(bot_id: str = bot.bot_id) -> None:
                    if supervisor.state(bot_id).value not in ("stopped", "attention"):
                        with contextlib.suppress(Exception):
                            supervisor.stop(bot_id)
                    supervisor.unregister(bot_id)
                    store.remove_bot(bot_id)
                    secrets_service.delete(bot_id)
                    webhook_secrets.delete(bot_id)
                    client.delete_user(bot_id)

                await run_in_threadpool(do_delete)
        else:
            raise HTTPException(status_code=400, detail="mode must be transfer or delete")
        await service.delete_user(user_id)
        audit.record(admin.email, "user.delete", target.email, f"mode={mode}")
        return {"status": "ok"}

    # -- websockets ---------------------------------------------------------------
    @app.websocket("/ws/overview")
    async def overview_ws(
        websocket: WebSocket,
        user: User = Depends(current_user),  # type: ignore[arg-type]
        _origin: None = Depends(check_origin),
    ) -> None:
        await websocket.accept()
        try:
            while True:
                fresh = await service.get_user(user.id)
                if fresh is None or not fresh.is_active:
                    await websocket.close(code=4401)
                    return
                bots = visible_bots(user, store.load_all())
                payload = []
                for b in bots:
                    state_value = supervisor.state(b.bot_id).value
                    _seconds, uptime_text = _uptime_fields(state_value, b.identity)
                    disk = usage.get(b.bot_id)
                    payload.append(
                        {
                            "id": b.bot_id,
                            "state": state_value,
                            "disk_text": (
                                _format_bytes(disk) if disk is not None else None
                            ),
                            "uptime_text": uptime_text,
                        }
                    )
                await websocket.send_text(json.dumps(payload))
                await asyncio.sleep(2)
        except WebSocketDisconnect:
            return

    @app.websocket("/ws/bots/{bot_id}/log")
    async def log_ws(
        websocket: WebSocket,
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
        _origin: None = Depends(check_origin),
    ) -> None:
        await websocket.accept()
        path = root / "bots" / stored.bot_id / "logs" / "console.log"
        values = mask_for(stored.bot_id)
        try:
            # Only the latest run is shown: the segment starts where
            # the most recent start began writing (the file itself
            # keeps the full history). The follower continues exactly
            # where the segment read ended, so nothing is shown twice.
            initial, end = await run_in_threadpool(
                read_segment, path, stored.log_from_offset, 200
            )
            follower = LogFollower(path, start_offset=end)
            await websocket.send_text(
                json.dumps({"lines": mask_lines(initial, values)})
            )
            while True:
                lines = follower.poll()
                if lines:
                    await asyncio.wait_for(
                        websocket.send_text(
                            json.dumps({"lines": mask_lines(lines, values)})
                        ),
                        timeout=10,
                    )
                await asyncio.sleep(0.4)
        except (WebSocketDisconnect, TimeoutError):
            return
        finally:
            follower.close()

    @app.websocket("/ws/bots/{bot_id}/console")
    async def console_ws(
        websocket: WebSocket,
        user: User = Depends(current_user),  # type: ignore[arg-type]
        stored: StoredBot = Depends(bot_access),
        _origin: None = Depends(check_origin),
    ) -> None:
        bot = stored.bot_id
        target = websocket.query_params.get("target", "main")
        if target not in ("main", "shell"):
            target = "main"
        await websocket.accept()
        audit.record(user.email, "console.connect", bot, target)
        if target == "shell":
            # The operator shell: created on demand, no log capture to
            # pause and no history to clear afterwards.
            with contextlib.suppress(Exception):
                await run_in_threadpool(client.ensure_shell, bot)
            try:
                await _serve_console(websocket, client, bot, target)
            finally:
                audit.record(user.email, "console.disconnect", bot, target)
            return
        await run_in_threadpool(capture.acquire_private, bot)
        try:
            await _serve_console(websocket, client, bot, target)
        finally:
            # Cleanup must survive client-disconnect cancellation: shield
            # each step so one cancelled await cannot skip the next step.
            for step in (
                lambda: capture.release_private(bot),
                lambda: client.console_clear_history(bot),
            ):
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await asyncio.shield(run_in_threadpool(step))
            audit.record(user.email, "console.disconnect", bot)

    assert_bot_routes_guarded(
        app, bot_access, exempt_paths=frozenset({"/webhooks/git/{bot_id}"})
    )
    app.state.audit = audit
    app.state.supervisor = supervisor
    app.state.store = store
    app.state.secrets = secrets_service
    app.state.deploy = deploy_service
    app.state.webhook_secrets = webhook_secrets
    return app


def _safe_detail(exc: Exception) -> str:
    """Error text for audit details: no credential-bearing URLs, capped."""
    import re

    text = re.sub(r"(https?://)[^/@\s]+@", r"\1", str(exc))
    return text[:200]


async def _verify_discord_token(token: str) -> dict[str, str] | None:
    """Best-effort identity check against the Discord API (PLAN 3.3).
    Any failure (network, bad token) returns None and becomes a warning,
    never a hard error: the panel must not depend on Discord being up."""
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(
                "https://discord.com/api/v10/users/@me",
                headers={"Authorization": f"Bot {token}"},
            )
        if resp.status_code != 200:
            return None
        data = resp.json()
        return {"username": str(data.get("username", "")), "id": str(data.get("id", ""))}
    except Exception:  # noqa: BLE001
        return None


async def _watchdog_loop(watchdog: Watchdog, audit: AuditLog) -> None:
    while True:
        try:
            events = await run_in_threadpool(watchdog.step)
        except Exception:  # noqa: BLE001 - supervision must never die silently
            events = ["watchdog step failed"]
        for event in events:
            audit.record("system", "watchdog", "", event)
        await asyncio.sleep(WATCHDOG_INTERVAL_SECONDS)


async def _metrics_loop(metrics: HostMetrics) -> None:
    while True:
        try:
            await run_in_threadpool(metrics.sample_and_store)
        except Exception:
            logger.exception("host metrics sampling failed")
        await asyncio.sleep(5)


_TLS_CHECK_INTERVAL_SECONDS = 86400.0


async def _tls_rotation_loop(
    root: Path, audit: AuditLog, client: HelperClient
) -> None:
    """Daily TLS renewal check (the startup check lives in the CLI).

    A renewal replaces the pair on disk; applying it needs a process
    restart. Under systemd (Restart=always) the manager restarts
    itself; elsewhere the new pair takes effect at the next restart
    and the old certificate keeps serving in the meantime. When the
    TLS key is sealed (botmgr.keyseal), the manager cannot re-encrypt
    the renewed key itself, so renewal is delegated to the helper.
    """
    from botmgr.keyseal import is_sealed
    from botmgr.tls import rotate_tls_material, tls_renewal_due

    def renew() -> bool:
        if is_sealed(root, "tls-key"):
            if not tls_renewal_due(root):
                return False
            client.rotate_tls_material()
            return True
        return rotate_tls_material(root)

    while True:
        await asyncio.sleep(_TLS_CHECK_INTERVAL_SECONDS)
        try:
            rotated = await run_in_threadpool(renew)
        except Exception:  # noqa: BLE001 - renewal must never kill the panel
            rotated = False
        if not rotated:
            continue
        audit.record("system", "tls.rotated", "", "certificate renewed")
        if os.environ.get("INVOCATION_ID"):
            logger.info("tls: restarting to apply the renewed certificate")
            os.kill(os.getpid(), signal.SIGTERM)
            return


async def _serve_console(
    websocket: WebSocket, client: HelperClient, bot: str, session: str = "main"
) -> None:
    """Console session: the helper's raw byte stream only (a real
    terminal feed, like a hypervisor console). There is no snapshot
    fallback: a transport that cannot stream gets a closed socket,
    and the client reconnects with backoff."""
    # The browser sends its terminal size first; use it for the PTY so
    # the first frame is already drawn at the right size.
    cols, rows = 80, 24
    first: dict[str, Any] | None = None
    try:
        first = await asyncio.wait_for(
            websocket.receive(), timeout=2.0  # type: ignore[arg-type]
        )
    except TimeoutError:
        first = None
    if first is not None and first.get("type") == "websocket.disconnect":
        return
    if first is not None and isinstance(first.get("text"), str):
        size = _console_resize(first["text"])
        if size is not None:
            cols, rows = size
            first = None
    stream = await run_in_threadpool(
        client.open_console_stream, bot, cols, rows, session
    )
    if stream is None:
        with contextlib.suppress(Exception):
            await websocket.close(code=1011)
        return
    try:
        if first is not None:
            await _forward_console_input(first, client, bot, stream)
        first_frame = await run_in_threadpool(_peek_stream_frame, stream)
        if first_frame is not None and first_frame.get("type") == "exit":
            # The stream died before producing anything (the helper
            # entry rejected the streaming arguments, tmux is gone,
            # ...). Close so the client reconnects with backoff
            # instead of leaving the operator with a dead console.
            await run_in_threadpool(stream.close)
            stream = None
            with contextlib.suppress(Exception):
                await websocket.close(code=1011)
            return
        await _pump_console(websocket, stream, first_frame)
    except WebSocketDisconnect:
        pass
    finally:
        if stream is not None:
            await run_in_threadpool(stream.close)


def _peek_stream_frame(stream: Any) -> dict[str, Any] | None:
    import queue as queue_module

    try:
        frame = stream.frames.get(timeout=3.0)
    except queue_module.Empty:
        return None
    return frame if isinstance(frame, dict) else None


def _console_resize(message: str) -> tuple[int, int] | None:
    try:
        payload = json.loads(message)
    except ValueError:
        return None
    if not isinstance(payload, dict) or payload.get("type") != "resize":
        return None
    cols, rows = payload.get("cols"), payload.get("rows")
    if isinstance(cols, int) and isinstance(rows, int):
        return cols, rows
    return None


async def _forward_console_input(
    message: dict[str, Any],
    client: HelperClient,
    bot: str,
    stream: Any,
) -> None:
    data = message.get("bytes")
    if isinstance(data, bytes) and data:
        await run_in_threadpool(stream.send_data, data)
        return
    text = message.get("text")
    if isinstance(text, str):
        size = _console_resize(text)
        if size is not None:
            await run_in_threadpool(stream.send_resize, size[0], size[1])


async def _pump_console(
    websocket: WebSocket,
    stream: Any,
    first_frame: dict[str, Any] | None = None,
) -> None:
    import base64

    async def send_frames() -> None:
        pending = first_frame
        while True:
            if pending is not None:
                frame, pending = pending, None
            else:
                frame = await run_in_threadpool(stream.frames.get)
            if not isinstance(frame, dict) or frame.get("type") == "exit":
                # The stream ended (the bot stopped or restarted and
                # its tmux server went away): close the websocket so
                # the client reconnects to a fresh stream instead of
                # freezing on the last frame forever. The receive
                # loop below then sees the disconnect and ends the
                # session cleanly.
                with contextlib.suppress(Exception):
                    await websocket.close()
                return
            if frame.get("type") == "data":
                data = frame.get("data")
                if isinstance(data, str):
                    try:
                        await websocket.send_bytes(base64.b64decode(data))
                    except ValueError:
                        continue

    sender = asyncio.create_task(send_frames())
    try:
        while True:
            message = await websocket.receive()
            if message.get("type") == "websocket.disconnect":
                break
            data = message.get("bytes")
            if isinstance(data, bytes) and data:
                await run_in_threadpool(stream.send_data, data)
                continue
            text = message.get("text")
            if isinstance(text, str):
                size = _console_resize(text)
                if size is not None:
                    await run_in_threadpool(
                        stream.send_resize, size[0], size[1]
                    )
    finally:
        sender.cancel()
        # Do not await the sender: it may be blocked in a threadpool
        # read on the stream's frame queue, which a cancellation
        # cannot interrupt. Just make sure a failure inside it is
        # retrieved rather than reported as an unhandled exception.
        sender.add_done_callback(_retrieve_task_error)


def _retrieve_task_error(task: asyncio.Task[None]) -> None:
    if not task.cancelled():
        task.exception()
