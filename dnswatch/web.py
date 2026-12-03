"""Local management API. The worker is deliberately not started by ASGI."""

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
import ipaddress
import json
import logging
from pathlib import Path
import sqlite3
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .config import Settings
from .db import Database, after, now_utc
from .incidents import ALERT_RANK, HIGH_RECOVERY_REFERENCES, SEVERITIES
from .models import (AlertAcknowledgement, BaselineApproval, BaselineBatch, LoginInput, PasswordChange, ResolverInput,
                     SmtpSettingsInput, TargetInput, UserCreate, UserUpdate)
from .notify import TEMPLATES, render_email, send_test, test_payload
from .ranges import MICROSOFT365_SOURCE, parse_networks, refresh_ranges, source_status
from .rules import TRUSTED_SOURCES
from .security import (hash_password, new_csrf_token, new_session_token, normalize_username,
                       token_digest, verify_password)
from .service import evidence_config, independent_references

ASSETS = Path(__file__).parent
SESSION_COOKIE = "dnswatch_session"
LOGIN_WINDOW_SECONDS = 900
LOGIN_MAX_FAILURES = 5
LOGIN_IP_MAX_FAILURES = 20
DUMMY_PASSWORD_HASH = hash_password("dnswatch-dummy-password")
log = logging.getLogger(__name__)


def _parse_trusted_proxies(values: tuple[str, ...]) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    networks = []
    for raw in values:
        try:
            networks.append(ipaddress.ip_network(raw.strip(), strict=False))
        except ValueError:
            log.warning("忽略无效的 DNSWATCH_TRUSTED_PROXIES 配置：%s", raw)
    return tuple(networks)


def _client_ip(request: Request, trusted_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]) -> str:
    peer = request.client.host if request.client else ""
    if not peer or not trusted_networks:
        return peer
    try:
        peer_addr = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    if not any(peer_addr in net for net in trusted_networks):
        return peer
    forwarded = request.headers.get("x-forwarded-for", "")
    if not forwarded:
        return peer
    hops = [part.strip() for part in forwarded.split(",") if part.strip()]
    for hop in reversed(hops):
        try:
            addr = ipaddress.ip_address(hop)
        except ValueError:
            return peer
        if not any(addr in net for net in trusted_networks):
            return str(addr)
    return peer


def _approval_blocker(database: Database, conn, item: dict, ip: str, latest_id: int | None = None) -> str | None:
    target = database.get_config("targets", item["target_id"], connection=conn)
    resolver = database.get_config("resolvers", item["resolver_id"], connection=conn)
    if not target or not resolver:
        return "目标或 DNS 已归档，不能批准旧记录"
    if ip not in item["ips"]:
        return "所选 IP 不属于该次解析记录"
    if latest_id is not None and item["id"] != latest_id:
        return "已有更新的采样，请使用最新证据"
    if (item["result"].get("config_snapshot") != evidence_config(target, resolver)
            or not database.config_matches(conn, item)):
        return "验证配置已改变，请重新采集后再批准"
    check = next((endpoint for endpoint in item["endpoints"] if endpoint["ip"] == ip), {})
    assessment = item["result"].get("per_ip", {}).get(ip, {})
    if check.get("tls", {}).get("status") != "pass" or check.get("content", {}).get("status") == "fail" or assessment.get("content") == "fail" or check.get("blocked"):
        return "该 IP 尚未通过 TLS 验证或存在网页异常，不能加入可信基线"
    if item["status"] != "ok":
        return "DNS 查询未完整成功，请复查后再批准"
    if datetime.fromisoformat(item["checked_at"]) < datetime.now(timezone.utc) - timedelta(hours=24):
        return "该次验证已超过24小时，请重新采集后再批准"
    return None


def _baseline_decisions(database: Database, conn, body: BaselineBatch, *, apply: bool = False,
                        observation: dict | None = None) -> list[dict]:
    """Resolve each address once and recheck current evidence inside the write transaction."""
    observations = {observation["id"]: observation} if observation else {}
    latest_by_pair = {}
    chosen = {}
    decisions = []
    if body.addresses:
        selections = [(item.observation_id, item.ip) for item in body.addresses]
    else:
        selections = [(identifier, None) for identifier in dict.fromkeys(body.observation_ids)]
    for identifier, ip in selections:
        if identifier not in observations:
            observations[identifier] = database.observation(identifier, connection=conn)
        item = observations[identifier]
        if not item:
            decisions.append({
                "observation_id": identifier, "ip": ip, "status": "blocked", "reason": "解析记录不存在",
            })
            continue
        for address in [ip] if ip else item.get("ips", []):
            key = (item["target_id"], item["resolver_id"], address)
            previous = chosen.get(key)
            if previous is None or (item["checked_at"], item["id"]) > (previous["checked_at"], previous["id"]):
                chosen[key] = item
    for (target_id, resolver_id, ip), item in sorted(chosen.items()):
        pair = (target_id, resolver_id)
        if pair not in latest_by_pair:
            latest = conn.execute(
                "SELECT id FROM observations WHERE target_id=? AND resolver_id=? "
                "ORDER BY checked_at DESC,id DESC LIMIT 1", pair,
            ).fetchone()
            latest_by_pair[pair] = latest["id"] if latest else None
        # Read live trust separately from the historical DNS and content verdicts.
        active = conn.execute(
            "SELECT source FROM baselines WHERE target_id=? AND resolver_id=? AND ip=? AND revoked=0 AND expires_at>?",
            (target_id, resolver_id, ip, now_utc()),
        ).fetchone()
        if ip in item["ips"] and active and active["source"] in TRUSTED_SOURCES:
            status, reason = "trusted", "已在可信范围"
        else:
            reason = _approval_blocker(database, conn, item, ip, latest_by_pair[pair])
            status = "blocked" if reason else "eligible"
        decision = {
            "observation_id": item["id"], "ip": ip, "domain": item["domain"],
            "resolver_name": item["resolver_name"], "checked_at": item["checked_at"],
            "status": status, "reason": reason,
        }
        if apply and status == "eligible":
            baseline = database.add_baseline(item, ip, "manual", body.expires_days, connection=conn)
            if baseline is None:
                decision.update(status="blocked", reason="配置或信任状态已改变，请重新采集")
            else:
                decision.update(status="approved", baseline=baseline, expires_at=baseline["expires_at"])
        decisions.append(decision)
    return decisions


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    database = Database(settings.db_path)

    @asynccontextmanager
    async def lifespan(app):
        database.initialize()
        if database.user_count() == 0:
            if settings.admin_password:
                try:
                    database.bootstrap_admin(normalize_username(settings.admin_username),
                                             hash_password(settings.admin_password))
                except ValueError as error:
                    log.error("初始化管理员失败：%s", error)
            else:
                log.warning("尚未创建管理员。请设置 DNSWATCH_ADMIN_PASSWORD 后重启 Web 服务。")
        yield

    app = FastAPI(title="DNS Monitor · DNS 安全监控", version="0.1.0", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.db = database
    app.state.settings = settings
    trusted_proxies = _parse_trusted_proxies(settings.trusted_proxies)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.allowed_hosts), www_redirect=False)
    templates = Jinja2Templates(directory=str(ASSETS / "templates"))
    # A release must load matching templates and scripts, including after a cached visit.
    digest = sha256()
    for filename in ("app.js", "login.js", "style.css"):
        digest.update((ASSETS / "static" / filename).read_bytes())
    asset_context = {"asset_version": digest.hexdigest()[:16]}

    def session_from_cookie(request: Request) -> dict | None:
        token = request.cookies.get(SESSION_COOKIE, "")
        return database.session_user(token_digest(token)) if token else None

    def service_token_valid(request: Request) -> bool:
        if not settings.token:
            return False
        actual = request.headers.get("authorization", "")
        return hmac.compare_digest(actual.encode(), ("Bearer " + settings.token).encode())

    def clear_session_cookie(response: Response):
        response.delete_cookie(SESSION_COOKIE, path="/", samesite="strict", secure=settings.cookie_secure)

    def set_session_cookie(response: Response, token: str):
        response.set_cookie(SESSION_COOKIE, token, max_age=settings.session_hours * 3600,
                            httponly=True, samesite="strict", secure=settings.cookie_secure, path="/")

    @app.middleware("http")
    async def protect(request: Request, call_next):
        path = request.url.path
        is_api = path.startswith("/api/")
        request.state.user = None
        request.state.session = None
        if is_api:
            if request.headers.get("sec-fetch-site") == "cross-site":
                return JSONResponse({"detail": "禁止跨站访问管理 API"}, status_code=403)
            origin = request.headers.get("origin")
            if origin:
                parsed = urlsplit(origin)
                if parsed.scheme not in {"http", "https"} or parsed.netloc != request.headers.get("host"):
                    return JSONResponse({"detail": "请求来源与管理页面不一致"}, status_code=403)
            try:
                content_length = int(request.headers.get("content-length", "0") or "0")
            except ValueError:
                return JSONResponse({"detail": "Content-Length 无效"}, status_code=400)
            if content_length < 0 or content_length > 65536:
                return JSONResponse({"detail": "请求体超过允许大小"}, status_code=413)
            if request.method in {"POST", "PATCH", "PUT"} and (content_length > 0 or request.headers.get("transfer-encoding")):
                if request.headers.get("content-type", "").split(";")[0].strip() != "application/json":
                    return JSONResponse({"detail": "管理接口仅接受 JSON"}, status_code=415)
            public = path in {"/api/auth/login", "/api/auth/session", "/api/health"}
            if service_token_valid(request):
                request.state.user = {"id": None, "username": "service", "role": "admin", "service": True}
            else:
                session = session_from_cookie(request) if path != "/api/health" else None
                request.state.session = session
                if session:
                    request.state.user = {"id": session["user_id"], "username": session["username"],
                                          "role": session["role"], "service": False}
                elif not public:
                    return JSONResponse({"detail": "请先登录"}, status_code=401, headers={"WWW-Authenticate": "Session"})
                if session and request.method in {"POST", "PATCH", "PUT", "DELETE"}:
                    supplied = request.headers.get("x-csrf-token", "")
                    if not hmac.compare_digest(supplied.encode(), session["csrf"].encode()):
                        return JSONResponse({"detail": "CSRF 校验失败，请刷新页面后重试"}, status_code=403)
        elif path not in {"/login"} and not path.startswith("/static/") and path != "/favicon.ico":
            session = session_from_cookie(request)
            if not session:
                return RedirectResponse("/login", status_code=303)
            request.state.session = session
            request.state.user = {"id": session["user_id"], "username": session["username"],
                                  "role": session["role"], "service": False}
        elif path == "/login":
            request.state.session = session_from_cookie(request)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        if request.url.scheme == "https" or settings.cookie_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if is_api or path == "/login":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, exc):
        parts = [f"{'.'.join(str(x) for x in error['loc'][1:])}: {error['msg']}" for error in exc.errors()]
        return JSONResponse({"detail": "；".join(parts)}, status_code=422)

    @app.exception_handler(sqlite3.IntegrityError)
    async def conflict(request, exc):
        return JSONResponse({"detail": "配置已存在或引用记录已改变，请刷新后重试"}, status_code=409)

    def require_admin(request: Request):
        user = request.state.user
        if not user or user.get("role") != "admin":
            raise HTTPException(403, "需要管理员权限")

    @app.get("/")
    def index(request: Request):
        return templates.TemplateResponse(request=request, name="index.html", context=asset_context)

    @app.get("/login")
    def login_page(request: Request):
        if request.state.session:
            return RedirectResponse("/", status_code=303)
        return templates.TemplateResponse(request=request, name="login.html", context=asset_context)

    @app.post("/api/auth/login")
    def login(body: LoginInput, request: Request, response: Response):
        ip = _client_ip(request, trusted_proxies)
        username = body.username.strip()[:64]
        try:
            username = normalize_username(username)
        except ValueError:
            pass
        user_failures, ip_failures = database.recent_failure_counts(username, ip, LOGIN_WINDOW_SECONDS)
        if user_failures >= LOGIN_MAX_FAILURES or ip_failures >= LOGIN_IP_MAX_FAILURES:
            raise HTTPException(429, "登录失败次数过多，请 15 分钟后再试", headers={"Retry-After": "900"})
        user = database.find_user(username)
        active = bool(user and user.get("enabled", 1))
        valid = verify_password(body.password, user["password_hash"] if active else DUMMY_PASSWORD_HASH)
        database.record_login_attempt(username, ip, bool(valid and active))
        if not (valid and active):
            raise HTTPException(401, "用户名或密码错误")
        old_token = request.cookies.get(SESSION_COOKIE, "")
        if old_token:
            database.delete_session(token_digest(old_token))
        token, csrf = new_session_token(), new_csrf_token()
        database.create_session(user["id"], token_digest(token), csrf,
                                after(settings.session_hours * 3600),
                                request.headers.get("user-agent", ""), ip)
        set_session_cookie(response, token)
        return {"user": {"id": user["id"], "username": user["username"], "role": user["role"]}, "csrf": csrf}

    @app.get("/api/auth/session")
    def auth_session(request: Request):
        user = request.state.user
        if not user:
            raise HTTPException(401, "请先登录")
        session = request.state.session
        return {"user": {"id": user.get("id"), "username": user["username"], "role": user["role"]},
                "csrf": session["csrf"] if session else None,
                "service": bool(user.get("service"))}

    @app.post("/api/auth/logout")
    def logout(request: Request, response: Response):
        session = request.state.session
        if session:
            database.delete_session(session["token_hash"])
        clear_session_cookie(response)
        return {"ok": True}

    @app.post("/api/auth/password")
    def change_password(body: PasswordChange, request: Request):
        session = request.state.session
        if not session:
            raise HTTPException(403, "仅登录会话可以修改密码")
        user = database.find_user(session["username"])
        if not user or not verify_password(body.current_password, user["password_hash"]):
            raise HTTPException(422, "当前密码不正确")
        if body.current_password == body.new_password:
            raise HTTPException(422, "新密码必须与当前密码不同")
        updated = database.update_password(
            user["id"], user["password_hash"], hash_password(body.new_password), session["token_hash"],
        )
        if not updated:
            raise HTTPException(409, "账号或会话已变化，请重新登录后再试")
        return {"ok": True}

    @app.get("/api/users")
    def users(request: Request):
        require_admin(request)
        return {"items": database.list_users()}

    @app.post("/api/users", status_code=201)
    def add_user(body: UserCreate, request: Request):
        require_admin(request)
        return database.create_user(body.username, hash_password(body.password), body.role, body.enabled)

    @app.patch("/api/users/{identifier}")
    def edit_user(identifier: int, body: UserUpdate, request: Request):
        require_admin(request)
        target = database.user_by_id(identifier)
        if not target:
            raise HTTPException(404, "用户不存在")
        if identifier == request.state.user.get("id"):
            raise HTTPException(409, "不能在用户管理中修改当前登录账号，请使用右上角修改密码")
        try:
            user = database.update_user(identifier, role=body.role, enabled=body.enabled, password=body.password)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        if not user:
            raise HTTPException(404, "用户不存在")
        return user

    @app.delete("/api/users/{identifier}")
    def remove_user(identifier: int, request: Request):
        require_admin(request)
        target = database.user_by_id(identifier)
        if not target:
            raise HTTPException(404, "用户不存在")
        if identifier == request.state.user.get("id"):
            raise HTTPException(409, "不能删除当前登录账号")
        try:
            deleted = database.delete_user(identifier)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        if not deleted:
            raise HTTPException(404, "用户不存在")
        return {"ok": True}

    @app.get("/api/health")
    def health():
        return {"status": "ok"}

    def smtp_payload() -> dict:
        return {"settings": database.smtp_settings(), "templates": TEMPLATES, "severity_order": list(ALERT_RANK),
                "password_configured": bool(settings.smtp_password)}

    @app.get("/api/notifications/settings")
    def notification_settings(request: Request):
        require_admin(request)
        return smtp_payload()

    @app.patch("/api/notifications/settings")
    def update_notification_settings(body: SmtpSettingsInput, request: Request):
        require_admin(request)
        database.update_smtp_settings(body.model_dump())
        return smtp_payload()

    @app.post("/api/notifications/test")
    def test_notification(request: Request, severity: str = Query("high")):
        require_admin(request)
        if severity not in {"low", "medium", "high", "fault"}:
            raise HTTPException(422, "未知的测试等级")
        try:
            return send_test(database, settings, severity)
        except ValueError as error:
            raise HTTPException(422, str(error)) from error
        except Exception as error:
            log.warning("测试邮件发送失败：%s", error)
            raise HTTPException(502, "测试邮件发送失败，请检查 SMTP 配置与网络连通性") from error

    @app.get("/api/notifications")
    def notification_history(request: Request, limit: int = Query(50, ge=1, le=200)):
        require_admin(request)
        return {"items": database.notifications_history(limit)}

    @app.get("/api/notifications/preview")
    def preview_notification(request: Request, template: str = Query("card"), severity: str = Query("high")):
        require_admin(request)
        if template not in TEMPLATES:
            raise HTTPException(422, "未知的邮件模板")
        if severity not in {"low", "medium", "high", "fault"}:
            raise HTTPException(422, "未知的预览等级")
        _, _, html = render_email(template, test_payload(severity), settings.public_url)
        return HTMLResponse(html)

    @app.get("/api/ranges")
    def range_sources():
        return {"sources": source_status(database, settings)}

    @app.post("/api/ranges/refresh")
    async def refresh_official_ranges(request: Request):
        require_admin(request)
        try:
            result = await refresh_ranges(database, settings, MICROSOFT365_SOURCE)
        except Exception as error:
            log.warning("官方地址段刷新失败：%s", error)
            raise HTTPException(502, "官方地址段刷新失败，请检查外网连通性") from error
        return {"ok": True, **result}

    @app.get("/api/dashboard")
    def dashboard():
        data = database.dashboard(confirmations=settings.confirmation_count)
        data["alert_policy"] = {
            "confirmations": settings.confirmation_count,
            "high_recovery_references": HIGH_RECOVERY_REFERENCES,
        }
        with database.connect() as conn:
            data["queued_jobs"] = conn.execute("SELECT count(*) FROM jobs WHERE status IN ('queued','running')").fetchone()[0]
            row = conn.execute("SELECT * FROM jobs ORDER BY created_at DESC,id DESC LIMIT 1").fetchone()
            data["last_job"] = dict(row) if row else None
        return data

    @app.get("/api/targets")
    def targets():
        return {"items": database.list_config("targets")}

    @app.post("/api/targets", status_code=201)
    def add_target(body: TargetInput, request: Request):
        require_admin(request)
        return database.create_config("targets", body.model_dump())

    @app.patch("/api/targets/{identifier}")
    def edit_target(identifier: int, changes: dict, request: Request):
        require_admin(request)
        current = database.get_config("targets", identifier)
        if not current:
            raise HTTPException(404, "监控目标不存在")
        allowed = TargetInput.model_fields
        if set(changes) - set(allowed):
            raise HTTPException(422, "包含未知的监控配置字段")
        try:
            checked = TargetInput(**{**{k: current[k] for k in allowed}, **changes}).model_dump()
        except ValidationError as exc:
            raise HTTPException(422, "；".join(e["msg"] for e in exc.errors())) from exc
        return database.update_config("targets", identifier, checked)

    @app.delete("/api/targets/{identifier}")
    def remove_target(identifier: int, request: Request):
        require_admin(request)
        if not database.archive_config("targets", identifier):
            raise HTTPException(404, "监控目标不存在")
        return {"ok": True}

    @app.post("/api/targets/{identifier}/scan", status_code=202)
    def request_scan(identifier: int, request: Request):
        require_admin(request)
        if not database.get_config("targets", identifier):
            raise HTTPException(404, "监控目标不存在")
        if not any(r["enabled"] and r["role"] == "monitored" for r in database.list_config("resolvers")):
            raise HTTPException(409, "请先添加并启用被监控 DNS")
        job = database.enqueue(identifier)
        return {"job_id": job["id"], "status": job["status"]}

    @app.get("/api/jobs/{job_id}")
    def get_job(job_id: str):
        job = database.get_job(job_id)
        if not job:
            raise HTTPException(404, "任务不存在")
        return job

    @app.get("/api/resolvers")
    def resolvers():
        items = database.list_config("resolvers")
        health = database.resolver_health()
        selected = {item["id"] for item in independent_references(
            [item for item in items if item["role"] == "reference" and item["enabled"]])}
        for item in items:
            item["health"] = health.get(item["id"])
            item["independent"] = item["role"] != "reference" or item["id"] in selected
        return {"items": items}

    @app.post("/api/resolvers", status_code=201)
    def add_resolver(body: ResolverInput, request: Request):
        require_admin(request)
        return database.create_config("resolvers", body.model_dump())

    @app.patch("/api/resolvers/{identifier}")
    def edit_resolver(identifier: int, changes: dict, request: Request):
        require_admin(request)
        current = database.get_config("resolvers", identifier)
        if not current:
            raise HTTPException(404, "DNS 配置不存在")
        allowed = ResolverInput.model_fields
        if set(changes) - set(allowed):
            raise HTTPException(422, "包含未知的 DNS 配置字段")
        try:
            checked = ResolverInput(**{**{k: current[k] for k in allowed}, **changes}).model_dump()
        except (ValidationError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return database.update_config("resolvers", identifier, checked)

    @app.delete("/api/resolvers/{identifier}")
    def remove_resolver(identifier: int, request: Request):
        require_admin(request)
        if not database.archive_config("resolvers", identifier):
            raise HTTPException(404, "DNS 配置不存在")
        return {"ok": True}

    @app.get("/api/observations")
    def observations(target_id: int | None = None, severity: str | None = None, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
        if severity and severity not in SEVERITIES:
            raise HTTPException(422, "未知的风险等级")
        return {"items": database.observations(target_id, severity, limit, offset)}

    @app.get("/api/observations/{identifier}")
    def observation(identifier: int):
        with database.connect() as conn:
            conn.execute("BEGIN")
            item = database.observation(identifier, connection=conn)
            if not item:
                raise HTTPException(404, "解析记录不存在")
            decisions = _baseline_decisions(database, conn, BaselineBatch(observation_ids=[identifier]), observation=item)
            item["approval"] = {row["ip"]: {"status": row["status"], "reason": row["reason"]} for row in decisions}
        return item

    @app.get("/api/alerts")
    def alerts(status: str | None = None, severity: str | None = None, limit: int = Query(100, ge=1, le=500)):
        if status and status not in {"unresolved", "open", "acknowledged", "resolved"}:
            raise HTTPException(422, "未知的告警状态")
        if severity and severity not in SEVERITIES:
            raise HTTPException(422, "未知的风险等级")
        return {"items": database.alerts(status, severity, limit, confirmations=settings.confirmation_count)}

    @app.post("/api/alerts/{identifier}/ack")
    def acknowledge(identifier: int, request: Request, body: AlertAcknowledgement | None = None):
        require_admin(request)
        item = database.acknowledge(
            identifier, actor=request.state.user["username"], expected_severity=body.expected_severity if body else None,
        )
        if not item:
            raise HTTPException(404, "告警不存在")
        return item

    @app.get("/api/baselines")
    def baselines():
        return {"items": database.baselines()}

    @app.post("/api/baselines", status_code=201)
    def approve_baseline(body: BaselineApproval, request: Request):
        require_admin(request)
        selection = BaselineBatch(addresses=[body], expires_days=body.expires_days)
        with database.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            item = database.observation(body.observation_id, connection=conn)
            if not item or body.ip not in item["ips"]:
                raise HTTPException(422, "所选 IP 不属于该次解析记录")
            decision = _baseline_decisions(database, conn, selection, apply=True)[0]
            if decision["status"] != "approved":
                raise HTTPException(409, decision["reason"])
            return decision["baseline"]

    @app.post("/api/baselines/preview")
    def preview_baselines(body: BaselineBatch, request: Request):
        require_admin(request)
        with database.connect() as conn:
            conn.execute("BEGIN")
            decisions = _baseline_decisions(database, conn, body)
        return {"items": decisions, "expires_days": body.expires_days}

    @app.post("/api/baselines/batch")
    def approve_baselines_batch(body: BaselineBatch, request: Request):
        require_admin(request)
        with database.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            decisions = _baseline_decisions(database, conn, body, apply=True)
        approved = sum(item["status"] == "approved" for item in decisions)
        details = [item for item in decisions if item["status"] != "approved"]
        for item in decisions:
            item.pop("baseline", None)
        return {"approved": approved, "skipped": len(details), "observations": len(body.observation_ids),
                "details": details[:50], "items": decisions}

    def history_choices(conn, target_id, resolver_id, selected=None):
        target = database.get_config("targets", target_id, connection=conn)
        resolver = database.get_config("resolvers", resolver_id, connection=conn)
        if not target or not resolver or resolver["role"] != "monitored":
            raise HTTPException(404, "监控目标或 DNS 已不可用")
        source = target.get("official_ranges")
        networks = []
        if source:
            ranges = parse_networks(database.official_ranges(source, connection=conn), source,
                                    settings.range_max_age_hours)
            if not ranges or ranges["stale"]:
                raise HTTPException(409, "请先同步该域名的官方地址段，再选择历史 IP")
            networks = ranges["networks"]

        trusted = {r["ip"] for r in conn.execute(
            "SELECT ip FROM baselines WHERE target_id=? AND resolver_id=? AND revoked=0 AND expires_at>?",
            (target_id, resolver_id, now_utc()),
        )}
        # DNS 轮转后仍可使用该 IP 自己最近一次证据；失败记录优先于更早的成功记录。
        rows = conn.execute("SELECT id,ips FROM observations WHERE target_id=? AND resolver_id=? "
                            "AND checked_at>=? ORDER BY checked_at DESC,id DESC",
                            (target_id, resolver_id, after(-86400)))
        seen = set()
        choices = {}
        for row in rows:
            observation = None
            for ip in json.loads(row["ips"]):
                if ip in seen or ip in trusted:
                    continue
                seen.add(ip)
                key = (row["id"], ip)
                if selected is not None and key not in selected:
                    continue
                address = ipaddress.ip_address(ip)
                if any(address in network for network in networks):
                    continue
                if observation is None:
                    observation = database.observation(row["id"], connection=conn)
                if not _approval_blocker(database, conn, observation, ip):
                    choices[key] = observation
        return choices

    @app.get("/api/baselines/history/{target_id}/{resolver_id}")
    def history_candidates(target_id: int, resolver_id: int, request: Request):
        require_admin(request)
        with database.connect() as conn:
            conn.execute("BEGIN")
            choices = history_choices(conn, target_id, resolver_id)
            return {"items": [{"observation_id": ident, "ip": ip, "checked_at": item["checked_at"]}
                              for (ident, ip), item in choices.items()]}

    @app.post("/api/baselines/history/{target_id}/{resolver_id}")
    def trust_history(target_id: int, resolver_id: int, body: BaselineBatch, request: Request):
        require_admin(request)
        selected = {(item.observation_id, item.ip) for item in body.addresses}
        if not selected:
            raise HTTPException(422, "请选择历史 IP")
        with database.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            choices = history_choices(conn, target_id, resolver_id, selected)
            if selected != choices.keys():
                raise HTTPException(409, "所选 IP 的证据或覆盖范围已改变，请重新选择")
            for (_, ip), item in choices.items():
                if database.add_baseline(item, ip, "manual", body.expires_days, connection=conn) is None:
                    raise HTTPException(409, "配置已改变，请重新选择")
        return {"approved": len(choices)}

    @app.get("/api/baselines/candidates")
    def baseline_candidates():
        return {"items": database.baseline_candidates()}

    @app.post("/api/baselines/revoke")
    def revoke_selection(identifiers: list[int], request: Request):
        require_admin(request)
        if not identifiers:
            raise HTTPException(422, "请选择要移出的地址")
        count = database.revoke_selection(identifiers)
        if not count:
            raise HTTPException(409, "地址范围已改变，请刷新列表后重新核对")
        return {"removed": count}

    @app.delete("/api/baselines/{identifier}")
    def revoke_baseline(identifier: int, request: Request):
        require_admin(request)
        if not database.revoke_baseline(identifier):
            raise HTTPException(404, "可信基线不存在")
        return {"ok": True}

    app.mount("/static", StaticFiles(directory=str(ASSETS / "static")), name="static")
    return app
