"""Local management API. The worker is deliberately not started by ASGI."""

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import hmac
from pathlib import Path
import sqlite3
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .config import Settings
from .db import Database
from .models import BaselineApproval, ResolverInput, TargetInput
from .service import evidence_config

ASSETS = Path(__file__).parent
SEVERITIES = {"normal", "low", "medium", "high", "fault", "unknown"}


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    database = Database(settings.db_path)

    @asynccontextmanager
    async def lifespan(app):
        database.initialize()
        yield

    app = FastAPI(title="DNSWatch · DNS 安全监控", version="0.1.0", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.db = database
    app.state.settings = settings
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.allowed_hosts), www_redirect=False)
    templates = Jinja2Templates(directory=str(ASSETS / "templates"))

    @app.middleware("http")
    async def protect(request: Request, call_next):
        if request.url.path.startswith("/api/"):
            if request.headers.get("sec-fetch-site") == "cross-site":
                return JSONResponse({"detail": "禁止跨站访问管理 API"}, status_code=403)
            origin = request.headers.get("origin")
            if origin:
                parsed = urlsplit(origin)
                if parsed.scheme not in {"http", "https"} or parsed.netloc != request.headers.get("host"):
                    return JSONResponse({"detail": "请求来源与管理页面不一致"}, status_code=403)
            if settings.token:
                actual = request.headers.get("authorization", "")
                expected = "Bearer " + settings.token
                if not hmac.compare_digest(actual.encode(), expected.encode()):
                    return JSONResponse({"detail": "请输入有效的访问令牌"}, status_code=401, headers={"WWW-Authenticate": "Bearer"})
            # JSON-only mutations reject browser form attacks, including missing Origin.
            try:
                content_length = int(request.headers.get("content-length", "0") or "0")
            except ValueError:
                return JSONResponse({"detail": "Content-Length 无效"}, status_code=400)
            if content_length < 0 or content_length > 65536:
                return JSONResponse({"detail": "请求体超过允许大小"}, status_code=413)
            if request.method in {"POST", "PATCH", "PUT"} and (content_length > 0 or request.headers.get("transfer-encoding")):
                if request.headers.get("content-type", "").split(";")[0].strip() != "application/json":
                    return JSONResponse({"detail": "管理接口仅接受 JSON"}, status_code=415)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, exc):
        parts = [f"{'.'.join(str(x) for x in error['loc'][1:])}: {error['msg']}" for error in exc.errors()]
        return JSONResponse({"detail": "；".join(parts)}, status_code=422)

    @app.exception_handler(sqlite3.IntegrityError)
    async def conflict(request, exc):
        return JSONResponse({"detail": "配置已存在或引用记录已改变，请刷新后重试"}, status_code=409)

    @app.get("/")
    def index(request: Request):
        return templates.TemplateResponse(request=request, name="index.html", context={"token_required": bool(settings.token)})

    @app.get("/api/health")
    def health():
        return {"status": "ok", "worker_online": database.worker_status()["online"]}

    @app.get("/api/dashboard")
    def dashboard():
        data = database.dashboard()
        with database.connect() as conn:
            data["queued_jobs"] = conn.execute("SELECT count(*) FROM jobs WHERE status IN ('queued','running')").fetchone()[0]
            row = conn.execute("SELECT * FROM jobs ORDER BY created_at DESC,id DESC LIMIT 1").fetchone()
            data["last_job"] = dict(row) if row else None
        return data

    @app.get("/api/targets")
    def targets():
        return {"items": database.list_config("targets")}

    @app.post("/api/targets", status_code=201)
    def add_target(body: TargetInput):
        return database.create_config("targets", body.model_dump())

    @app.patch("/api/targets/{identifier}")
    def edit_target(identifier: int, changes: dict):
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
    def remove_target(identifier: int):
        if not database.archive_config("targets", identifier):
            raise HTTPException(404, "监控目标不存在")
        return {"ok": True}

    @app.post("/api/targets/{identifier}/scan", status_code=202)
    def request_scan(identifier: int):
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
        return {"items": database.list_config("resolvers")}

    @app.post("/api/resolvers", status_code=201)
    def add_resolver(body: ResolverInput):
        return database.create_config("resolvers", body.model_dump())

    @app.patch("/api/resolvers/{identifier}")
    def edit_resolver(identifier: int, changes: dict):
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
    def remove_resolver(identifier: int):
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
        item = database.observation(identifier)
        if not item:
            raise HTTPException(404, "解析记录不存在")
        return item

    @app.get("/api/alerts")
    def alerts(status: str | None = None, severity: str | None = None, limit: int = Query(100, ge=1, le=500)):
        if status and status not in {"open", "acknowledged", "resolved"}:
            raise HTTPException(422, "未知的告警状态")
        if severity and severity not in SEVERITIES:
            raise HTTPException(422, "未知的风险等级")
        return {"items": database.alerts(status, severity, limit)}

    @app.post("/api/alerts/{identifier}/ack")
    def acknowledge(identifier: int):
        item = database.acknowledge(identifier)
        if not item:
            raise HTTPException(404, "告警不存在")
        return item

    @app.get("/api/baselines")
    def baselines():
        return {"items": database.baselines()}

    @app.post("/api/baselines", status_code=201)
    def approve_baseline(body: BaselineApproval):
        item = database.observation(body.observation_id)
        if not item or body.ip not in item["ips"]:
            raise HTTPException(422, "所选 IP 不属于该次解析记录")
        target = database.get_config("targets", item["target_id"])
        resolver = database.get_config("resolvers", item["resolver_id"])
        if not target or not resolver:
            raise HTTPException(409, "目标或 DNS 已归档，不能批准旧记录")
        if item["result"].get("config_snapshot") != evidence_config(target, resolver):
            raise HTTPException(409, "验证配置已改变，请重新采集后再批准")
        check = next((e for e in item["endpoints"] if e["ip"] == body.ip), {})
        assessment = item["result"].get("per_ip", {}).get(body.ip, {})
        if check.get("tls", {}).get("status") != "pass" or check.get("content", {}).get("status") == "fail" or assessment.get("content") == "fail" or check.get("blocked"):
            raise HTTPException(409, "该 IP 尚未通过 TLS 验证或存在网页异常，不能加入可信基线")
        if item["status"] != "ok":
            raise HTTPException(409, "DNS 查询未完整成功，请复查后再批准")
        if datetime.fromisoformat(item["checked_at"]) < datetime.now(timezone.utc) - timedelta(hours=24):
            raise HTTPException(409, "该次验证已超过24小时，请重新采集后再批准")
        baseline = database.add_baseline(item, body.ip, "manual", body.expires_days)
        if baseline is None:
            raise HTTPException(409, "配置或信任状态已改变，请重新采集后再批准")
        return baseline

    @app.delete("/api/baselines/{identifier}")
    def revoke_baseline(identifier: int):
        if not database.revoke_baseline(identifier):
            raise HTTPException(404, "可信基线不存在")
        return {"ok": True}

    app.mount("/static", StaticFiles(directory=str(ASSETS / "static")), name="static")
    return app
