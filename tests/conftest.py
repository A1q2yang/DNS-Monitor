from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from dnswatch.config import Settings
from dnswatch.db import Database, now_utc
from dnswatch.models import ResolverInput, TargetInput
from dnswatch.web import create_app


@pytest.fixture
def settings(tmp_path):
    return Settings(db_path=tmp_path / "test.db", allowed_hosts=("testserver", "localhost", "127.0.0.1"),
                    timeout=1, admin_username="admin", admin_password="test-password-123")


@pytest.fixture
def db(settings):
    database = Database(settings.db_path)
    database.initialize()
    return database


@pytest.fixture
def client(settings):
    with TestClient(create_app(settings)) as client:
        login = client.post("/api/auth/login", json={"username": settings.admin_username,
                                                     "password": settings.admin_password})
        assert login.status_code == 200, login.text
        client.headers["X-CSRF-Token"] = login.json()["csrf"]
        yield client


def add_target(db, **kwargs):
    return db.create_config("targets", TargetInput(domain="example.com", **kwargs).model_dump())


def add_resolver(db, **kwargs):
    data = {"name": "企业 DNS", "address": "192.168.10.53", **kwargs}
    return db.create_config("resolvers", ResolverInput(**data).model_dump())


def dns_answer(resolver, ip="1.1.1.1", status="ok"):
    return {"resolver_id": resolver["id"], "resolver_name": resolver["name"], "role": resolver["role"], "status": status, "ips": [ip] if ip else [], "records": [{"name": "example.com.", "type": "A", "value": ip, "ttl": 60}] if ip else [], "queries": [{"qtype": "A", "rcode": "NOERROR", "wire_base64": "test-evidence"}], "checked_at": now_utc()}


def endpoint(ip="1.1.1.1", tls="pass", content="pass"):
    return {"ip": ip, "tls": {"status": tls, "reason": "hostname mismatch" if tls == "fail" else "证书校验通过", "reason_code": "hostname_mismatch" if tls == "fail" else "validated"}, "content": {"status": content, "reason_code": "fetched", "reason": "页面已获取", "title": "Example Domain", "text": "Example Domain This domain is for use in documentation examples", "status_code": 200, "final_url": "https://example.com/", "redirect_hosts": [], "script_hosts": [], "form_hosts": [], "truncated": False}}
