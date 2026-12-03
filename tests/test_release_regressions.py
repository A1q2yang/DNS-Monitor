"""Regression checks for evidence, acknowledgement, credentials and approval."""

from contextlib import closing
from http.cookiejar import CookieJar
import json
from pathlib import Path
import socket
import sqlite3
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep
from types import SimpleNamespace
import unittest
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

import uvicorn

from dnswatch.config import Settings
from dnswatch.db import Database, SCHEMA, now_utc
from dnswatch.models import BaselineBatch, ResolverInput, TargetInput
from dnswatch.rules import evaluate
from dnswatch.security import hash_password
from dnswatch.service import evidence_config
from dnswatch.web import create_app

from test_rules import A, fp_endpoint


class ReleaseRegressions(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.settings = Settings(db_path=Path(directory) / "test.db", admin_password="review-admin-password")
        self.app = create_app(self.settings)
        self.db = self.app.state.db
        self.db.initialize()
        self.target = self.db.create_config("targets", TargetInput(domain="example.com").model_dump())
        self.resolver = self.db.create_config("resolvers", ResolverInput(name="test DNS", address="192.0.2.53").model_dump())

    def save(self, severity, endpoint=None):
        result = {
            "severity": severity, "category": "normal" if severity == "normal" else "suspected_pollution",
            "reasons": [severity], "signals": {"dns": {"reference_count": 2}},
            "config_snapshot": evidence_config(self.target, self.resolver),
        }
        answer = {"status": "ok", "ips": [A], "checked_at": now_utc()}
        return self.db.save_observation(self.target, self.resolver, answer, [], [endpoint or fp_endpoint()], result)

    def test_abnormal_history_cannot_override_the_reference_and_timeouts_are_faults(self):
        original = self.save("normal")
        self.db.add_baseline(original, A, "manual", 90)
        answer = {"status": "ok", "ips": [A]}
        target = {**self.target, "_now": now_utc()}
        args = (self.target["id"], self.resolver["id"])
        altered = fp_endpoint(script_hosts=["untrusted.example"])
        for _ in range(3):
            verdict = evaluate(target, answer, [], [altered], self.db.baselines(*args), self.db.recent_fingerprints(*args))
            self.assertEqual(verdict["severity"], "medium")
            self.db.save_observation(self.target, self.resolver, answer, [], [altered], verdict)
        self.assertEqual(self.db.alerts()[0]["severity"], "medium")
        timeout = {"ip": A, "tls": {"status": "unknown", "reason_code": "timeout"}}
        verdict = evaluate(target, answer, [], [timeout], self.db.baselines(*args))
        self.assertEqual(verdict["severity"], "fault")
        self.assertIn("tls_unavailable", verdict["reason_codes"])

    def test_acknowledgement_and_recovery_preserve_independent_evidence(self):
        self.save("medium")
        trigger = self.save("medium")
        alert = self.db.alerts()[0]
        acknowledged = self.db.acknowledge(alert["id"], actor="reviewer", expected_severity="medium")
        self.assertTrue(acknowledged["acknowledgement_changed"])
        self.assertEqual(acknowledged["acknowledged_by"], "reviewer")
        self.save("unknown")
        self.assertEqual(self.db.alerts()[0]["monitoring_state"], "unverified")
        peak = self.save("high")
        stale = self.db.acknowledge(alert["id"], expected_severity="medium")
        self.assertTrue(stale["acknowledgement_stale"])
        self.assertEqual(stale["status"], "open")
        self.save("normal")
        recovery = self.save("normal")
        alert = self.db.alerts()[0]
        self.assertEqual(alert["monitoring_state"], "recovered")
        self.assertEqual(
            [alert[key] for key in ("trigger_observation_id", "peak_observation_id", "recovery_observation_id")],
            [trigger["id"], peak["id"], recovery["id"]],
        )
        self.assertFalse(self.db.acknowledge(alert["id"])["acknowledgement_changed"])
        self.save("high")
        self.assertIsNone(self.db.alerts(status="resolved")[0]["streak_count"])

    def test_legacy_recovery_migrates_without_replacing_the_original_observation(self):
        trigger = self.save("high")
        recovery = self.save("normal")
        path = self.settings.db_path.with_name("legacy.db")
        with closing(sqlite3.connect(path)) as conn, conn, self.db.connect() as source:
            conn.executescript(SCHEMA)
            for table in ("targets", "resolvers", "observations"):
                for row in source.execute(f"SELECT * FROM {table}"):
                    conn.execute(f"INSERT INTO {table} VALUES({','.join('?' for _ in row)})", tuple(row))
            conn.execute(
                "INSERT INTO alerts VALUES(1,1,1,'example.com','test DNS','high','resolved',?,?,?,1,?)",
                (json.dumps(["high"]), trigger["checked_at"], recovery["checked_at"], recovery["id"]),
            )
            conn.execute("INSERT INTO smtp_settings(id,min_severity,updated_at) VALUES(1,'medium',?)", (now_utc(),))
            conn.execute("PRAGMA user_version=1")
        legacy = Database(path)
        legacy.initialize()
        legacy.initialize()
        alert = legacy.alerts()[0]
        self.assertEqual(alert["peak_observation_id"], trigger["id"])
        self.assertEqual(alert["recovery_observation_id"], recovery["id"])
        self.assertEqual(legacy.observation(recovery["id"])["severity"], "normal")
        self.assertEqual(legacy.smtp_settings()["min_severity"], "fault")

    def test_baseline_preview_and_confirmation_use_the_latest_evidence(self):
        first = self.save("normal")
        failed = self.save("medium", {"ip": A, "tls": {"status": "fail"}, "content": {"status": "unknown"}})
        request = SimpleNamespace(state=SimpleNamespace(user={"role": "admin"}))
        routes = {route.path: route.endpoint for route in self.app.routes if hasattr(route, "endpoint")}
        for sequence in ([first["id"], failed["id"]], [failed["id"], first["id"]]):
            batch = BaselineBatch(observation_ids=sequence)
            preview = routes["/api/baselines/preview"](batch, request)
            self.assertEqual(preview["items"][0]["observation_id"], failed["id"])
            self.assertEqual(routes["/api/baselines/batch"](batch, request)["approved"], 0)
        latest = self.save("normal")
        batch = BaselineBatch(addresses=[{"observation_id": latest["id"], "ip": A}])
        self.assertEqual(routes["/api/baselines/preview"](batch, request)["items"][0]["status"], "eligible")
        self.save("unknown")
        self.assertEqual(routes["/api/baselines/batch"](batch, request)["skipped"], 1)
        self.assertEqual(self.db.baselines(), [])

    def test_history_picker_uses_per_ip_evidence_and_live_official_ranges(self):
        from fastapi import HTTPException

        path = "/api/baselines/history/{target_id}/{resolver_id}"
        routes = {next(iter(r.methods)): r.endpoint for r in self.app.routes if r.path == path}
        request = SimpleNamespace(state=SimpleNamespace(user={"role": "admin"}))
        self.target = self.db.update_config("targets", self.target["id"], {"official_ranges": "microsoft365"})
        pair = self.target["id"], self.resolver["id"]
        self.db.save_official_ranges("microsoft365", ["2001:db8::/32"])
        ips = [A, "2001:db8::1", "8.8.8.8", "9.9.9.9"]
        result = {"severity": "normal", "category": "normal", "reasons": [],
                  "config_snapshot": evidence_config(self.target, self.resolver)}
        first = self.db.save_observation(self.target, self.resolver, {"status": "ok", "ips": ips}, [],
                                         [fp_endpoint(ip) for ip in ips], result)
        self.db.add_baseline(first, ips[2], "manual", 7)
        self.db.save_observation(self.target, self.resolver, {"status": "ok", "ips": [ips[3]]}, [],
                                 [{"ip": ips[3], "tls": {"status": "fail"}}], result)
        items = routes["GET"](*pair, request)["items"]
        self.assertEqual([(i["ip"], i["observation_id"]) for i in items], [(A, first["id"])])
        batch = BaselineBatch(addresses=[{"observation_id": first["id"], "ip": A}])
        self.db.save_official_ranges("microsoft365", [A + "/32"])
        with self.assertRaises(HTTPException) as changed:
            routes["POST"](*pair, batch, request)
        self.assertEqual(changed.exception.status_code, 409)
        self.db.save_official_ranges("microsoft365", ["2001:db8::/32"])
        self.assertEqual(routes["POST"](*pair, batch, request)["approved"], 1)
        self.assertEqual(routes["GET"](*pair, request)["items"], [])
        viewer = SimpleNamespace(state=SimpleNamespace(user={"role": "viewer"}))
        with self.assertRaises(HTTPException) as denied:
            routes["GET"](*pair, viewer)
        self.assertEqual(denied.exception.status_code, 403)

    def test_current_trust_is_scoped_and_repeated_approval_preserves_expiry(self):
        first = self.save("normal")
        request = SimpleNamespace(state=SimpleNamespace(user={"role": "admin"}))
        routes = {route.path: route.endpoint for route in self.app.routes if hasattr(route, "endpoint")}
        detail = routes["/api/observations/{identifier}"]
        batch = BaselineBatch(observation_ids=[first["id"]], expires_days=365)
        self.assertEqual(detail(first["id"])["approval"][A]["status"], "eligible")
        entry = self.db.add_baseline(first, A, "reference_verified", 7)
        self.assertEqual(detail(first["id"])["approval"][A]["status"], "trusted")
        duplicate = routes["/api/baselines/batch"](batch, request)
        self.assertEqual((duplicate["approved"],duplicate["skipped"]), (0,1))
        self.assertEqual(duplicate["items"][0]["status"], "trusted")
        self.assertEqual(self.db.baselines()[0]["expires_at"], entry["expires_at"])
        self.assertEqual(self.db.baselines()[0]["source"], "reference_verified")
        original_target, original_resolver = self.target, self.resolver
        self.resolver = self.db.create_config("resolvers", ResolverInput(name="other", address="192.0.2.54").model_dump())
        self.assertEqual(detail(self.save("normal")["id"])["approval"][A]["status"], "eligible")
        self.resolver = original_resolver
        self.target = self.db.create_config("targets", TargetInput(domain="other.example.com").model_dump())
        self.assertEqual(detail(self.save("normal")["id"])["approval"][A]["status"], "eligible")
        self.target = original_target
        with self.db.connect() as conn:
            conn.execute("UPDATE baselines SET expires_at='2000-01-01T00:00:00+00:00' WHERE id=?", (entry["id"],))
        self.assertEqual(detail(first["id"])["approval"][A]["status"], "eligible")
        self.assertEqual(routes["/api/baselines/batch"](batch, request)["approved"], 1)
        self.db.revoke_baseline(entry["id"])
        self.assertEqual(detail(first["id"])["approval"][A]["status"], "blocked")

    def test_revoke_selection_is_atomic_and_scoped_to_one_dns(self):
        first = self.db.add_baseline(self.save("normal"), A, "manual", 90)
        self.resolver = self.db.create_config("resolvers", ResolverInput(name="another", address="192.0.2.55").model_dump())
        other = self.db.add_baseline(self.save("normal"), A, "manual", 90)
        ids = [first["id"], other["id"]]
        self.assertEqual(self.db.revoke_selection(ids), 0)
        self.assertEqual(self.db.revoke_selection([first["id"], 99999]), 0)
        self.assertEqual({row["id"] for row in self.db.baselines()}, set(ids))
        self.assertEqual(self.db.revoke_selection([first["id"]]), 1)
        self.assertEqual(self.db.revoke_selection([first["id"]]), 0)
        with self.db.connect() as conn:
            conn.execute("UPDATE baselines SET expires_at='2000-01-01' WHERE id=?", (other["id"],))
        self.assertEqual(self.db.revoke_selection([other["id"]]), 0)
        with self.db.connect() as conn:
            self.assertFalse(conn.execute("SELECT revoked FROM baselines WHERE id=?", (other["id"],)).fetchone()[0])

    def test_dashboard_and_unresolved_filter_include_acknowledged_alerts(self):
        self.save("high")
        alert = self.db.alerts("open")[0]
        self.assertEqual(self.db.dashboard()["summary"]["unacknowledged_high"], 1)
        self.db.acknowledge(alert["id"])
        summary = self.db.dashboard()["summary"]
        self.assertEqual((summary["unacknowledged_high"], summary["open_alerts"]), (0, 1))
        self.assertEqual([item["id"] for item in self.db.alerts("unresolved")], [alert["id"]])

    def test_real_http_account_changes_and_authenticated_dashboard(self):
        viewer = self.db.create_user("reviewer", hash_password("review-viewer-password"), "viewer", True)
        self.db.create_user("admin", hash_password("review-admin-password"), "admin", True)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
            server = uvicorn.Server(uvicorn.Config(self.app, log_level="error"))
            thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
            thread.start()
            try:
                deadline = monotonic() + 8
                while not server.started and thread.is_alive() and monotonic() < deadline:
                    sleep(.05)
                self.assertTrue(server.started)
                url = f"http://127.0.0.1:{port}"
                def session():
                    return build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
                def call(client, path, method="GET", body=None, csrf=None):
                    headers = {"Content-Type": "application/json"}
                    if csrf:
                        headers["X-CSRF-Token"] = csrf
                    req = Request(url + path, method=method, headers=headers,
                                  data=json.dumps(body).encode() if body is not None else None)
                    try:
                        with client.open(req, timeout=5) as response:
                            return response.status, response.read()
                    except HTTPError as error:
                        return error.code, error.read()
                admin, user, other = session(), session(), session()
                login = {"username": "reviewer", "password": "review-viewer-password"}
                _, data = call(admin, "/api/auth/login", "POST", {"username": "admin", "password": "review-admin-password"})
                admin_csrf = json.loads(data)["csrf"]
                _, data = call(user, "/api/auth/login", "POST", login)
                user_csrf = json.loads(data)["csrf"]
                self.assertEqual(call(other, "/api/auth/login", "POST", login)[0], 200)
                self.assertEqual(call(user, "/api/auth/password", "POST",
                                      {"current_password": "wrong", "new_password": "review-new-password"}, user_csrf)[0], 422)
                self.assertEqual(call(admin, f"/api/users/{viewer['id']}", "PATCH",
                                      {"role": "viewer", "enabled": True}, admin_csrf)[0], 200)
                self.assertEqual(call(user, "/api/dashboard")[0], 200)
                self.assertEqual(call(other, "/api/auth/session")[0], 200)
                self.assertEqual(call(user, "/api/auth/password", "POST",
                                      {"current_password": login["password"], "new_password": "review-new-password"}, user_csrf)[0], 200)
                self.assertEqual(call(other, "/api/auth/session")[0], 401)
                self.assertIn(b'id="account-menu"', call(user, "/")[1])
                self.assertIn(b"/static/app.js?v=", call(user, "/")[1])
                self.assertEqual(call(user, "/api/alerts")[0], 200)
            finally:
                server.should_exit = True
                thread.join(timeout=8)


if __name__ == "__main__":
    unittest.main()
