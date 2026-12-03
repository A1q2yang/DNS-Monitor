from dataclasses import replace
import sqlite3

import pytest
from fastapi.testclient import TestClient

from dnswatch import service
from dnswatch.db import Database, after, now_utc
from dnswatch.models import TargetInput, ResolverInput
from dnswatch.web import create_app
from conftest import add_resolver, add_target, dns_answer, endpoint


def result(severity):
    return {"severity": severity, "category": "normal" if severity == "normal" else "suspected_pollution", "reasons": [f"{severity} evidence"], "signals": {"dns": {"status": "pass" if severity == "normal" else "fail", "reference_count": 2}}}


def test_complete_collection_auto_verifies_only_reference_supported_addresses(db, settings, monkeypatch):
    target = add_target(db, page_checks={"strategy": "baseline"})
    watched = add_resolver(db)
    for name, address, host in [("ref1", "8.8.8.8", "one.example"), ("ref2", "9.9.9.9", "two.example")]:
        add_resolver(db, name=name, address=address, role="reference", transport="doh", doh_url=f"https://{host}/dns-query")

    async def query(domain, resolver, timeout, **kwargs):
        return dns_answer(resolver)

    async def inspect(domain, ip, target, **kwargs):
        return endpoint(ip)

    monkeypatch.setattr(service, "query_dns", query)
    monkeypatch.setattr(service, "inspect_endpoint", inspect)
    import asyncio
    first = asyncio.run(service.collect_target(db, settings, target["id"]))[0]
    assert first["severity"] == "low"
    assert first["result"]["signals"]["content"]["status"] == "unknown"
    assert len(db.baselines()) == 1
    assert db.baselines()[0]["source"] == "reference_verified"
    second = asyncio.run(service.collect_target(db, settings, target["id"]))[0]
    assert second["severity"] == "normal"
    assert db.alerts() == []
    assert len(db.observations()) == 2
    assert first["dns"]["queries"][0]["wire_base64"] == "test-evidence"


@pytest.mark.asyncio
async def test_auto_baseline_ignores_unreachable_ipv6(db, settings, monkeypatch):
    target = add_target(db)
    add_resolver(db)
    for name, address, host in [("ref1", "8.8.8.8", "one.example"), ("ref2", "9.9.9.9", "two.example")]:
        add_resolver(db, name=name, address=address, role="reference", transport="doh", doh_url=f"https://{host}/dns-query")
    ipv6 = "2603:1047:1:168::12"

    async def query(domain, resolver, timeout, **kwargs):
        answer = dns_answer(resolver)
        if resolver["role"] == "monitored":
            answer["ips"] = ["1.1.1.1", ipv6]
        return answer

    async def inspect(domain, ip, target, **kwargs):
        if ":" in ip:
            return {"ip": ip, "skipped": True, "tls": {"status": "skipped"}, "content": {"status": "skipped"}}
        return endpoint(ip)

    monkeypatch.setattr(service, "query_dns", query)
    monkeypatch.setattr(service, "inspect_endpoint", inspect)
    observation = (await service.collect_target(db, settings, target["id"]))[0]
    assert observation["result"]["signals"]["dns"]["unverified_ips"] == [ipv6]
    assert observation["result"]["signals"]["content"]["skipped_ips"] == [ipv6]
    baselines = db.baselines()
    assert len(baselines) == 1 and baselines[0]["ip"] == "1.1.1.1"
    assert baselines[0]["source"] == "reference_verified"


@pytest.mark.asyncio
async def test_without_reference_consensus_history_does_not_become_trusted(db, settings, monkeypatch):
    target, watched = add_target(db), add_resolver(db)

    async def query(domain, resolver, timeout, **kwargs):
        return dns_answer(resolver)

    async def inspect(domain, ip, target, **kwargs):
        return endpoint(ip)

    monkeypatch.setattr(service, "query_dns", query)
    monkeypatch.setattr(service, "inspect_endpoint", inspect)
    for _ in range(3):
        observation = (await service.collect_target(db, settings, target["id"]))[0]
    assert observation["severity"] == "low"
    assert db.baselines() == []
    assert len(db.alerts()) == 1
    assert db.alerts()[0]["occurrences"] == 3


@pytest.mark.asyncio
async def test_high_alert_is_immediate_and_failed_tls_cannot_enter_baseline(db, settings, monkeypatch):
    target = add_target(db)
    watched = add_resolver(db)
    for n, address in enumerate(("8.8.8.8", "9.9.9.9")):
        add_resolver(db, name=f"ref{n}", address=address, role="reference", transport="doh", doh_url=f"https://ref{n}.example/dns-query")

    async def query(domain, resolver, timeout, **kwargs):
        return dns_answer(resolver, "5.5.5.5" if resolver["role"] == "monitored" else "1.1.1.1")

    async def inspect(domain, ip, target, **kwargs):
        return endpoint(ip, tls="fail", content="unknown")

    monkeypatch.setattr(service, "query_dns", query)
    monkeypatch.setattr(service, "inspect_endpoint", inspect)
    item = (await service.collect_target(db, settings, target["id"]))[0]
    assert item["severity"] == "high"
    assert len(db.alerts(status="open")) == 1
    assert db.baselines() == []


def test_duplicate_reference_service_does_not_count_twice():
    references = [{"doh_url": "https://same.example/dns-query", "address": "1.1.1.1"}, {"doh_url": "https://same.example/other", "address": "1.0.0.1"}, {"doh_url": "https://other.example/dns-query", "address": "1.1.1.1"}]
    assert len(service.independent_references(references)) == 1


def test_alert_confirmation_dedup_ack_escalation_unknown_and_recovery(db):
    target, resolver = add_target(db), add_resolver(db)
    answer = dns_answer(resolver)
    save = lambda severity: db.save_observation(target, resolver, answer, [], [endpoint()], result(severity))
    save("low")
    assert not db.alerts()
    save("low")
    event = db.alerts()[0]
    assert event["occurrences"] == 2
    db.acknowledge(event["id"])
    save("low")
    assert db.alerts()[0]["status"] == "acknowledged"
    high = save("high")
    event = db.alerts()[0]
    assert event["severity"] == "high" and event["status"] == "open"
    assert event["observation_id"] == high["id"]
    save("unknown")
    assert db.alerts()[0]["status"] == "open"
    save("fault")
    save("fault")
    assert db.alerts()[0]["severity"] == "high"
    assert db.alerts()[0]["observation_id"] == high["id"]
    save("normal")
    assert db.alerts()[0]["status"] == "open"
    save("normal")
    assert db.alerts()[0]["status"] == "resolved"
    save("high")
    assert len(db.alerts()) == 2


def test_configuration_archive_preserves_observation_snapshots_and_revokes_trust(db):
    target, resolver = add_target(db), add_resolver(db)
    item = db.save_observation(target, resolver, dns_answer(resolver), [], [endpoint()], result("high"))
    db.add_baseline(item, "1.1.1.1", "manual", 90)
    db.archive_config("targets", target["id"])
    db.archive_config("resolvers", resolver["id"])
    assert not db.baselines()
    assert not db.list_config("targets")
    assert db.observation(item["id"])["domain"] == "example.com"
    assert db.alerts()[0]["status"] == "resolved"
    assert add_target(db)["id"] != target["id"]


def test_rule_change_revokes_baselines_but_not_history(db):
    target, resolver = add_target(db), add_resolver(db)
    item = db.save_observation(target, resolver, dns_answer(resolver), [], [endpoint()], result("low"))
    db.add_baseline(item, "1.1.1.1", "manual", 90)
    db.update_config("targets", target["id"], {"expected_title": "New site"})
    assert not db.baselines()
    assert db.observation(item["id"])


def test_expired_baseline_is_not_used(db):
    target, resolver = add_target(db), add_resolver(db)
    item = db.save_observation(target, resolver, dns_answer(resolver), [], [endpoint()], result("low"))
    baseline = db.add_baseline(item, "1.1.1.1", "manual", 90)
    with db.connect() as conn:
        conn.execute("UPDATE baselines SET expires_at=? WHERE id=?", (after(-1), baseline["id"]))
    assert db.baselines() == []


def test_worker_can_reacquire_its_own_expired_lease_after_sleep(db):
    add_target(db)
    assert db.acquire_worker("worker-one")
    with db.connect() as conn:
        conn.execute("UPDATE worker_lease SET expires_at=?", (after(-1),))
    assert db.acquire_worker("worker-one")
    assert db.heartbeat("worker-one")
    db.release_worker("worker-one")


def test_worker_lease_recovery_and_job_dedup(db):
    target = add_target(db)
    one = db.enqueue(target["id"])
    assert db.enqueue(target["id"])["id"] == one["id"]
    assert db.acquire_worker("worker-one")
    assert not db.acquire_worker("worker-two")
    assert db.claim_job()["id"] == one["id"]
    with db.connect() as conn:
        conn.execute("UPDATE worker_lease SET expires_at=?", (after(-1),))
    assert db.acquire_worker("worker-two")
    assert db.get_job(one["id"])["status"] == "queued"
    assert not db.heartbeat("worker-one")
    db.release_worker("worker-one")
    assert db.worker_status()["online"]
    db.release_worker("worker-two")
    assert not db.worker_status()["online"]


@pytest.mark.asyncio
async def test_manual_queue_worker_end_to_end_and_lease_cleanup(db, settings, monkeypatch):
    target, resolver = add_target(db), add_resolver(db)

    async def query(domain, resolver, timeout, **kwargs):
        return dns_answer(resolver)

    async def inspect(domain, ip, target, **kwargs):
        return endpoint(ip)

    monkeypatch.setattr(service, "query_dns", query)
    monkeypatch.setattr(service, "inspect_endpoint", inspect)
    job = db.enqueue(target["id"])
    await service.run_worker(db, settings, once=True, schedule=False)
    assert db.get_job(job["id"])["status"] == "done"
    assert len(db.observations()) == 1
    assert not db.worker_status()["online"]


@pytest.mark.asyncio
async def test_configuration_changed_during_probe_is_preserved_without_trust(db, settings, monkeypatch):
    target, resolver = add_target(db), add_resolver(db)

    async def query(domain, resolver, timeout, **kwargs):
        db.update_config("targets", target["id"], {"domain": "changed.example"})
        return dns_answer(resolver)

    async def inspect(domain, ip, target, **kwargs):
        return endpoint(ip)

    monkeypatch.setattr(service, "query_dns", query)
    monkeypatch.setattr(service, "inspect_endpoint", inspect)
    observation = (await service.collect_target(db, settings, target["id"]))[0]
    assert observation["severity"] == "unknown"
    assert observation["domain"] == "example.com"
    assert not db.baselines()


def test_backup_includes_committed_wal_and_leaves_original(db, tmp_path):
    add_target(db)
    destination = tmp_path / "backup.db"
    db.backup(destination)
    restored = Database(destination)
    assert restored.list_config("targets")[0]["domain"] == "example.com"
    assert db.list_config("targets")


def test_api_config_lifecycle_validation_and_manual_scan(client):
    target = client.post("/api/targets", json={"domain": "EXAMPLE.COM."}).json()
    assert target["domain"] == "example.com"
    assert client.post("/api/targets", json={"domain": "https://example.com"}).status_code == 422
    assert client.post("/api/targets", json={"domain": "example.com"}).status_code == 409
    assert client.post(f"/api/targets/{target['id']}/scan").status_code == 409
    resolver_response = client.post("/api/resolvers", json={"name": "内网 DNS", "address": "192.168.1.53"})
    assert resolver_response.status_code == 201
    job = client.post(f"/api/targets/{target['id']}/scan").json()
    assert client.get(f"/api/jobs/{job['job_id']}").json()["status"] == "queued"
    assert client.patch(f"/api/targets/{target['id']}", json={"interval_seconds": 5}).status_code == 422
    assert client.patch(f"/api/targets/{target['id']}", json={"domain": "other.example", "id": 1}).status_code == 422
    assert client.patch(f"/api/targets/{target['id']}", json={"enabled": False}).json()["enabled"] is False
    assert client.delete(f"/api/targets/{target['id']}").status_code == 200
    assert client.get(f"/api/jobs/{job['job_id']}").json()["status"] == "failed"


def test_reference_requires_authenticated_fixed_bootstrap(client):
    basic = {"name": "参照", "address": "8.8.8.8", "role": "reference"}
    assert client.post("/api/resolvers", json=basic).status_code == 422
    for url in ("http://dns.example/dns-query", "https://user:pass@dns.example/dns-query", "https://dns.example:8443/dns-query"):
        assert client.post("/api/resolvers", json={**basic, "transport": "doh", "doh_url": url}).status_code == 422
    assert client.post("/api/resolvers", json={**basic, "transport": "doh", "doh_url": "https://dns.example/dns-query"}).status_code == 201


def test_api_bearer_auth_origin_and_host_enforcement(settings):
    secured = replace(settings, token="test-secret")
    with TestClient(create_app(secured)) as client:
        assert client.get("/", follow_redirects=False).status_code == 303
        assert client.get("/api/dashboard").status_code == 401
        headers = {"Authorization": "Bearer test-secret"}
        assert client.get("/api/dashboard", headers=headers).status_code == 200
        assert client.get("/api/dashboard", headers={**headers, "Sec-Fetch-Site": "cross-site"}).status_code == 403
        assert client.post("/api/targets", json={"domain": "example.com"}, headers={**headers, "Origin": "https://attacker.example"}).status_code == 403
        assert client.get("/api/dashboard", headers={**headers, "Host": "attacker.example"}).status_code == 400
        assert client.post("/api/targets", content='{"domain":"example.com"}', headers={**headers, "Content-Type": "text/plain"}).status_code == 415
        assert client.get("/api/dashboard", headers=headers).headers["Cache-Control"] == "no-store"


def test_login_is_required_for_pages_and_api(settings):
    with TestClient(create_app(settings)) as client:
        page = client.get("/", follow_redirects=False)
        assert page.status_code == 303 and page.headers["location"] == "/login"
        assert client.get("/api/dashboard").status_code == 401
        assert client.get("/api/health").status_code == 200
        assert client.get("/login").status_code == 200


def test_login_cookie_csrf_and_logout(settings):
    with TestClient(create_app(settings)) as client:
        login = client.post("/api/auth/login", json={"username": "admin", "password": "test-password-123"})
        assert login.status_code == 200
        cookie = login.headers["set-cookie"].lower()
        assert "httponly" in cookie and "samesite=strict" in cookie
        csrf = login.json()["csrf"]
        assert csrf and client.get("/api/dashboard").status_code == 200
        assert client.post("/api/targets", json={"domain": "csrf.example"}).status_code == 403
        created = client.post("/api/targets", json={"domain": "csrf.example"}, headers={"X-CSRF-Token": csrf})
        assert created.status_code == 201
        assert client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
        assert client.get("/api/dashboard").status_code == 401


def test_login_failure_is_generic_and_rate_limited(settings):
    with TestClient(create_app(settings)) as client:
        for _ in range(5):
            response = client.post("/api/auth/login", json={"username": "admin", "password": "wrong-password"})
            assert response.status_code == 401
            assert response.json()["detail"] == "用户名或密码错误"
        blocked = client.post("/api/auth/login", json={"username": "admin", "password": "test-password-123"})
        assert blocked.status_code == 429


def test_password_change_invalidates_old_password(settings):
    with TestClient(create_app(settings)) as client:
        login = client.post("/api/auth/login", json={"username": "admin", "password": "test-password-123"})
        csrf = login.json()["csrf"]
        changed = client.post("/api/auth/password", headers={"X-CSRF-Token": csrf},
                              json={"current_password": "test-password-123", "new_password": "another-strong-pass-456"})
        assert changed.status_code == 200
        client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
        assert client.post("/api/auth/login", json={"username": "admin", "password": "test-password-123"}).status_code == 401
        assert client.post("/api/auth/login", json={"username": "admin", "password": "another-strong-pass-456"}).status_code == 200


def test_viewer_account_is_read_only(client, settings, db):
    created = client.post("/api/users", json={"username": "viewer1", "password": "viewer-pass-123", "role": "viewer"})
    assert created.status_code == 201
    assert created.json()["role"] == "viewer" and "password_hash" not in created.json()
    listed = client.get("/api/users").json()["items"]
    assert any(user["username"] == "viewer1" and user["enabled"] for user in listed)

    with TestClient(create_app(settings)) as viewer:
        login = viewer.post("/api/auth/login", json={"username": "viewer1", "password": "viewer-pass-123"})
        assert login.status_code == 200
        headers = {"X-CSRF-Token": login.json()["csrf"]}
        assert viewer.get("/api/dashboard").status_code == 200
        assert viewer.get("/api/baselines/candidates").status_code == 200
        assert viewer.get("/api/ranges").status_code == 200
        assert viewer.get("/api/users").status_code == 403
        assert viewer.post("/api/targets", json={"domain": "viewer.example"}, headers=headers).status_code == 403
        assert viewer.post("/api/targets/1/scan", headers=headers).status_code == 403
        assert viewer.post("/api/alerts/1/ack", headers=headers).status_code == 403


def test_user_disable_reset_and_delete(client, settings):
    client.post("/api/users", json={"username": "operator1", "password": "operator-pass-123", "role": "viewer"})
    with TestClient(create_app(settings)) as user:
        login = user.post("/api/auth/login", json={"username": "operator1", "password": "operator-pass-123"})
        assert login.status_code == 200
        user_id = next(item["id"] for item in client.get("/api/users").json()["items"] if item["username"] == "operator1")
        assert client.patch(f"/api/users/{user_id}", json={"enabled": False}).status_code == 200
        assert user.get("/api/dashboard").status_code == 401
        assert user.post("/api/auth/login", json={"username": "operator1", "password": "operator-pass-123"}).status_code == 401
        assert client.patch(f"/api/users/{user_id}", json={"enabled": True, "password": "new-operator-pass-456"}).status_code == 200
        assert user.post("/api/auth/login", json={"username": "operator1", "password": "operator-pass-123"}).status_code == 401
        assert user.post("/api/auth/login", json={"username": "operator1", "password": "new-operator-pass-456"}).status_code == 200
        assert client.delete(f"/api/users/{user_id}").status_code == 200
        assert not any(item["username"] == "operator1" for item in client.get("/api/users").json()["items"])


def test_user_management_validation_and_self_protection(client):
    assert client.post("/api/users", json={"username": "bad", "password": "short", "role": "viewer"}).status_code == 422
    assert client.post("/api/users", json={"username": "bad", "password": "long-enough-pass-123", "role": "owner"}).status_code == 422
    assert client.post("/api/users", json={"username": "admin", "password": "long-enough-pass-123", "role": "viewer"}).status_code == 409
    me = client.get("/api/auth/session").json()["user"]
    assert client.patch(f"/api/users/{me['id']}", json={"enabled": False}).status_code == 409
    assert client.delete(f"/api/users/{me['id']}").status_code == 409


def test_manual_baseline_requires_same_config_and_verified_tls(client, db):
    target, resolver = add_target(db), add_resolver(db)
    evidence = result("low")
    evidence["config_snapshot"] = service.evidence_config(target, resolver)
    item = db.save_observation(target, resolver, dns_answer(resolver), [], [endpoint()], evidence)
    approval = {"observation_id": item["id"], "ip": "1.1.1.1"}
    assert client.post("/api/baselines", json={**approval, "ip": "8.8.8.8"}).status_code == 422
    assert client.post("/api/baselines", json=approval).status_code == 201
    assert client.get("/api/baselines").json()["items"][0]["source"] == "manual"
    client.patch(f"/api/targets/{target['id']}", json={"expected_text": "updated"})
    assert client.post("/api/baselines", json=approval).status_code == 409
    target = db.get_config("targets", target["id"])
    evidence["config_snapshot"] = service.evidence_config(target, resolver)
    bad = db.save_observation(target, resolver, dns_answer(resolver), [], [endpoint(tls="fail")], evidence)
    assert client.post("/api/baselines", json={"observation_id": bad["id"], "ip": "1.1.1.1"}).status_code == 409


def test_manual_baseline_does_not_approve_stale_evidence(client, db):
    target, resolver = add_target(db), add_resolver(db)
    answer = dns_answer(resolver)
    answer["checked_at"] = after(-90000)
    evidence = {**result("low"), "config_snapshot": service.evidence_config(target, resolver)}
    item = db.save_observation(target, resolver, answer, [], [endpoint()], evidence)
    assert client.post("/api/baselines", json={"observation_id": item["id"], "ip": "1.1.1.1"}).status_code == 409


def test_manual_baseline_rejects_business_mismatch_even_when_page_was_fetched(client, db):
    target, resolver = add_target(db, expected_text="corporate portal"), add_resolver(db)
    answer, checks = dns_answer(resolver), [endpoint()]
    checked_target = {**target, "_now": now_utc()}
    evidence = service.evaluate(checked_target, answer, [], checks, [])
    evidence["config_snapshot"] = service.evidence_config(target, resolver)
    item = db.save_observation(target, resolver, answer, [], checks, evidence)
    assert item["endpoints"][0]["content"]["status"] == "pass"
    assert item["result"]["per_ip"]["1.1.1.1"]["content"] == "fail"
    assert client.post("/api/baselines", json={"observation_id": item["id"], "ip": "1.1.1.1"}).status_code == 409


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["pause_target", "disable_reference", "replace_reference"])
async def test_inflight_configuration_changes_cannot_establish_trust(db, settings, monkeypatch, change):
    target, watched = add_target(db), add_resolver(db)
    refs = []
    for n, address in enumerate(("8.8.8.8", "9.9.9.9")):
        refs.append(add_resolver(db, name=f"ref{n}", address=address, role="reference", transport="doh", doh_url=f"https://ref{n}.example/dns-query"))

    async def query(domain, resolver, timeout, **kwargs):
        return dns_answer(resolver)

    async def inspect(domain, ip, target, **kwargs):
        if change == "pause_target":
            db.update_config("targets", target["id"], {"enabled": False})
        elif change == "disable_reference":
            db.update_config("resolvers", refs[0]["id"], {"enabled": False})
        else:
            db.update_config("resolvers", refs[0]["id"], {"address": "8.8.4.4"})
        return endpoint(ip)

    monkeypatch.setattr(service, "query_dns", query)
    monkeypatch.setattr(service, "inspect_endpoint", inspect)
    item = (await service.collect_target(db, settings, target["id"]))[0]
    assert item["severity"] == "unknown"
    assert not item["result"]["baseline_eligible"]
    assert not db.baselines()


def test_baseline_write_checks_configuration_inside_transaction(db):
    target, resolver = add_target(db), add_resolver(db)
    evidence = {**result("low"), "config_snapshot": service.evidence_config(target, resolver)}
    item = db.save_observation(target, resolver, dns_answer(resolver), [], [endpoint()], evidence)
    db.update_config("targets", target["id"], {"expected_text": "changed after save"})
    assert db.add_baseline(item, "1.1.1.1", "reference_verified", 90) is None
    assert not db.baselines()


def test_revoked_baseline_is_not_reapproved_using_old_evidence(db):
    target, resolver = add_target(db), add_resolver(db)
    evidence = {**result("low"), "config_snapshot": service.evidence_config(target, resolver)}
    item = db.save_observation(target, resolver, dns_answer(resolver), [], [endpoint()], evidence)
    baseline = db.add_baseline(item, "1.1.1.1", "manual", 90)
    assert db.revoke_baseline(baseline["id"])
    assert db.add_baseline(item, "1.1.1.1", "reference_verified", 90) is None


def test_stale_worker_cannot_write_after_another_worker_takes_over(db):
    target, resolver = add_target(db), add_resolver(db)
    job = db.enqueue(target["id"])
    assert db.acquire_worker("old")
    db.claim_job(owner="old")
    with db.connect() as conn:
        conn.execute("UPDATE worker_lease SET expires_at=?", (after(-1),))
    assert db.acquire_worker("new")
    with pytest.raises(RuntimeError, match="租约"):
        db.finish_job(job["id"], owner="old")
    with pytest.raises(RuntimeError, match="租约"):
        db.save_observation(target, resolver, dns_answer(resolver), [], [endpoint()], result("high"), owner="old")
    assert db.get_job(job["id"])["status"] == "queued"
    assert not db.observations()


def test_pause_cancels_scheduled_jobs_but_allows_explicit_manual_scan(db):
    target = add_target(db)
    job = db.enqueue(target["id"], "scheduled")
    db.update_config("targets", target["id"], {"enabled": False})
    assert db.get_job(job["id"])["status"] == "failed"
    assert db.claim_job() is None
    manual = db.enqueue(target["id"], "manual")
    assert db.claim_job()["id"] == manual["id"]


def test_high_event_requires_repeated_complete_recovery_with_references(db):
    target, resolver = add_target(db), add_resolver(db)
    db.save_observation(target, resolver, dns_answer(resolver), [], [endpoint()], result("high"))
    incomplete = result("normal")
    incomplete["signals"]["dns"]["reference_count"] = 1
    for _ in range(3):
        db.save_observation(target, resolver, dns_answer(resolver), [], [endpoint()], incomplete)
    assert db.alerts()[0]["status"] == "open"
    for index in range(2):
        db.save_observation(target, resolver, dns_answer(resolver), [], [endpoint()], result("normal"))
        assert db.alerts()[0]["status"] == ("open" if index == 0 else "resolved")


def test_target_detection_settings_defaults_and_validation(client):
    target = client.post("/api/targets", json={"domain": "settings.example"}).json()
    assert target["content_mode"] == "auto"
    assert target["strict_assets"] is True
    assert target["text_similarity"] == 0.85
    assert target["structure_similarity"] == 0.90
    assert target["request_timeout"] == 10
    assert target["ip_families"] == "auto"
    assert target["official_ranges"] == ""
    changed = client.patch(f"/api/targets/{target['id']}", json={
        "content_mode": "text", "strict_assets": False, "text_similarity": 0.9,
        "structure_similarity": 0.8, "request_timeout": 15, "ip_families": "ipv4",
        "official_ranges": "microsoft365",
    }).json()
    assert changed["content_mode"] == "text" and changed["strict_assets"] is False
    assert changed["text_similarity"] == 0.9 and changed["request_timeout"] == 15
    assert changed["ip_families"] == "ipv4" and changed["official_ranges"] == "microsoft365"
    assert client.post("/api/targets", json={"domain": "bad-mode.example", "content_mode": "bogus"}).status_code == 422
    assert client.post("/api/targets", json={"domain": "bad-threshold.example", "text_similarity": 1.5}).status_code == 422
    assert client.post("/api/targets", json={"domain": "bad-timeout.example", "request_timeout": 1}).status_code == 422
    assert client.post("/api/targets", json={"domain": "bad-family.example", "ip_families": "both"}).status_code == 422
    assert client.post("/api/targets", json={"domain": "bad-ranges.example", "official_ranges": "custom"}).status_code == 422


def test_recent_fingerprints_are_read_from_stored_endpoints(db):
    target, resolver = add_target(db), add_resolver(db)
    item = endpoint()
    item["content"]["fingerprint"] = {
        "version": 1, "kind": "html", "body_sha256": "body",
        "text": {"len": 120, "simhash": "abc", "sha256": ""},
        "html": {"dom_tags": ["html", "body"], "skeleton_sha": "skeleton", "meta": {}},
        "headers": {},
    }
    db.save_observation(target, resolver, dns_answer(resolver), [], [item], result("normal"))
    stored = db.recent_fingerprints(target["id"], resolver["id"])
    assert len(stored) == 1
    assert stored[0]["fingerprint"]["kind"] == "html"
    assert stored[0]["text"].startswith("Example Domain")


def test_observation_list_includes_signal_summary(client, db):
    target, resolver = add_target(db), add_resolver(db)
    evidence = {"severity": "low", "category": "change", "reasons": ["evidence"],
                "signals": {"dns": {"status": "pass", "official_ranges": {"status": "pass", "source": "microsoft365", "outside_ips": []}},
                            "tls": {"status": "pass", "skipped_ips": ["2001:db8::1"]},
                            "content": {"status": "pass", "skipped_ips": ["2001:db8::1"]}},
                "per_ip": {"1.1.1.1": {"tls": "pass", "content": "pass", "content_similarity": 0.9,
                                       "structure_similarity": 0.95}},
                "candidate_ips": ["1.1.1.1"], "baseline_eligible": True}
    db.save_observation(target, resolver, dns_answer(resolver), [], [endpoint()], evidence)
    item = client.get("/api/observations").json()["items"][0]
    assert item["signals"]["dns"]["status"] == "pass"
    assert item["official"]["status"] == "pass"
    assert item["skipped_count"] == 1
    assert item["candidate_count"] == 1
    assert item["baseline_eligible"] is True
    assert item["content_similarity"] == 0.9


def test_baseline_candidates_endpoint_and_removal(client, db):
    target, resolver = add_target(db), add_resolver(db)
    evidence = {**result("low"), "signals": {"dns": {"status": "pass"}},
                "per_ip": {"1.1.1.1": {"tls": "pass", "content": "pass"}},
                "candidate_ips": ["1.1.1.1"], "baseline_eligible": True}
    item = db.save_observation(target, resolver, dns_answer(resolver), [], [endpoint()], evidence)
    candidates = client.get("/api/baselines/candidates").json()["items"]
    assert len(candidates) == 1 and candidates[0]["ip"] == "1.1.1.1"
    assert candidates[0]["observation_id"] == item["id"]
    db.add_baseline(item, "1.1.1.1", "manual", 90)
    assert client.get("/api/baselines/candidates").json()["items"] == []


def test_resolver_health_and_reference_independence(client, db):
    target, monitored = add_target(db), add_resolver(db)
    first = add_resolver(db, name="ref-one", address="1.1.1.1", role="reference", transport="doh",
                         doh_url="https://same.example/dns-query")
    second = add_resolver(db, name="ref-two", address="1.0.0.1", role="reference", transport="doh",
                          doh_url="https://same.example/dns-query")
    answer = dns_answer(monitored)
    answer["latency_ms"] = 5
    references = [{"resolver_id": first["id"], "status": "ok", "latency_ms": 10, "checked_at": now_utc(), "ips": ["1.1.1.1"]},
                  {"resolver_id": second["id"], "status": "timeout", "latency_ms": None, "checked_at": now_utc(), "ips": []}]
    db.save_observation(target, monitored, answer, references, [endpoint()], result("low"))
    items = client.get("/api/resolvers").json()["items"]
    by_id = {item["id"]: item for item in items}
    assert by_id[monitored["id"]]["health"]["queries"] == 1
    assert by_id[monitored["id"]]["health"]["avg_latency_ms"] == 5.0
    assert by_id[first["id"]]["health"]["queries"] == 1
    assert by_id[first["id"]]["independent"] is True
    assert by_id[second["id"]]["independent"] is False


def test_alerts_and_dashboard_expose_signal_summary(client, db):
    target, resolver = add_target(db), add_resolver(db)
    answer = dns_answer(resolver)
    evidence = {**result("low"), "signals": {"dns": {"status": "pass",
                                                       "official_ranges": {"status": "pass", "source": "microsoft365", "outside_ips": []}},
                                             "tls": {"status": "pass", "skipped_ips": []},
                                             "content": {"status": "pass", "skipped_ips": []}},
                "per_ip": {"1.1.1.1": {"tls": "pass", "content": "pass"}},
                "candidate_ips": [], "baseline_eligible": False}
    db.save_observation(target, resolver, answer, [], [endpoint()], evidence)
    db.save_observation(target, resolver, answer, [], [endpoint()], evidence)
    alert = client.get("/api/alerts?status=open").json()["items"][0]
    assert alert["signals"]["dns"]["status"] == "pass"
    assert alert["streak_count"] >= 2
    assert alert["notification_status"] == "pending"
    dashboard = client.get("/api/dashboard").json()
    assert dashboard["signal_coverage"]["dns"]["pass"] >= 2
    assert dashboard["notifications_pending"] >= 1
    assert dashboard["signal_trends"] and dashboard["signal_trends"][0]["dns_fail"] == 0


def test_batch_baseline_approval_approves_only_eligible_ips(client, db):
    target, resolver = add_target(db), add_resolver(db)
    answer = dns_answer(resolver)
    answer["ips"] = ["1.1.1.1", "8.8.8.8"]
    evidence = {**result("low"), "config_snapshot": service.evidence_config(target, resolver)}
    checks = [endpoint(ip="1.1.1.1"), endpoint(ip="8.8.8.8", tls="fail", content="unknown")]
    item = db.save_observation(target, resolver, answer, [], checks, evidence)
    response = client.post("/api/baselines/batch", json={"observation_ids": [item["id"]]})
    assert response.status_code == 200
    summary = response.json()
    assert summary["approved"] == 1 and summary["skipped"] == 1
    baselines = db.baselines()
    assert len(baselines) == 1 and baselines[0]["ip"] == "1.1.1.1"
    assert baselines[0]["source"] == "manual"
