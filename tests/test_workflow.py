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
    target = add_target(db)
    watched = add_resolver(db)
    for name, address, host in [("ref1", "8.8.8.8", "one.example"), ("ref2", "9.9.9.9", "two.example")]:
        add_resolver(db, name=name, address=address, role="reference", transport="doh", doh_url=f"https://{host}/dns-query")

    async def query(domain, resolver, timeout):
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
async def test_without_reference_consensus_history_does_not_become_trusted(db, settings, monkeypatch):
    target, watched = add_target(db), add_resolver(db)

    async def query(domain, resolver, timeout):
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

    async def query(domain, resolver, timeout):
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

    async def query(domain, resolver, timeout):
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

    async def query(domain, resolver, timeout):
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
        assert client.get("/").status_code == 200
        assert client.get("/api/dashboard").status_code == 401
        headers = {"Authorization": "Bearer test-secret"}
        assert client.get("/api/dashboard", headers=headers).status_code == 200
        assert client.get("/api/dashboard", headers={**headers, "Sec-Fetch-Site": "cross-site"}).status_code == 403
        assert client.post("/api/targets", json={"domain": "example.com"}, headers={**headers, "Origin": "https://attacker.example"}).status_code == 403
        assert client.get("/api/dashboard", headers={**headers, "Host": "attacker.example"}).status_code == 400
        assert client.post("/api/targets", content='{"domain":"example.com"}', headers={**headers, "Content-Type": "text/plain"}).status_code == 415
        assert client.get("/api/dashboard", headers=headers).headers["Cache-Control"] == "no-store"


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

    async def query(domain, resolver, timeout):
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
