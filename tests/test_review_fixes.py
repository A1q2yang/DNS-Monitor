from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from types import SimpleNamespace

from fastapi.testclient import TestClient

from dnswatch.db import Database, after
from dnswatch.models import TargetInput
from dnswatch.probes import _simhash64
from dnswatch.security import hash_password
from dnswatch.web import _client_ip, _parse_trusted_proxies, create_app
from conftest import add_resolver, add_target, dns_answer, endpoint


def test_concurrent_database_initialize_handles_wal_race(tmp_path):
    db_path = tmp_path / "concurrent.db"

    def init_worker(_):
        db = Database(db_path)
        db.initialize()
        return True

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(init_worker, range(8)))
    assert all(results)
    db = Database(db_path)
    with db.connect() as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"


def test_enqueue_due_batches_targets_and_skips_active_jobs(db):
    t1 = db.create_config("targets", TargetInput(domain="a.example").model_dump())
    t2 = db.create_config("targets", TargetInput(domain="b.example").model_dump())
    t3 = db.create_config("targets", TargetInput(domain="c.example", enabled=False).model_dump())
    db.enqueue(t2["id"], "manual")

    db.enqueue_due()
    with db.connect() as conn:
        jobs = conn.execute("SELECT target_id, trigger, status FROM jobs ORDER BY target_id").fetchall()
        next_scans = {row["id"]: row["next_scan_at"] for row in conn.execute("SELECT id, next_scan_at FROM targets")}
    assert [(j["target_id"], j["trigger"], j["status"]) for j in jobs] == [
        (t1["id"], "scheduled", "queued"),
        (t2["id"], "manual", "queued"),
    ]
    assert next_scans[t1["id"]] is not None
    assert next_scans[t2["id"]] is not None
    assert next_scans[t3["id"]] is None


def test_client_ip_respects_trusted_proxies_only():
    def req(peer, xff=""):
        headers = {"x-forwarded-for": xff} if xff else {}
        return SimpleNamespace(client=SimpleNamespace(host=peer), headers=headers)

    # Without trusted proxies configured, XFF is ignored.
    assert _client_ip(req("127.0.0.1", "203.0.113.9"), ()) == "127.0.0.1"

    trusted = _parse_trusted_proxies(("127.0.0.1", "10.0.0.0/8"))
    # Untrusted peer cannot spoof XFF.
    assert _client_ip(req("198.51.100.5", "203.0.113.9"), trusted) == "198.51.100.5"
    # Trusted proxy chain walks right-to-left, ignoring attacker-prepended leftmost IP.
    assert _client_ip(req("127.0.0.1", "198.51.100.1, 203.0.113.9, 10.1.2.3"), trusted) == "203.0.113.9"
    # Malformed XFF falls back safely to peer.
    assert _client_ip(req("127.0.0.1", "not-an-ip"), trusted) == "127.0.0.1"


def test_login_lockout_isolates_users_behind_shared_proxy(settings):
    proxied = replace(settings, trusted_proxies=("127.0.0.1",))
    with TestClient(create_app(proxied)) as client:
        db = client.app.state.db
        db.create_user("alice", hash_password("alice-strong-pass-123"), role="viewer", enabled=True)
        for _ in range(5):
            resp = client.post("/api/auth/login", json={"username": "admin", "password": "wrong-password"})
            assert resp.status_code == 401
        # admin is locked out after 5 failures
        assert client.post("/api/auth/login", json={"username": "admin", "password": "test-password-123"}).status_code == 429
        # alice on the same shared IP is NOT locked out
        ok = client.post("/api/auth/login", json={"username": "alice", "password": "alice-strong-pass-123"})
        assert ok.status_code == 200


def test_prune_observations_preserves_referenced_and_recent_records(db):
    target, resolver = add_target(db), add_resolver(db)
    answer = dns_answer(resolver)
    normal = {"severity": "normal", "category": "normal", "reasons": [], "signals": {"dns": {"status": "pass"}}}
    high = {"severity": "high", "category": "suspected_pollution", "reasons": ["conflict"], "signals": {"dns": {"status": "fail"}}}

    obs_ids = []
    for i in range(6):
        res = high if i == 1 else normal
        obs = db.save_observation(target, resolver, answer, [], [endpoint()], res)
        obs_ids.append(obs["id"])
    # Link obs_ids[0] to a baseline (then revoke it to confirm revoked baselines still preserve FK)
    baseline = db.add_baseline(db.observation(obs_ids[0]), "93.184.216.34", "manual", 90)
    assert baseline is not None
    db.revoke_baseline(baseline["id"])

    # Age first 4 observations to 120 days ago; keep last 2 recent
    old_stamp = after(-120 * 86400)
    with db.connect() as conn:
        for oid in obs_ids[:4]:
            conn.execute("UPDATE observations SET checked_at=? WHERE id=?", (old_stamp, oid))
        # Also insert an old finished job
        conn.execute(
            "INSERT INTO jobs(id,target_id,status,trigger,created_at,finished_at) VALUES('old-job',?,'done','manual',?,?)",
            (target["id"], old_stamp, old_stamp),
        )

    assert db.prune_observations(0) == {"observations": 0, "jobs": 0, "notifications": 0}
    pruned = db.prune_observations(90, keep_per_pair=2)
    assert pruned["jobs"] == 1
    # obs_ids[0] kept (baseline FK), obs_ids[1] kept (alert FK), obs_ids[4..5] kept (recent 2)
    # obs_ids[2] and obs_ids[3] pruned!
    assert pruned["observations"] == 2
    with db.connect() as conn:
        remaining = [row[0] for row in conn.execute("SELECT id FROM observations ORDER BY id")]
    assert remaining == [obs_ids[0], obs_ids[1], obs_ids[4], obs_ids[5]]


def test_simhash64_dedup_matches_reference_algorithm():
    import hashlib

    sample = "DNS Monitor security probe verification text " * 40
    # Reference unoptimized calculation
    norm = " ".join(sample.split())[:12000]
    weights = [0] * 64
    for i in range(len(norm) - 3):
        digest = int.from_bytes(hashlib.blake2b(norm[i:i + 4].encode("utf-8"), digest_size=8).digest(), "big")
        for bit in range(64):
            weights[bit] += 1 if digest & (1 << bit) else -1
    expected = 0
    for bit, w in enumerate(weights):
        if w >= 0:
            expected |= 1 << bit
    assert _simhash64(sample) == f"{expected:016x}"
