"""SQLite persistence. Every operation owns a short connection/transaction.

Raw observations are append-only; deleting configuration archives it, preserving
historical resolver and domain snapshots. Network operations never hold a lock.
"""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from uuid import uuid4


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def after(seconds: float, base: str | None = None) -> str:
    stamp = datetime.fromisoformat(base) if base else datetime.now(timezone.utc)
    return (stamp + timedelta(seconds=seconds)).isoformat(timespec="seconds")


def dump(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
 id INTEGER PRIMARY KEY, domain TEXT NOT NULL, interval_seconds INTEGER NOT NULL,
 https_path TEXT NOT NULL, expected_title TEXT NOT NULL DEFAULT '',
 expected_text TEXT NOT NULL DEFAULT '', allowed_redirect_hosts TEXT NOT NULL DEFAULT '[]',
 allow_private INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1,
 content_similarity REAL NOT NULL DEFAULT 0.65, created_at TEXT NOT NULL,
 last_scan_at TEXT, next_scan_at TEXT, archived INTEGER NOT NULL DEFAULT 0,
 revision INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS target_domain_active ON targets(domain) WHERE archived=0;
CREATE TABLE IF NOT EXISTS resolvers (
 id INTEGER PRIMARY KEY, name TEXT NOT NULL, address TEXT NOT NULL,
 port INTEGER NOT NULL DEFAULT 53, role TEXT NOT NULL, transport TEXT NOT NULL,
 doh_url TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
 archived INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
 revision INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS observations (
 id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL REFERENCES targets(id),
 resolver_id INTEGER NOT NULL REFERENCES resolvers(id), domain TEXT NOT NULL,
 resolver_name TEXT NOT NULL, checked_at TEXT NOT NULL, status TEXT NOT NULL,
 severity TEXT NOT NULL, category TEXT NOT NULL, ips TEXT NOT NULL,
 reasons TEXT NOT NULL, dns TEXT NOT NULL, references_json TEXT NOT NULL,
 endpoints TEXT NOT NULL, result TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS obs_time ON observations(checked_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS obs_target ON observations(target_id,resolver_id,checked_at DESC);
CREATE TABLE IF NOT EXISTS baselines (
 id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL REFERENCES targets(id),
 resolver_id INTEGER NOT NULL REFERENCES resolvers(id), ip TEXT NOT NULL,
 source TEXT NOT NULL, content TEXT NOT NULL, created_at TEXT NOT NULL,
 expires_at TEXT NOT NULL, observation_id INTEGER REFERENCES observations(id),
 revoked INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS baseline_active ON baselines(target_id,resolver_id,ip) WHERE revoked=0;
CREATE TABLE IF NOT EXISTS alerts (
 id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL REFERENCES targets(id),
 resolver_id INTEGER NOT NULL REFERENCES resolvers(id), domain TEXT NOT NULL,
 resolver_name TEXT NOT NULL, severity TEXT NOT NULL, status TEXT NOT NULL,
 reasons TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
 occurrences INTEGER NOT NULL, observation_id INTEGER NOT NULL REFERENCES observations(id)
);
CREATE UNIQUE INDEX IF NOT EXISTS alert_active ON alerts(target_id,resolver_id) WHERE status!='resolved';
CREATE TABLE IF NOT EXISTS streaks (
 target_id INTEGER NOT NULL, resolver_id INTEGER NOT NULL,
 signature TEXT NOT NULL, count INTEGER NOT NULL,
 PRIMARY KEY(target_id,resolver_id)
);
CREATE TABLE IF NOT EXISTS jobs (
 id TEXT PRIMARY KEY, target_id INTEGER NOT NULL REFERENCES targets(id),
 status TEXT NOT NULL, trigger TEXT NOT NULL, created_at TEXT NOT NULL,
 started_at TEXT, finished_at TEXT, error TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS job_active ON jobs(target_id) WHERE status IN ('queued','running');
CREATE TABLE IF NOT EXISTS worker_lease (
 id INTEGER PRIMARY KEY CHECK(id=1), owner TEXT NOT NULL, heartbeat TEXT NOT NULL,
 expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
 id INTEGER PRIMARY KEY, action TEXT NOT NULL, details TEXT NOT NULL, created_at TEXT NOT NULL
);
PRAGMA user_version=1;
"""


class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=10000")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def initialize(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version > 1:
                raise RuntimeError("数据库版本高于此程序版本，请升级程序")
            conn.executescript(SCHEMA)
            # Development databases created before revision fencing are upgraded.
            for table in ("targets", "resolvers"):
                if "revision" not in {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN revision INTEGER NOT NULL DEFAULT 0")

    @staticmethod
    def decode(row):
        if row is None:
            return None
        item = dict(row)
        for key in ("allowed_redirect_hosts", "ips", "reasons", "dns", "references_json", "endpoints", "result", "content"):
            if key in item:
                item["references" if key == "references_json" else key] = json.loads(item.pop(key))
        for key in ("enabled", "allow_private", "archived", "revoked"):
            if key in item:
                item[key] = bool(item[key])
        return item

    def audit(self, conn, action: str, details: dict):
        conn.execute("INSERT INTO audit_log(action,details,created_at) VALUES(?,?,?)", (action, dump(details), now_utc()))

    @staticmethod
    def ensure_owner(conn, owner):
        if owner is None:
            return
        row = conn.execute("SELECT * FROM worker_lease WHERE id=1").fetchone()
        if not row or row["owner"] != owner or row["expires_at"] <= now_utc():
            raise RuntimeError("Worker 租约已失效，拒绝写入旧任务结果")

    def config_matches(self, conn, observation: dict) -> bool:
        snapshot = observation.get("result", {}).get("config_snapshot")
        if not snapshot:
            return True  # Internal imports/tests; the management API requires it.
        for table, key, identifier in (("targets", "target", observation["target_id"]), ("resolvers", "resolver", observation["resolver_id"])):
            row = conn.execute(f"SELECT * FROM {table} WHERE id=? AND archived=0", (identifier,)).fetchone()
            if row is None:
                return False
            current = self.decode(row)
            if {field: current.get(field) for field in snapshot[key]} != snapshot[key]:
                return False
        refs = observation.get("result", {}).get("reference_snapshot")
        if refs is not None:
            rows = conn.execute("SELECT * FROM resolvers WHERE role='reference' AND enabled=1 AND archived=0 ORDER BY id").fetchall()
            fields = ("id", "address", "port", "role", "transport", "doh_url", "enabled", "revision")
            current = [{key: self.decode(row).get(key) for key in fields} for row in rows]
            if current != refs:
                return False
        return True

    def list_config(self, table: str) -> list[dict]:
        assert table in {"targets", "resolvers"}
        with self.connect() as conn:
            return [self.decode(row) for row in conn.execute(f"SELECT * FROM {table} WHERE archived=0 ORDER BY id")]

    def get_config(self, table: str, identifier: int) -> dict | None:
        assert table in {"targets", "resolvers"}
        with self.connect() as conn:
            return self.decode(conn.execute(f"SELECT * FROM {table} WHERE id=? AND archived=0", (identifier,)).fetchone())

    def create_config(self, table: str, data: dict) -> dict:
        assert table in {"targets", "resolvers"}
        values = {key: dump(value) if isinstance(value, list) else value for key, value in data.items()}
        values["created_at"] = now_utc()
        with self.connect() as conn:
            cursor = conn.execute(f"INSERT INTO {table}({','.join(values)}) VALUES({','.join('?' for _ in values)})", list(values.values()))
            self.audit(conn, f"{table}.create", {"id": cursor.lastrowid, **data})
            identifier = cursor.lastrowid
        return self.get_config(table, identifier)

    def update_config(self, table: str, identifier: int, data: dict) -> dict | None:
        assert table in {"targets", "resolvers"}
        previous = self.get_config(table, identifier)
        if previous is None:
            return None
        values = {key: dump(value) if isinstance(value, list) else value for key, value in data.items()}
        sensitive = {"domain", "https_path", "expected_title", "expected_text", "allowed_redirect_hosts", "allow_private", "content_similarity"} if table == "targets" else {"address", "port", "role", "transport", "doh_url"}
        invalidated = any(previous.get(key) != data[key] for key in sensitive if key in data)
        with self.connect() as conn:
            if values:
                conn.execute(f"UPDATE {table} SET {','.join(key+'=?' for key in values)},revision=revision+1 WHERE id=? AND archived=0", [*values.values(), identifier])
            if invalidated:
                column = "target_id" if table == "targets" else "resolver_id"
                conn.execute(f"UPDATE baselines SET revoked=1 WHERE {column}=?", (identifier,))
                conn.execute(f"DELETE FROM streaks WHERE {column}=?", (identifier,))
            if table == "resolvers" and (previous["role"] == "reference" or data.get("role") == "reference"):
                conn.execute("UPDATE baselines SET revoked=1 WHERE source='reference_verified'")
            if table == "targets":
                conn.execute("UPDATE targets SET next_scan_at=NULL WHERE id=?", (identifier,))
                if data.get("enabled") is False:
                    conn.execute("UPDATE jobs SET status='failed',finished_at=?,error='目标已暂停' WHERE target_id=? AND status='queued' AND trigger='scheduled'", (now_utc(), identifier))
            self.audit(conn, f"{table}.update", {"id": identifier, "changes": data, "baselines_invalidated": invalidated})
        return self.get_config(table, identifier)

    def archive_config(self, table: str, identifier: int) -> bool:
        assert table in {"targets", "resolvers"}
        column = "target_id" if table == "targets" else "resolver_id"
        with self.connect() as conn:
            cursor = conn.execute(f"UPDATE {table} SET archived=1,enabled=0,revision=revision+1 WHERE id=? AND archived=0", (identifier,))
            if not cursor.rowcount:
                return False
            conn.execute(f"UPDATE baselines SET revoked=1 WHERE {column}=?", (identifier,))
            if table == "resolvers":
                conn.execute("UPDATE baselines SET revoked=1 WHERE source='reference_verified'")
            conn.execute(f"UPDATE alerts SET status='resolved' WHERE {column}=? AND status!='resolved'", (identifier,))
            if table == "targets":
                conn.execute("UPDATE jobs SET status='failed',finished_at=?,error='目标已归档' WHERE target_id=? AND status='queued'", (now_utc(), identifier))
            self.audit(conn, f"{table}.archive", {"id": identifier})
            return True

    def enqueue(self, target_id: int, trigger: str = "manual") -> dict:
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("SELECT * FROM jobs WHERE target_id=? AND status IN ('queued','running')", (target_id,)).fetchone()
            if existing:
                return dict(existing)
            job_id, stamp = uuid4().hex, now_utc()
            conn.execute("INSERT INTO jobs(id,target_id,status,trigger,created_at) VALUES(?,?,'queued',?,?)", (job_id, target_id, trigger, stamp))
            return dict(conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone())

    def enqueue_due(self):
        stamp = now_utc()
        for target in self.list_config("targets"):
            if target["enabled"] and (not target["next_scan_at"] or target["next_scan_at"] <= stamp):
                self.enqueue(target["id"], "scheduled")
                with self.connect() as conn:
                    conn.execute("UPDATE targets SET next_scan_at=? WHERE id=?", (after(target["interval_seconds"], stamp), target["id"]))

    def claim_job(self, owner: str | None = None) -> dict | None:
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self.ensure_owner(conn, owner)
            row = conn.execute("SELECT j.* FROM jobs j JOIN targets t ON t.id=j.target_id WHERE j.status='queued' AND t.archived=0 AND (t.enabled=1 OR j.trigger='manual') ORDER BY j.created_at,j.id LIMIT 1").fetchone()
            if row:
                conn.execute("UPDATE jobs SET status='running',started_at=? WHERE id=?", (now_utc(), row["id"]))
                return dict(row)
        return None

    def finish_job(self, job_id: str, error: str | None = None, owner: str | None = None):
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self.ensure_owner(conn, owner)
            conn.execute("UPDATE jobs SET status=?,finished_at=?,error=? WHERE id=?", ("failed" if error else "done", now_utc(), error, job_id))

    def get_job(self, job_id: str) -> dict | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
            return dict(row) if row else None

    def acquire_worker(self, owner: str) -> bool:
        stamp = now_utc()
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM worker_lease WHERE id=1").fetchone()
            if row and row["owner"] != owner and row["expires_at"] > stamp:
                return False
            conn.execute("INSERT INTO worker_lease(id,owner,heartbeat,expires_at) VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET owner=excluded.owner,heartbeat=excluded.heartbeat,expires_at=excluded.expires_at", (owner, stamp, after(30, stamp)))
            # A previous owner crashed: queued work is idempotent, observations remain.
            conn.execute("UPDATE jobs SET status='queued',started_at=NULL WHERE status='running'")
            return True

    def heartbeat(self, owner: str) -> bool:
        stamp = now_utc()
        with self.connect() as conn:
            cursor = conn.execute("UPDATE worker_lease SET heartbeat=?,expires_at=? WHERE id=1 AND owner=?", (stamp, after(30, stamp), owner))
            return bool(cursor.rowcount)

    def release_worker(self, owner: str):
        with self.connect() as conn:
            conn.execute("DELETE FROM worker_lease WHERE owner=?", (owner,))

    def worker_status(self) -> dict:
        with self.connect() as conn:
            row = conn.execute("SELECT heartbeat,expires_at FROM worker_lease WHERE id=1").fetchone()
        return {"heartbeat": row["heartbeat"] if row else None, "online": bool(row and row["expires_at"] > now_utc())}

    def baselines(self, target_id: int | None = None, resolver_id: int | None = None) -> list[dict]:
        where, args = ["b.revoked=0", "b.expires_at>?"] , [now_utc()]
        for column, value in (("target_id", target_id), ("resolver_id", resolver_id)):
            if value is not None:
                where.append(f"b.{column}=?")
                args.append(value)
        with self.connect() as conn:
            return [self.decode(row) for row in conn.execute("SELECT b.*,t.domain,r.name AS resolver_name FROM baselines b JOIN targets t ON t.id=b.target_id JOIN resolvers r ON r.id=b.resolver_id WHERE " + " AND ".join(where) + " ORDER BY b.id DESC", args)]

    def add_baseline(self, observation: dict, ip: str, source: str, days: int, owner: str | None = None) -> dict | None:
        endpoint = next((e for e in observation["endpoints"] if e["ip"] == ip), {})
        content = endpoint.get("content", {})
        # Store bounded evidence features, never an unbounded HTML document.
        stamp = now_utc()
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self.ensure_owner(conn, owner)
            if not self.config_matches(conn, observation):
                return None
            current = conn.execute("SELECT * FROM baselines WHERE target_id=? AND resolver_id=? AND ip=? AND revoked=0 AND expires_at>?", (observation["target_id"], observation["resolver_id"], ip, stamp)).fetchone()
            if current and source == "reference_verified":
                return self.decode(current)
            conn.execute("INSERT INTO baselines(target_id,resolver_id,ip,source,content,created_at,expires_at,observation_id) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(target_id,resolver_id,ip) WHERE revoked=0 DO UPDATE SET source=excluded.source,content=excluded.content,created_at=excluded.created_at,expires_at=excluded.expires_at,observation_id=excluded.observation_id", (observation["target_id"], observation["resolver_id"], ip, source, dump(content), stamp, after(days * 86400, stamp), observation["id"]))
            self.audit(conn, "baseline.approve", {"observation_id": observation["id"], "ip": ip, "source": source, "days": days})
            result = self.decode(conn.execute("SELECT * FROM baselines WHERE target_id=? AND resolver_id=? AND ip=? AND revoked=0", (observation["target_id"], observation["resolver_id"], ip)).fetchone())
        return result

    def revoke_baseline(self, identifier: int) -> bool:
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT target_id FROM baselines WHERE id=? AND revoked=0", (identifier,)).fetchone()
            changed = conn.execute("UPDATE baselines SET revoked=1 WHERE id=? AND revoked=0", (identifier,)).rowcount
            if changed:
                conn.execute("UPDATE targets SET revision=revision+1 WHERE id=?", (row["target_id"],))
                self.audit(conn, "baseline.revoke", {"id": identifier})
            return bool(changed)

    def save_observation(self, target: dict, resolver: dict, dns: dict, references: list, endpoints: list, result: dict, confirmations: int = 2, owner: str | None = None) -> dict:
        stamp = dns.get("checked_at") or now_utc()
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self.ensure_owner(conn, owner)
            if not self.config_matches(conn, {"target_id": target["id"], "resolver_id": resolver["id"], "result": result}):
                result = {**result, "severity": "unknown", "category": "incomplete", "baseline_eligible": False, "candidate_ips": [], "reasons": ["采集过程中配置或信任状态已改变，证据保留但不用于告警与基线"]}
            values = (target["id"], resolver["id"], target["domain"], resolver["name"], stamp, dns["status"], result["severity"], result["category"], dump(dns.get("ips", [])), dump(result["reasons"]), dump(dns), dump(references), dump(endpoints), dump(result))
            cursor = conn.execute("INSERT INTO observations(target_id,resolver_id,domain,resolver_name,checked_at,status,severity,category,ips,reasons,dns,references_json,endpoints,result) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", values)
            observation_id = cursor.lastrowid
            conn.execute("UPDATE targets SET last_scan_at=? WHERE id=?", (stamp, target["id"]))
            self._update_alert(conn, target, resolver, result, observation_id, stamp, confirmations)
        return self.observation(observation_id)

    def _update_alert(self, conn, target, resolver, result, observation_id, stamp, confirmations):
        target_id, resolver_id, severity = target["id"], resolver["id"], result["severity"]
        existing = conn.execute("SELECT * FROM alerts WHERE target_id=? AND resolver_id=? AND status!='resolved'", (target_id, resolver_id)).fetchone()
        if severity == "normal":
            if existing:
                refs = result.get("signals", {}).get("dns", {}).get("reference_count", 0)
                if existing["severity"] == "high" and refs < 2:
                    conn.execute("DELETE FROM streaks WHERE target_id=? AND resolver_id=?", (target_id, resolver_id))
                    return
                streak = conn.execute("SELECT * FROM streaks WHERE target_id=? AND resolver_id=?", (target_id, resolver_id)).fetchone()
                count = streak["count"] + 1 if streak and streak["signature"] == "recovery" else 1
                conn.execute("INSERT INTO streaks(target_id,resolver_id,signature,count) VALUES(?,?,'recovery',?) ON CONFLICT(target_id,resolver_id) DO UPDATE SET signature='recovery',count=excluded.count", (target_id, resolver_id, count))
                if count < confirmations:
                    return
                conn.execute("UPDATE alerts SET status='resolved',last_seen=?,observation_id=? WHERE id=?", (stamp, observation_id, existing["id"]))
                self.audit(conn, "alert.recovered", {"id": existing["id"], "observation_id": observation_id})
            conn.execute("DELETE FROM streaks WHERE target_id=? AND resolver_id=?", (target_id, resolver_id))
            return
        if severity == "unknown":
            # Incomplete verification never resolves an existing security event.
            conn.execute("DELETE FROM streaks WHERE target_id=? AND resolver_id=?", (target_id, resolver_id))
            return
        signals = result.get("signals", {})
        signature = dump({"severity": severity, "category": result["category"], "signals": {key: value.get("status") for key, value in signals.items() if isinstance(value, dict)}})
        streak = conn.execute("SELECT * FROM streaks WHERE target_id=? AND resolver_id=?", (target_id, resolver_id)).fetchone()
        count = streak["count"] + 1 if streak and streak["signature"] == signature else 1
        conn.execute("INSERT INTO streaks(target_id,resolver_id,signature,count) VALUES(?,?,?,?) ON CONFLICT(target_id,resolver_id) DO UPDATE SET signature=excluded.signature,count=excluded.count", (target_id, resolver_id, signature, count))
        if severity != "high" and count < confirmations:
            return
        if existing:
            rank = {"low": 1, "fault": 2, "medium": 3, "high": 4}
            # An incident's severity is its peak; weaker evidence cannot downgrade it.
            higher = rank.get(severity, 0) > rank.get(existing["severity"], 0)
            event_severity = severity if higher else existing["severity"]
            status = "open" if higher else existing["status"]
            same_or_higher = rank.get(severity, 0) >= rank.get(existing["severity"], 0)
            event_reasons = dump(result["reasons"]) if same_or_higher else existing["reasons"]
            event_observation = observation_id if same_or_higher else existing["observation_id"]
            conn.execute("UPDATE alerts SET severity=?,status=?,reasons=?,last_seen=?,occurrences=occurrences+1,observation_id=? WHERE id=?", (event_severity, status, event_reasons, stamp, event_observation, existing["id"]))
            if higher:
                self.audit(conn, "alert.escalated", {"id": existing["id"], "severity": severity})
        else:
            cursor = conn.execute("INSERT INTO alerts(target_id,resolver_id,domain,resolver_name,severity,status,reasons,first_seen,last_seen,occurrences,observation_id) VALUES(?,?,?,?,?,'open',?,?,?,?,?)", (target_id, resolver_id, target["domain"], resolver["name"], severity, dump(result["reasons"]), stamp, stamp, count, observation_id))
            self.audit(conn, "alert.opened", {"id": cursor.lastrowid, "severity": severity})

    def observation(self, identifier: int) -> dict | None:
        with self.connect() as conn:
            return self.decode(conn.execute("SELECT * FROM observations WHERE id=?", (identifier,)).fetchone())

    def observations(self, target_id=None, severity=None, limit=100, offset=0) -> list[dict]:
        where, args = [], []
        if target_id is not None:
            where.append("target_id=?")
            args.append(target_id)
        if severity:
            where.append("severity=?")
            args.append(severity)
        clause = " WHERE " + " AND ".join(where) if where else ""
        with self.connect() as conn:
            return [self.decode(row) for row in conn.execute("SELECT id,target_id,domain,resolver_id,resolver_name,checked_at,status,severity,category,ips,reasons FROM observations" + clause + " ORDER BY id DESC LIMIT ? OFFSET ?", [*args, limit, offset])]

    def alerts(self, status=None, severity=None, limit=100) -> list[dict]:
        where, args = [], []
        for column, value in (("status", status), ("severity", severity)):
            if value:
                where.append(f"{column}=?")
                args.append(value)
        clause = " WHERE " + " AND ".join(where) if where else ""
        with self.connect() as conn:
            return [self.decode(row) for row in conn.execute("SELECT * FROM alerts" + clause + " ORDER BY last_seen DESC,id DESC LIMIT ?", [*args, limit])]

    def acknowledge(self, identifier: int) -> dict | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE id=?", (identifier,)).fetchone()
            if not row:
                return None
            if row["status"] == "open":
                conn.execute("UPDATE alerts SET status='acknowledged' WHERE id=?", (identifier,))
                self.audit(conn, "alert.acknowledged", {"id": identifier})
            return self.decode(conn.execute("SELECT * FROM alerts WHERE id=?", (identifier,)).fetchone())

    def dashboard(self) -> dict:
        cutoff = after(-86400)
        with self.connect() as conn:
            summary = {
                "targets": conn.execute("SELECT count(*) FROM targets WHERE archived=0").fetchone()[0],
                "enabled_targets": conn.execute("SELECT count(*) FROM targets WHERE archived=0 AND enabled=1").fetchone()[0],
                "resolvers": conn.execute("SELECT count(*) FROM resolvers WHERE archived=0 AND enabled=1").fetchone()[0],
                "observations_24h": conn.execute("SELECT count(*) FROM observations WHERE checked_at>=?", (cutoff,)).fetchone()[0],
                "open_alerts": conn.execute("SELECT count(*) FROM alerts WHERE status!='resolved'").fetchone()[0],
                "high_alerts": conn.execute("SELECT count(*) FROM alerts WHERE severity='high' AND status!='resolved'").fetchone()[0],
                "baseline_count": conn.execute("SELECT count(*) FROM baselines WHERE revoked=0 AND expires_at>?", (now_utc(),)).fetchone()[0],
                "last_scan_at": conn.execute("SELECT max(checked_at) FROM observations").fetchone()[0],
            }
            rows = conn.execute("SELECT substr(checked_at,1,13) AS hour,count(*) AS count,sum(CASE WHEN severity IN ('low','medium','high','fault') THEN 1 ELSE 0 END) AS anomalies FROM observations WHERE checked_at>=? GROUP BY hour ORDER BY hour", (cutoff,)).fetchall()
        return {"summary": summary, "activity": [dict(row) for row in rows], "recent_observations": self.observations(limit=8), "alerts": self.alerts(status="open", limit=6), "worker": self.worker_status(), "learning_days": 30}

    def backup(self, destination: str | Path):
        destination = Path(destination)
        if destination.resolve() == self.path.resolve():
            raise ValueError("备份路径不能是当前数据库")
        destination.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as source:
            with sqlite3.connect(destination) as target:
                source.backup(target)
