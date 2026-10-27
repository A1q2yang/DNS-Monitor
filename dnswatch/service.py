"""Collection orchestration and the separately launched single-owner worker."""

import asyncio
from contextlib import suppress
import logging
from urllib.parse import urlsplit
from uuid import uuid4

from .config import Settings
from .db import Database, now_utc
from .probes import inspect_endpoint, query_dns
from .rules import evaluate

log = logging.getLogger(__name__)

TARGET_EVIDENCE_FIELDS = (
    "domain", "https_path", "expected_title", "expected_text",
    "allowed_redirect_hosts", "allow_private", "content_similarity", "enabled", "revision",
)
RESOLVER_EVIDENCE_FIELDS = ("address", "port", "role", "transport", "doh_url", "enabled", "revision")


def evidence_config(target: dict, resolver: dict) -> dict:
    return {
        "target": {key: target.get(key) for key in TARGET_EVIDENCE_FIELDS},
        "resolver": {key: resolver.get(key) for key in RESOLVER_EVIDENCE_FIELDS},
    }


def independent_references(resolvers: list[dict]) -> list[dict]:
    """Do not count duplicated service hosts or bootstrap IPs as two votes.

    Different hosts can still belong to one provider. Operators must configure
    independent providers; this check only removes obvious duplicates.
    """
    hosts, addresses, selected = set(), set(), []
    for resolver in resolvers:
        host = (urlsplit(resolver["doh_url"]).hostname or "").lower()
        address = resolver["address"]
        if not host or host in hosts or address in addresses:
            continue
        hosts.add(host)
        addresses.add(address)
        selected.append(resolver)
    return selected


async def collect_target(db: Database, settings: Settings, target_id: int, owner: str | None = None) -> list[dict]:
    target = db.get_config("targets", target_id)
    if not target:
        raise ValueError("目标不存在或已归档")
    resolvers = [item for item in db.list_config("resolvers") if item["enabled"]]
    monitored = [item for item in resolvers if item["role"] == "monitored"]
    references = independent_references([item for item in resolvers if item["role"] == "reference"])
    reference_snapshot = [{key: item.get(key) for key in ("id", *RESOLVER_EVIDENCE_FIELDS)} for item in resolvers if item["role"] == "reference"]
    if not monitored:
        raise ValueError("请先配置至少一台启用的被监控 DNS")
    slots = asyncio.Semaphore(settings.concurrency)

    async def resolve(resolver):
        async with slots:
            try:
                result = await asyncio.wait_for(query_dns(target["domain"], resolver, timeout=settings.timeout), timeout=settings.timeout * 10 + 2)
            except Exception as exc:
                result = {"status": "error", "error": f"{type(exc).__name__}: {exc}", "ips": [], "records": [], "queries": [], "checked_at": now_utc()}
            result.update({"resolver_id": resolver["id"], "resolver_name": resolver["name"], "role": resolver["role"], "address": resolver["address"], "source_host": urlsplit(resolver["doh_url"]).hostname if resolver["doh_url"] else ""})
            return result

    responses = await asyncio.gather(*(resolve(item) for item in [*monitored, *references]))
    monitored_results = responses[:len(monitored)]
    reference_results = responses[len(monitored):]
    all_ips = sorted({ip for answer in monitored_results for ip in answer.get("ips", [])})

    async def inspect(ip):
        async with slots:
            try:
                return await asyncio.wait_for(inspect_endpoint(target["domain"], ip, target, timeout=settings.timeout, max_bytes=settings.max_response_bytes), timeout=settings.timeout * 5 + 2)
            except Exception as exc:
                return {"ip": ip, "tls": {"status": "unknown", "reason": f"{type(exc).__name__}: {exc}"}, "content": {"status": "unknown", "reason": "探测未完成"}, "checked_at": now_utc()}

    # A malicious answer cannot force unbounded outbound TLS requests. DNS wire
    # evidence still retains every address; uninspected IPs are explicitly unknown.
    endpoints = await asyncio.gather(*(inspect(ip) for ip in all_ips[:32]))
    endpoints.extend({"ip": ip, "tls": {"status": "unknown", "reason": "单次任务最多验证32个IP，超出预算"}, "content": {"status": "unknown", "reason": "未执行"}, "checked_at": now_utc()} for ip in all_ips[32:])
    endpoint_map = {item["ip"]: item for item in endpoints}
    observations = []
    for resolver, answer in zip(monitored, monitored_results):
        checks = [endpoint_map[ip] for ip in answer.get("ips", []) if ip in endpoint_map]
        baseline = db.baselines(target_id, resolver["id"])
        target["_now"] = now_utc()
        result = evaluate(target, answer, reference_results, checks, baseline)
        config = evidence_config(target, resolver)
        result["config_snapshot"] = config
        result["reference_snapshot"] = reference_snapshot
        current_target = db.get_config("targets", target_id)
        current_resolver = db.get_config("resolvers", resolver["id"])
        unchanged = bool(current_target and current_resolver and evidence_config(current_target, current_resolver) == config)
        if not unchanged:
            result.update(severity="unknown", category="incomplete", baseline_eligible=False, candidate_ips=[], reasons=["采集过程中配置已改变，本次证据保留，不用于告警与基线"])
        observation = db.save_observation(target, resolver, answer, reference_results, checks, result, settings.confirmation_count, owner=owner)
        observations.append(observation)
        result = observation["result"]
        # Learning is never sufficient to trust an answer. Independently checked
        # candidates may enter a versioned baseline from the first day onwards.
        safe = unchanged and result["severity"] in {"normal", "low"} and result.get("baseline_eligible") and answer["status"] == "ok"
        safe = safe and all(check.get("tls", {}).get("status") == "pass" and check.get("content", {}).get("status") != "fail" for check in checks)
        if safe:
            existing_ips = {item["ip"] for item in baseline}
            for ip in result.get("candidate_ips", []):
                if ip in answer.get("ips", []) and ip not in existing_ips:
                    db.add_baseline(observation, ip, "reference_verified", settings.baseline_days, owner=owner)
    return observations


async def run_worker(db: Database, settings: Settings, *, once: bool = False, schedule: bool = True):
    owner = uuid4().hex
    if not db.acquire_worker(owner):
        raise RuntimeError("已有采集 Worker 持有租约，不能重复运行")

    async def refresh():
        while True:
            await asyncio.sleep(5)
            if not db.heartbeat(owner):
                raise RuntimeError("采集 Worker 丢失租约")

    heartbeat = asyncio.create_task(refresh())
    active_job = None
    first_iteration = True
    try:
        while True:
            if heartbeat.done():
                heartbeat.result()
            if schedule and (not once or first_iteration):
                db.enqueue_due()
            first_iteration = False
            active_job = db.claim_job(owner=owner)
            if not active_job:
                if once:
                    return
                await asyncio.sleep(1)
                continue
            try:
                await collect_target(db, settings, active_job["target_id"], owner=owner)
            except Exception as exc:
                log.exception("采集任务失败 %s", active_job["id"])
                db.finish_job(active_job["id"], f"{type(exc).__name__}: {exc}"[:1000], owner=owner)
            else:
                db.finish_job(active_job["id"], owner=owner)
            active_job = None
    finally:
        heartbeat.cancel()
        with suppress(asyncio.CancelledError, RuntimeError):
            await heartbeat
        if active_job:
            with suppress(RuntimeError):
                db.finish_job(active_job["id"], "Worker 停止，采集未完成；请重新检查", owner=owner)
        db.release_worker(owner)
