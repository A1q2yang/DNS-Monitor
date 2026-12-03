"""Fixed Microsoft 365 official IP range feed and local cache."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import ipaddress
import json
import logging
import urllib.request
import uuid

from .config import Settings
from .db import Database, now_utc

log = logging.getLogger(__name__)
MICROSOFT365_SOURCE = "microsoft365"
MICROSOFT365_NAME = "Microsoft 365"
MICROSOFT365_URL = ("https://endpoints.office.com/endpoints/worldwide?clientrequestid="
                    + str(uuid.uuid5(uuid.NAMESPACE_DNS, "dnswatch.local")))
MAX_BYTES = 5_000_000


def parse_microsoft365(payload: list[dict]) -> list[str]:
    networks = set()
    for item in payload:
        for cidr in item.get("ips", []) or []:
            try:
                networks.add(str(ipaddress.ip_network(str(cidr), strict=False)))
            except ValueError:
                continue
    if not networks:
        raise ValueError("Microsoft 365 地址段响应中没有有效 CIDR")
    return sorted(networks)


def fetch_microsoft365() -> tuple[list[str], str]:
    request = urllib.request.Request(MICROSOFT365_URL, headers={"User-Agent": "DNSMonitor/1.0"})
    with urllib.request.urlopen(request, timeout=20) as response:
        raw = response.read(MAX_BYTES + 1)
        etag = response.headers.get("ETag", "")
    if len(raw) > MAX_BYTES:
        raise ValueError("Microsoft 365 地址段响应超过 5 MB")
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, list):
        raise ValueError("Microsoft 365 地址段响应格式不是数组")
    return parse_microsoft365(payload), etag[:200]


async def refresh_ranges(db: Database, settings: Settings, source: str = MICROSOFT365_SOURCE) -> dict:
    if source != MICROSOFT365_SOURCE:
        raise ValueError("不支持的官方地址段来源")
    cidrs, version = await asyncio.to_thread(fetch_microsoft365)
    db.save_official_ranges(source, cidrs, version)
    return {"source": source, "count": len(cidrs), "fetched_at": now_utc()}


def load_networks(db: Database, source: str, max_age_hours: int = 24) -> dict | None:
    return parse_networks(db.official_ranges(source), source, max_age_hours)


def parse_networks(row: dict | None, source: str, max_age_hours: int) -> dict | None:
    if not row:
        return None
    networks = []
    for cidr in row["cidrs"]:
        try:
            networks.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue
    if not networks:
        return None
    fetched = row["fetched_at"]
    age_hours = None
    try:
        stamp = datetime.fromisoformat(fetched)
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        age_hours = (datetime.now(timezone.utc) - stamp).total_seconds() / 3600
    except (TypeError, ValueError):
        pass
    return {"source": source, "networks": networks, "fetched_at": fetched,
            "count": len(networks), "stale": age_hours is None or age_hours > max_age_hours}


async def refresh_if_due(db: Database, settings: Settings) -> dict | None:
    row = db.official_ranges(MICROSOFT365_SOURCE)
    if row:
        try:
            stamp = datetime.fromisoformat(row["fetched_at"])
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            if (datetime.now(timezone.utc) - stamp).total_seconds() < settings.range_max_age_hours * 3600:
                return None
        except (TypeError, ValueError):
            pass
    try:
        return await refresh_ranges(db, settings)
    except Exception as error:
        log.warning("Microsoft 365 官方地址段刷新失败：%s", error)
        return None


def source_status(db: Database, settings: Settings) -> list[dict]:
    row = load_networks(db, MICROSOFT365_SOURCE, settings.range_max_age_hours)
    return [{"source": MICROSOFT365_SOURCE, "name": MICROSOFT365_NAME, "url": MICROSOFT365_URL,
             "count": row["count"] if row else 0, "fetched_at": row["fetched_at"] if row else None,
             "stale": row["stale"] if row else True, "configured": bool(row)}]
