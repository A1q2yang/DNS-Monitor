"""Evidence based, side-effect-free DNS assessment.

``evaluate`` never performs I/O and never reads the clock. The caller supplies
``target['_now']`` (UTC ISO string, datetime, or epoch seconds). An expiring
baseline without a usable evaluation time is conservatively ignored. Only
``manual``, ``verified`` and ``reference_verified`` sources establish trust;
observation/history records never become a whitelist merely through age.

Two independent successful reference resolvers must support an IP before it
can be a candidate. Each candidate also needs a passing TLS check, a fetched
page and no content mismatch. A fetched page without configured/known content
features remains *unknown*, even when the IP is eligible for reference-based
learning. Eligibility is per IP: callers must store only ``candidate_ips``.
Signals are evidence, not independent votes: an unavailable page following a
TLS failure is unknown and never supplies a second security finding.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from difflib import SequenceMatcher
import ipaddress
from urllib.parse import urlsplit


TRUSTED_SOURCES = frozenset({"manual", "verified", "reference_verified"})


def _time(value):
    if value is None or value == "":
        return None
    try:
        if isinstance(value, datetime):
            result = value
        elif isinstance(value, (int, float)):
            result = datetime.fromtimestamp(value, timezone.utc)
        else:
            result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return result.replace(tzinfo=timezone.utc) if result.tzinfo is None else result.astimezone(timezone.utc)
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def _ips(values):
    result = set()
    for value in values or []:
        try:
            result.add(str(ipaddress.ip_address(str(value).strip())))
        except ValueError:
            continue
    return result


def _normal(value):
    return " ".join(str(value or "").casefold().split())


def _host(value):
    value = str(value or "").strip().lower().rstrip(".")
    if "://" in value:
        value = (urlsplit(value).hostname or "").rstrip(".")
    return value


def _allowed(host, allowed):
    return any(host == item or (item.startswith("*.") and host.endswith(item[1:]) and host != item[2:]) for item in allowed)


def _restricted(ip):
    address = ipaddress.ip_address(ip)
    return any((address.is_private, address.is_loopback, address.is_link_local,
                address.is_multicast, address.is_unspecified, address.is_reserved))


def _tls_kind(tls):
    """Distinguish failed authentication from routine service failures."""
    if tls.get("status") != "fail":
        return tls.get("status", "unknown")
    reason = _normal(" ".join(str(tls.get(k, "")) for k in ("reason_code", "reason", "error", "error_type", "verify_message")))
    if any(word in reason for word in ("expired", "not yet valid", "not_yet_valid", "过期", "尚未生效")):
        return "availability"
    if any(word in reason for word in ("hostname", "domain_mismatch", "name_mismatch", "untrusted", "self signed", "self_signed", "issuer", "certificate_verify", "certificate verify", "certificate_chain", "unknown_ca", "域名不匹配", "信任链", "证书不可信")):
        return "identity"
    if any(word in reason for word in ("timeout", "timed out", "refused", "unreachable", "connection", "network", "eof", "handshake", "超时", "连接")):
        return "availability"
    # Unknown failure semantics cannot establish failed authentication.
    return "unknown"


def _page_assessment(target, page, trusted):
    """Return (status, reasons, dangerous_redirect, fetch_succeeded)."""
    if page.get("status") != "pass":
        reason = _normal(str(page.get("reason_code", "")) + " " + str(page.get("reason", "")))
        explicit = any(word in reason for word in ("mismatch", "disallowed", "unapproved_redirect", "unsafe_redirect", "unexpected", "不匹配", "异常跳转"))
        if page.get("status") == "fail" and explicit:
            return "fail", [f"网页特征校验失败：{page.get('reason', '')}"], "redirect" in reason, False
        return "unknown", [], False, False

    reasons = []
    checked = False
    dangerous_redirect = False
    origin = _host(target.get("domain") or target.get("hostname") or target.get("name"))
    expected_title = _normal(target.get("expected_title"))
    expected_text = _normal(target.get("expected_text"))
    if expected_title:
        checked = True
        if expected_title not in _normal(page.get("title")):
            reasons.append("页面标题不符合已配置特征")
    if expected_text:
        checked = True
        if expected_text not in _normal(page.get("text")):
            reasons.append("页面缺少已配置的关键内容")

    allowed = {_host(host) for host in target.get("allowed_redirect_hosts", []) if _host(host)}
    if allowed:
        # A permitted destination constrains navigation; it does not establish
        # that the document itself matches the trusted business content.
        if origin:
            allowed.add(origin)
        hosts = {_host(host) for host in page.get("redirect_hosts", []) if _host(host)}
        final_host = _host(page.get("final_url"))
        if final_host:
            hosts.add(final_host)
        outside = sorted(host for host in hosts if not _allowed(host, allowed))
        if outside:
            dangerous_redirect = True
            reasons.append("页面跳转到未允许的域名：" + ", ".join(outside))

    samples = [row.get("content") for row in trusted if isinstance(row.get("content"), dict) and row["content"]]
    # New external form/script destinations remain relevant even if configured
    # title/text features match. An absent feature key means it was not learned;
    # an explicit empty list records that no such external resource was present.
    for key, label in (("form_hosts", "表单"), ("script_hosts", "脚本")):
        recorded = [sample for sample in samples if key in sample and isinstance(sample[key], list)]
        if not recorded:
            continue
        previous = {_host(host) for sample in recorded for host in sample[key] if _host(host) and _host(host) != origin}
        current = {_host(host) for host in page.get(key, []) if _host(host) and _host(host) != origin}
        additions = current - previous
        if additions:
            reasons.append(f"页面新增可信基线之外的外部{label}域名：" + ", ".join(sorted(additions)))

    # Explicit business features take precedence over normal text publication
    # drift, while the external destination check above is always applied.
    if not checked:
        if samples:
            try:
                threshold = min(1.0, max(0.0, float(target.get("content_similarity", 0.65))))
            except (TypeError, ValueError):
                threshold = 0.65
            comparisons = []
            for sample in samples:
                tests = []
                sample_text = _normal(sample.get("text"))
                sample_title = _normal(sample.get("title"))
                if sample_text and not sample.get("truncated") and not page.get("truncated"):
                    # A fixed cap keeps adversarial/dynamic documents cheap to compare.
                    text = _normal(page.get("text"))[:12000]
                    tests.append(SequenceMatcher(None, sample_text[:12000], text, autojunk=True).ratio() >= threshold)
                elif sample_title:
                    tests.append(SequenceMatcher(None, sample_title, _normal(page.get("title")), autojunk=False).ratio() >= threshold)
                for key in ("form_hosts", "script_hosts"):
                    previous = {_host(host) for host in sample.get(key, []) if _host(host) and _host(host) != origin}
                    current = {_host(host) for host in page.get(key, []) if _host(host) and _host(host) != origin}
                    if key in sample and (previous or current):
                        tests.append(len(previous & current) / len(previous | current) >= threshold)
                if tests:
                    comparisons.append(all(tests))
            if comparisons:
                checked = True
                if not any(comparisons):
                    reasons.append("页面内容或资源结构偏离可信基线（可能为正常发布变更）")

    return ("fail" if reasons else "pass" if checked else "unknown"), reasons, dangerous_redirect, True


def evaluate(target: dict, monitored: dict, references: list[dict],
             endpoints: list[dict], baselines: list[dict]) -> dict:
    """Assess one domain, preserving unknown evidence and per-IP learning rules.

    ``signals`` contains objects with a ``status`` of pass/fail/unknown. A DNS
    fail may mean a weak change, so severity must not be inferred from counting
    failed signals. High severity requires corroborated DNS disagreement and
    failed TLS authentication for the *same* IP. Expiry/connectivity failures
    are availability faults, but cannot override separate security evidence.
    """
    now = _time(target.get("_now"))
    trusted = []
    ignored_baselines = 0
    for row in baselines or []:
        expiry_value = row.get("expires_at")
        expiry = _time(expiry_value)
        valid_expiry = not expiry_value or (expiry is not None and now is not None and expiry > now)
        if row.get("source") in TRUSTED_SOURCES and valid_expiry:
            trusted.append(row)
        else:
            ignored_baselines += 1
    known = _ips(row.get("ip") for row in trusted)
    observed = _ips(monitored.get("ips"))
    new_ips = observed - known

    support = Counter()
    reference_union = set()
    seen_resolvers = set()
    usable_count = 0
    for index, reference in enumerate(references or []):
        identity = (reference.get("resolver_id") or reference.get("source_host") or reference.get("address")
                    or reference.get("resolver") or reference.get("server") or reference.get("id") or f"reference:{index}")
        identity = str(identity)
        answers = _ips(reference.get("ips"))
        if identity in seen_resolvers or reference.get("status") != "ok" or not answers:
            continue
        seen_resolvers.add(identity)
        usable_count += 1
        support.update(answers)
        reference_union.update(answers)
    consensus_ips = {ip for ip, count in support.items() if count >= 2}
    # A CDN split with no overlap is weaker evidence and cannot escalate to high.
    disagreement = observed - reference_union if usable_count >= 2 else set()
    strong_disagreement = disagreement if consensus_ips else set()
    restricted = set() if target.get("allow_private", False) else {ip for ip in observed if _restricted(ip)}

    reasons = []
    if new_ips:
        reasons.append("出现可信基线之外的新 IP：" + ", ".join(sorted(new_ips)))
    if disagreement:
        reasons.append("部分解析 IP 未获至少两个可用参照中的任一结果支持：" + ", ".join(sorted(disagreement)))
    if usable_count < 2:
        reasons.append("可用的独立参照不足两个，无法据此建立可信候选")
    if ignored_baselines:
        reasons.append(f"已忽略 {ignored_baselines} 条未验证、过期或有效期无法确认的历史记录")
    if restricted:
        reasons.append("解析结果包含未允许访问的内网或保留地址：" + ", ".join(sorted(restricted)))

    by_ip = {}
    for endpoint in endpoints or []:
        addresses = _ips([endpoint.get("ip")])
        if addresses:
            by_ip[next(iter(addresses))] = endpoint
    tls_security = set()
    tls_fault = set()
    tls_unknown = set()
    content_failed = set()
    content_unknown = set()
    content_fault = set()
    redirect_failed = set()
    candidates = set()
    per_ip = {}
    for ip in sorted(observed):
        endpoint = by_ip.get(ip, {})
        tls = endpoint.get("tls") or {}
        page = endpoint.get("content") or {}
        tls_kind = _tls_kind(tls)
        page_status, page_reasons, bad_redirect, fetched = "unknown", [], False, False
        if tls_kind == "identity":
            tls_security.add(ip)
            reasons.append(f"{ip} 的 TLS 域名或信任链校验失败：{tls.get('reason', '证书身份不可信')}")
        elif tls_kind == "availability":
            tls_fault.add(ip)
            reasons.append(f"{ip} 的 TLS 可用性异常：{tls.get('reason', '连接或证书有效期异常')}")
        elif tls_kind != "pass":
            tls_unknown.add(ip)
        if tls_kind == "pass":
            page_status, page_reasons, bad_redirect, fetched = _page_assessment(target, page, trusted)
            if not fetched and page_status != "fail":
                fetch_reason = _normal(str(page.get("reason_code", "")) + " " + str(page.get("reason", "")))
                if any(word in fetch_reason for word in ("timeout", "timed out", "network_error", "connection", "fetch_error", "fetch_failed", "http_status", "超时", "连接失败", "抓取失败")):
                    content_fault.add(ip)
        if page_status == "fail":
            content_failed.add(ip)
            reasons.extend(f"{ip}：{reason}" for reason in page_reasons)
        elif page_status == "unknown":
            content_unknown.add(ip)
        if bad_redirect:
            redirect_failed.add(ip)
        if (monitored.get("status") == "ok" and ip in consensus_ips and tls_kind == "pass"
                and fetched and page_status != "fail" and ip not in restricted):
            candidates.add(ip)
        per_ip[ip] = {"tls": tls_kind, "content": page_status, "reference_support": support[ip]}

    dns_status = monitored.get("status", "unknown")
    dns_fault = dns_status in {"timeout", "servfail", "error", "nxdomain"} or (dns_status == "ok" and not observed)
    contradicted_nxdomain = dns_status == "nxdomain" and bool(consensus_ips)
    if dns_fault:
        reasons.append(f"监控 DNS 未返回可用地址：{dns_status}")
    if tls_unknown:
        reasons.append("部分 IP 的 TLS 验证结果未知")
    if content_unknown:
        reasons.append("部分 IP 的网页内容尚无法确认（未取到页面或缺少可信特征）")
    if content_fault:
        reasons.append("部分 IP 的网页获取失败，未将其重复计为内容污染证据")

    high = tls_security & strong_disagreement
    if high:
        severity, category = "high", "suspected_pollution"
        reasons.append("同一 IP 同时出现独立参照分歧和 TLS 身份异常，建议立即处置")
    elif tls_security or restricted or contradicted_nxdomain or redirect_failed or (content_failed and disagreement):
        severity, category = "medium", "suspected_pollution"
    elif disagreement or content_failed:
        severity = "low"
        category = "suspected_pollution" if content_failed else "change"
    elif dns_fault or tls_fault or content_fault:
        severity, category = "fault", "availability"
    elif new_ips:
        severity, category = "low", "change"
    elif not observed or tls_unknown or content_unknown:
        severity, category = "unknown", "incomplete"
    else:
        severity, category = "normal", "normal"
        reasons.append("本次解析、TLS 和已配置的网页特征检查通过")

    dns_signal = "fail" if new_ips or disagreement or restricted or contradicted_nxdomain else "unknown" if dns_fault or not observed else "pass"
    tls_signal = "fail" if tls_security or tls_fault else "unknown" if tls_unknown or not observed else "pass"
    content_signal = "fail" if content_failed else "unknown" if content_unknown or not observed else "pass"
    return {
        "severity": severity,
        "category": category,
        "reasons": reasons,
        "signals": {
            "dns": {"status": dns_signal, "new_ips": sorted(new_ips), "reference_disagreement": sorted(disagreement),
                    "reference_count": usable_count, "consensus_ips": sorted(consensus_ips), "restricted_ips": sorted(restricted)},
            "tls": {"status": tls_signal, "failed_ips": sorted(tls_security), "fault_ips": sorted(tls_fault), "unknown_ips": sorted(tls_unknown)},
            "content": {"status": content_signal, "failed_ips": sorted(content_failed), "unknown_ips": sorted(content_unknown)},
        },
        "candidate_ips": sorted(candidates),
        "baseline_eligible": bool(candidates),
        "per_ip": per_ip,
    }
