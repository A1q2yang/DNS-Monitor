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
import unicodedata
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


def _page_text(value):
    return _normal(unicodedata.normalize("NFKC", str(value or "")))


def _compare_page(target):
    checks = target.get("page_checks") or {}
    strategy = checks.get("strategy", "auto")
    anchors = (target.get("expected_title"), target.get("expected_text"), checks.get("element"),
               checks.get("description"), checks.get("form_path"), checks.get("canonical_path"), checks.get("script_host"))
    return strategy == "baseline" or (strategy == "auto" and any(anchors))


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
    status = tls.get("status", "unknown")
    code = tls.get("reason_code")
    if status in {"unknown", "fail"} and code in {
        "timeout", "connection_error", "certificate_expired", "certificate_not_yet_valid",
    }:
        return "availability"
    if status != "fail":
        return status
    reason = _normal(" ".join(str(tls.get(k, "")) for k in ("reason_code", "reason", "error", "error_type", "verify_message")))
    if any(word in reason for word in ("expired", "not yet valid", "not_yet_valid", "过期", "尚未生效")):
        return "availability"
    if any(word in reason for word in ("hostname", "domain_mismatch", "name_mismatch", "untrusted", "self signed", "self_signed", "issuer", "certificate_verify", "certificate verify", "certificate_chain", "unknown_ca", "域名不匹配", "信任链", "证书不可信")):
        return "identity"
    if any(word in reason for word in ("timeout", "timed out", "refused", "unreachable", "connection", "network", "eof", "handshake", "超时", "连接")):
        return "availability"
    # Unknown failure semantics cannot establish failed authentication.
    return "unknown"


SECURITY_HEADERS = ("strict-transport-security", "x-content-type-options", "x-frame-options",
                    "referrer-policy", "permissions-policy", "content-security-policy")
ASSET_FEATURES = (("form_hosts", "表单"), ("script_hosts", "脚本"), ("link_hosts", "链接资源"), ("img_hosts", "图片资源"))


def _text_shingles(value):
    value = _normal(value)[:12000]
    return {value[index:index + 4] for index in range(max(0, len(value) - 3))}


def _text_similarity(left, right):
    if len(_normal(left)) < 100 or len(_normal(right)) < 100:
        return None
    a, b = _text_shingles(left), _text_shingles(right)
    if not a or not b:
        return None
    return len(a & b) / len(a | b)


def _tag_similarity(left, right):
    def grams(tags):
        return {tuple(tags[index:index + 3]) for index in range(max(0, len(tags) - 2))}

    a, b = grams(left or []), grams(right or [])
    if not a or not b:
        return None
    return len(a & b) / len(a | b)


def _fingerprint_refs(trusted, history):
    refs = []
    for row in trusted or []:
        content = row.get("content") or {}
        fingerprint = content.get("fingerprint")
        if isinstance(fingerprint, dict):
            refs.append({"fingerprint": fingerprint, "text": content.get("text", ""), "title": content.get("title", "")})
    # A recent page can help bootstrap comparison, but cannot override trusted content.
    if refs:
        return refs
    for item in history or []:
        if not isinstance(item, dict):
            continue
        fingerprint = item.get("fingerprint")
        if isinstance(fingerprint, dict):
            refs.append({"fingerprint": fingerprint, "text": item.get("text", ""), "title": item.get("title", "")})
    return refs


def _legacy_page_assessment(target, page, trusted):
    """Feature comparison for records created before response fingerprints existed."""
    if page.get("status") != "pass":
        reason = _normal(str(page.get("reason_code", "")) + " " + str(page.get("reason", "")))
        explicit = any(word in reason for word in ("mismatch", "disallowed", "unapproved_redirect", "unsafe_redirect", "unexpected", "不匹配", "异常跳转"))
        if page.get("status") == "fail" and explicit:
            return "fail", [f"网页特征校验失败：{page.get('reason', '')}"], "redirect" in reason, False
        return "unknown", [], False, False

    mode = str(target.get("content_mode") or "auto").lower()
    kind = page.get("kind")
    if mode == "redirect":
        return "unknown", [], False, False
    if mode in {"html", "text"} and kind in {"html", "text"} and kind != mode:
        return "fail", [f"响应类型为 {kind}，与配置的 {mode} 检测模式不符"], False, True

    reasons = []
    checked = False
    dangerous_redirect = False
    origin = _host(target.get("domain") or target.get("hostname") or target.get("name"))
    expected_title = _page_text(target.get("expected_title"))
    expected_text = _page_text(target.get("expected_text"))
    if expected_title:
        checked = True
        if expected_title not in _page_text(page.get("title")):
            reasons.append("页面标题不符合已配置特征")
    if expected_text:
        checked = True
        if expected_text not in _page_text(page.get("text")):
            reasons.append("页面缺少已配置的关键内容")

    allowed = {_host(host) for host in target.get("allowed_redirect_hosts", []) if _host(host)}
    if allowed:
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
    for key, label in (("form_hosts", "表单"), ("script_hosts", "脚本")):
        recorded = [sample for sample in samples if key in sample and isinstance(sample[key], list)]
        if not recorded:
            continue
        previous = {_host(host) for sample in recorded for host in sample[key] if _host(host) and _host(host) != origin}
        current = {_host(host) for host in page.get(key, []) if _host(host) and _host(host) != origin}
        additions = current - previous
        if additions:
            reasons.append(f"页面新增可信基线之外的外部{label}域名：" + ", ".join(sorted(additions)))

    if not checked:
        if samples and _compare_page(target) and not (target.get("page_checks") or {}).get("ignore"):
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


def _enhanced_page_assessment(target, page, fingerprint, refs, history=None):
    """Compare bounded response fingerprints against trusted and recent samples.

    Drift is a content mismatch (usually low) while a new external form or a
    strict-mode script host is escalated separately by the caller.
    """
    if page.get("status") != "pass":
        reason = _normal(str(page.get("reason_code", "")) + " " + str(page.get("reason", "")))
        explicit = any(word in reason for word in ("mismatch", "disallowed", "unapproved_redirect", "unsafe_redirect", "unexpected", "不匹配", "异常跳转"))
        if page.get("status") == "fail" and explicit:
            return "fail", [f"网页特征校验失败：{page.get('reason', '')}"], "redirect" in reason, False, {}
        return "unknown", [], False, False, {}

    mode = str(target.get("content_mode") or "auto").lower()
    if mode == "redirect":
        return "unknown", [], False, False, {}

    reasons = []
    checked = False
    dangerous_redirect = False
    escalate = False
    origin = _host(target.get("domain") or target.get("hostname") or target.get("name"))
    expected_title = _page_text(target.get("expected_title"))
    expected_text = _page_text(target.get("expected_text"))
    if expected_title:
        checked = True
        if expected_title not in _page_text(page.get("title")):
            reasons.append("页面标题不符合已配置特征")
    if expected_text:
        checked = True
        if expected_text not in _page_text(page.get("text")):
            reasons.append("页面缺少已配置的关键内容")

    allowed = {_host(host) for host in target.get("allowed_redirect_hosts", []) if _host(host)}
    if allowed:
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

    current_kind = fingerprint.get("kind")
    drift_refs = refs if _compare_page(target) else []
    reference_kinds = {ref["fingerprint"].get("kind") for ref in drift_refs if ref["fingerprint"].get("kind")}
    if mode in {"html", "text"} and current_kind in {"html", "text"} and current_kind != mode:
        checked = True
        reasons.append(f"响应类型为 {current_kind}，与配置的 {mode} 检测模式不符")
    elif current_kind in {"html", "text"} and reference_kinds and reference_kinds <= {"html", "text"} and current_kind not in reference_kinds:
        checked = True
        reasons.append(f"响应类型从 {'/'.join(sorted(reference_kinds))} 变为 {current_kind}")

    best_text, best_structure, best_ratio = None, None, None
    ignore = (target.get("page_checks") or {}).get("ignore")
    current_text = fingerprint.get("comparison_text") if ignore else page.get("text")
    if len(_normal(current_text)) >= 100:
        # A selector change makes older text incomparable. Keep the trusted
        # references for structure and use normal samples only to seed filtered text.
        text_refs = [ref for ref in drift_refs if ref["fingerprint"].get("ignore") == (ignore or None)]
        if ignore and drift_refs and not text_refs:
            text_refs = [ref for ref in _fingerprint_refs([], history)
                         if ref["fingerprint"].get("ignore") == ignore]
        for ref in text_refs:
            ref_text = ref["fingerprint"].get("comparison_text") if ignore else ref.get("text")
            similarity = _text_similarity(current_text, ref_text)
            if similarity is not None and (best_text is None or similarity > best_text):
                best_text = similarity
    text_threshold = float(target.get("text_similarity", 0.85))
    if best_text is not None:
        checked = True
        if best_text < 0.65:
            reasons.append(f"页面正文与可信/历史样本明显不一致（相似度 {best_text:.2f}）")
        elif best_text < text_threshold:
            reasons.append(f"页面正文相似度低于阈值（{best_text:.2f} < {text_threshold:.2f}）")

    current_html = fingerprint.get("html") or {}
    current_tags = current_html.get("dom_tags") or []
    current_elements = current_html.get("elements") or len(current_tags)
    if len(current_tags) >= 10:
        for ref in drift_refs:
            ref_html = ref["fingerprint"].get("html") or {}
            ref_tags = ref_html.get("dom_tags") or []
            similarity = _tag_similarity(current_tags, ref_tags)
            if similarity is None:
                continue
            elements = ref_html.get("elements") or len(ref_tags)
            ratio = min(current_elements, elements) / max(1, max(current_elements, elements))
            if best_structure is None or similarity > best_structure:
                best_structure, best_ratio = similarity, ratio
    structure_threshold = float(target.get("structure_similarity", 0.90))
    if best_structure is not None:
        checked = True
        if best_structure < 0.75 or (best_ratio is not None and best_ratio < 0.5):
            reasons.append(f"页面 DOM 结构明显变化（相似度 {best_structure:.2f}）")
        elif best_structure < structure_threshold:
            reasons.append(f"页面 DOM 结构相似度低于阈值（{best_structure:.2f} < {structure_threshold:.2f}）")

    for key, label in ASSET_FEATURES:
        previous = set()
        recorded = False
        for ref in refs:
            value = (ref["fingerprint"].get("html") or {}).get(key)
            if isinstance(value, list):
                recorded = True
                previous.update(_host(host) for host in value if _host(host))
        if not recorded:
            continue
        current = {_host(host) for host in current_html.get(key, []) if _host(host) and _host(host) != origin}
        previous = {host for host in previous if host and host != origin}
        additions = sorted(current - previous)
        removals = sorted(previous - current)
        if additions and (drift_refs or key in {"form_hosts", "script_hosts"}):
            checked = True
            reasons.append(f"页面新增可信样本之外的外部{label}域名：" + ", ".join(additions))
            if key == "form_hosts" or (key == "script_hosts" and target.get("strict_assets", True)):
                escalate = True
        if removals and drift_refs and key in {"form_hosts", "script_hosts"}:
            checked = True
            reasons.append(f"页面缺少可信样本中已有的外部{label}域名：" + ", ".join(removals))

    current_meta = current_html.get("meta") or {}
    reference_meta = [(ref["fingerprint"].get("html") or {}).get("meta") or {} for ref in drift_refs]
    for key in ("description", "og:title", "og:description", "og:url", "canonical"):
        recorded_values = {meta.get(key) for meta in reference_meta if meta.get(key)}
        if recorded_values and current_meta.get(key) not in recorded_values:
            checked = True
            reasons.append(f"页面 {key} 与可信/历史样本不一致")
            break

    current_headers = fingerprint.get("headers") or {}
    reference_headers = [ref["fingerprint"].get("headers") or {} for ref in refs]
    missing_headers = [header for header in SECURITY_HEADERS
                       if any(header in headers for headers in reference_headers) and not current_headers.get(header)]
    if missing_headers:
        checked = True
        reasons.append("页面缺少可信样本中已有的安全响应头：" + ", ".join(missing_headers))

    metrics = {
        "text_similarity": round(best_text, 3) if best_text is not None else None,
        "structure_similarity": round(best_structure, 3) if best_structure is not None else None,
        "element_ratio": round(best_ratio, 3) if best_ratio is not None else None,
        "asset_escalation": escalate,
        "inline_changed": bool((current_html.get("inline_sha") and any(
            (ref["fingerprint"].get("html") or {}).get("inline_sha") not in {None, "", current_html.get("inline_sha")}
            for ref in refs))),
    }
    return ("fail" if reasons else "pass" if checked else "unknown"), reasons, dangerous_redirect, True, metrics


def _page_assessment(target, page, trusted, history=None):
    fingerprint = page.get("fingerprint") if isinstance(page, dict) else None
    refs = _fingerprint_refs(trusted, history)
    checks = target.get("page_checks") or {}
    availability = checks.get("strategy") == "availability"
    if availability:
        target = {**target, "expected_title": "", "expected_text": "", "content_mode": "auto"}
    if isinstance(fingerprint, dict) and refs:
        status, reasons, dangerous_redirect, fetched, metrics = _enhanced_page_assessment(target, page, fingerprint, refs, history)
    else:
        status, reasons, dangerous_redirect, fetched = _legacy_page_assessment(target, page, trusted)
        metrics = {}
    if not fetched or availability:
        if availability and status != "fail":
            status, fetched = "unknown", False
        return status, reasons, dangerous_redirect, fetched, metrics

    html = (fingerprint or {}).get("html") or {}
    requirements = [
        ("element", html.get("element_found"), "缺少必需页面元素"),
        ("description", _page_text(checks.get("description")) in _page_text((html.get("meta") or {}).get("description")), "页面描述不符合配置"),
        ("canonical_path", html.get("canonical_matches"), "页面规范链接与配置的同源路径不符"),
        ("form_path", html.get("form_matches"), "表单提交方式或同源路径不符合配置"),
        ("script_host", checks.get("script_host") in (html.get("script_hosts") or []), "缺少指定来源的脚本"),
    ]
    for key, matched, message in requirements:
        if checks.get(key):
            if not matched:
                reasons.append(message)
                status = "fail"
            elif status == "unknown":
                status = "pass"
    return status, reasons, dangerous_redirect, fetched, metrics



def evaluate(target: dict, monitored: dict, references: list[dict],
             endpoints: list[dict], baselines: list[dict], history: list[dict] | None = None,
             official: dict | None = None) -> dict:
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
    by_ip = {}
    for endpoint in endpoints or []:
        addresses = _ips([endpoint.get("ip")])
        if addresses:
            by_ip[next(iter(addresses))] = endpoint
    skipped = {ip for ip, endpoint in by_ip.items()
               if endpoint.get("skipped") or (endpoint.get("tls") or {}).get("status") == "skipped"}
    verified_observed = observed - skipped
    new_ips = verified_observed - known
    unverified_new = skipped - known
    skipped_versions = sorted({ipaddress.ip_address(ip).version for ip in skipped})
    skipped_label = "/".join(f"IPv{version}" for version in skipped_versions)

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
    official_source = str(target.get("official_ranges") or "")
    outside_official = set()
    official_signal = "not_configured"
    if official_source:
        networks = (official or {}).get("networks") or []
        if not networks:
            official_signal = "unknown"
        else:
            networks_by_version = {4: [], 6: []}
            for network in networks:
                networks_by_version[network.version].append(network)
            for ip in observed:
                address = ipaddress.ip_address(ip)
                family_nets = networks_by_version[address.version]
                if not family_nets:
                    continue
                if not any(address in network for network in family_nets):
                    outside_official.add(ip)
            official_signal = "fail" if outside_official else "pass"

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
    if official_source and official_signal == "unknown":
        reasons.append(f"官方地址段 {official_source} 尚未同步，暂不能校验解析地址归属")
    elif official and official.get("stale"):
        reasons.append(f"官方地址段 {official_source} 数据已过期，建议重新同步")
    if outside_official:
        shown = sorted(outside_official)[:10]
        suffix = f" 等 {len(outside_official)} 个" if len(outside_official) > len(shown) else ""
        reasons.append(f"解析 IP 不在 {official_source} 官方地址段内：" + ", ".join(shown) + suffix)
    if skipped:
        reasons.append(f"{len(skipped)} 个 {skipped_label} 地址未执行 TLS/网页验证（本机缺少对应地址族出口，仅做 DNS 比对）")
    if unverified_new:
        reasons.append(f"{len(unverified_new)} 个未验证地址不在可信基线：" + ", ".join(sorted(unverified_new)))

    tls_security = set()
    tls_fault = set()
    tls_unknown = set()
    content_failed = set()
    content_unknown = set()
    content_fault = set()
    redirect_failed = set()
    asset_escalation = set()
    candidates = set()
    per_ip = {}
    for ip in sorted(observed):
        endpoint = by_ip.get(ip, {})
        if ip in skipped:
            per_ip[ip] = {"tls": "skipped", "content": "skipped", "reference_support": support[ip],
                          "skipped": True, "content_similarity": None, "structure_similarity": None,
                          "element_ratio": None, "asset_escalation": False, "inline_changed": False}
            continue
        tls = endpoint.get("tls") or {}
        page = endpoint.get("content") or {}
        tls_kind = _tls_kind(tls)
        page_status, page_reasons, bad_redirect, fetched, metrics = "unknown", [], False, False, {}
        if tls_kind == "identity":
            tls_security.add(ip)
            reasons.append(f"{ip} 的 TLS 域名或信任链校验失败：{tls.get('reason', '证书身份不可信')}")
        elif tls_kind == "availability":
            tls_fault.add(ip)
            reasons.append(f"{ip} 的 TLS 可用性异常：{tls.get('reason', '连接或证书有效期异常')}")
        elif tls_kind != "pass":
            tls_unknown.add(ip)
        if tls_kind == "pass":
            page_status, page_reasons, bad_redirect, fetched, metrics = _page_assessment(target, page, trusted, history)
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
        if metrics.get("asset_escalation"):
            asset_escalation.add(ip)
        if (monitored.get("status") == "ok" and ip in consensus_ips and tls_kind == "pass"
                and fetched and page_status != "fail" and ip not in restricted and ip not in outside_official):
            candidates.add(ip)
        per_ip[ip] = {"tls": tls_kind, "content": page_status, "reference_support": support[ip],
                      "content_similarity": metrics.get("text_similarity"),
                      "structure_similarity": metrics.get("structure_similarity"),
                      "element_ratio": metrics.get("element_ratio"),
                      "asset_escalation": bool(metrics.get("asset_escalation")),
                      "inline_changed": bool(metrics.get("inline_changed"))}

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

    high = (tls_security & strong_disagreement) | (tls_security & outside_official)
    security_causes = [
        ("tls_identity", tls_security),
        ("restricted_ip", restricted),
        ("contradicted_nxdomain", contradicted_nxdomain),
        ("unsafe_redirect", redirect_failed),
        ("external_asset_change", asset_escalation),
        ("outside_official_ranges", outside_official),
        ("content_and_reference_mismatch", content_failed and disagreement),
    ]
    faults = [("dns_unavailable", dns_fault), ("tls_unavailable", tls_fault), ("http_unavailable", content_fault)]
    if high:
        severity, category = "high", "suspected_pollution"
        reason_codes = ["tls_identity_with_dns_conflict"]
        reasons.append("同一 IP 同时出现独立参照分歧或官方地址段不符以及 TLS 身份异常，建议立即处置")
    elif any(present for _, present in security_causes):
        severity, category = "medium", "suspected_pollution"
        reason_codes = [code for code, present in security_causes if present]
    elif any(present for _, present in faults):
        severity, category = "fault", "availability"
        reason_codes = [code for code, present in faults if present]
    elif disagreement or content_failed:
        severity = "low"
        category = "suspected_pollution" if content_failed else "change"
        reason_codes = ["content_mismatch" if content_failed else "reference_disagreement"]
    elif new_ips:
        severity, category = "low", "change"
        reason_codes = ["new_ip"]
    elif not verified_observed or tls_unknown or content_unknown:
        severity, category = "unknown", "incomplete"
        reason_codes = ["verification_incomplete"]
    else:
        severity, category = "normal", "normal"
        reason_codes = []
        reasons.append("本次解析、TLS 和已配置的网页特征检查通过")

    dns_signal = "fail" if new_ips or disagreement or restricted or contradicted_nxdomain or official_signal == "fail" else "unknown" if dns_fault or not observed else "pass"
    tls_signal = "fail" if tls_security or tls_fault else "unknown" if tls_unknown or not verified_observed else "pass"
    content_signal = "fail" if content_failed else "unknown" if content_unknown or not verified_observed else "pass"
    return {
        "severity": severity,
        "category": category,
        "reason_codes": reason_codes,
        "reasons": reasons,
        "signals": {
            "dns": {"status": dns_signal, "new_ips": sorted(new_ips), "reference_disagreement": sorted(disagreement),
                    "reference_count": usable_count, "consensus_ips": sorted(consensus_ips), "restricted_ips": sorted(restricted),
                    "unverified_ips": sorted(skipped), "unverified_new_ips": sorted(unverified_new),
                    "official_ranges": {"status": official_signal, "source": official_source,
                                        "outside_ips": sorted(outside_official),
                                        "count": len((official or {}).get("networks") or []),
                                        "fetched_at": (official or {}).get("fetched_at"),
                                        "stale": bool((official or {}).get("stale"))}},
            "tls": {"status": tls_signal, "failed_ips": sorted(tls_security), "fault_ips": sorted(tls_fault),
                    "unknown_ips": sorted(tls_unknown), "skipped_ips": sorted(skipped)},
            "content": {"status": content_signal, "failed_ips": sorted(content_failed), "unknown_ips": sorted(content_unknown),
                        "skipped_ips": sorted(skipped)},
        },
        "candidate_ips": sorted(candidates),
        "baseline_eligible": bool(candidates),
        "per_ip": per_ip,
    }
