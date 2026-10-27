"""Bounded DNS and pinned-IP HTTPS probes. No system DNS or proxy is used."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import re
import socket
import ssl
import time
import unicodedata
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import dns.asyncquery
import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hostname(value: str) -> str:
    value = value.rstrip(".").encode("idna").decode("ascii").lower()
    if not value or len(value) > 253 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
        for part in value.split(".")
    ):
        raise ValueError("Invalid hostname")
    return value


def _safe_path(value: str) -> str:
    if not value.startswith("/") or value.startswith("//") or any(
        ord(char) < 33 or ord(char) > 126 for char in value
    ):
        raise ValueError("HTTPS path must be an ASCII origin-form path without whitespace")
    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc or parsed.fragment:
        raise ValueError("Invalid HTTPS path")
    return value


def destination_allowed(value: str, allow_private: bool = False) -> bool:
    """Private access is explicit; local control/metadata addresses stay forbidden."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if getattr(address, "ipv4_mapped", None):
        address = address.ipv4_mapped
    if getattr(address, "scope_id", None):
        return False
    if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:
        return False
    # IPv6 transition addresses can hide an IPv4 destination from the above policy.
    if isinstance(address, ipaddress.IPv6Address) and (address.sixtofour or address.teredo):
        return False
    # NAT64 can encode a blocked IPv4 address inside apparently global IPv6 space.
    if isinstance(address, ipaddress.IPv6Address) and address in ipaddress.ip_network("64:ff9b::/96"):
        return destination_allowed(str(ipaddress.IPv4Address(int(address) & 0xffffffff)), allow_private)
    if address in {ipaddress.ip_address("fd00:ec2::254"), ipaddress.ip_address("fd20:ce::254")}:
        return False
    if address.is_global:
        return True
    private_ranges = (
        ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"), ipaddress.ip_network("fc00::/7"),
    )
    return bool(allow_private and any(address in network for network in private_ranges))


def _cert_details(ssl_object) -> dict:
    cert = ssl_object.getpeercert()
    binary = ssl_object.getpeercert(binary_form=True)
    flatten = lambda rows: ", ".join(f"{key}={value}" for row in rows for key, value in row)
    return {
        "status": "pass", "reason": "证书信任链、有效期及原始域名验证通过",
        "reason_code": "verified", "subject": flatten(cert.get("subject", ())),
        "issuer": flatten(cert.get("issuer", ())),
        "not_before": cert.get("notBefore"), "not_after": cert.get("notAfter"),
        "fingerprint": hashlib.sha256(binary).hexdigest(),
        "san": [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"],
    }


async def _connect_tls(ip: str, hostname: str, port: int = 443):
    """Use a numeric socket address; the hostname is used only for SNI/verification."""
    address = ipaddress.ip_address(ip)
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    raw = socket.socket(socket.AF_INET6 if address.version == 6 else socket.AF_INET, socket.SOCK_STREAM)
    raw.setblocking(False)
    try:
        await asyncio.get_running_loop().sock_connect(raw, (str(address), port))
        return await asyncio.open_connection(
            sock=raw, ssl=context, server_hostname=hostname, limit=32768,
            ssl_handshake_timeout=5.0, ssl_shutdown_timeout=1.0,
        )
    except BaseException:
        raw.close()
        raise


async def _read_headers(reader) -> tuple[int, dict]:
    for _ in range(4):
        raw = await reader.readuntil(b"\r\n\r\n")
        if len(raw) > 32768:
            raise ValueError("HTTP headers exceed 32 KiB")
        lines = raw.decode("iso-8859-1").split("\r\n")
        match = re.fullmatch(r"HTTP/1\.[01] ([0-9]{3})(?: .*)?", lines[0])
        if not match:
            raise ValueError("Invalid HTTP status line")
        status = int(match.group(1))
        headers = {}
        for line in lines[1:-2]:
            name, separator, value = line.partition(":")
            if not separator or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
                raise ValueError("Invalid HTTP header")
            name, value = name.lower(), value.strip()
            if name in headers and name in {"content-length", "transfer-encoding", "location"}:
                raise ValueError("Ambiguous duplicate HTTP header")
            headers[name] = value
        if status not in {100, 102, 103}:
            return status, headers
    raise ValueError("Too many interim HTTP responses")


async def _read_body(reader, headers: dict, limit: int) -> tuple[bytes, bool]:
    encoding = headers.get("content-encoding", "identity").lower()
    if encoding not in {"", "identity"}:
        raise ValueError("Unsupported Content-Encoding; compressed content is not decompressed")
    transfer = headers.get("transfer-encoding", "").lower()
    if transfer:
        if transfer != "chunked" or "content-length" in headers:
            raise ValueError("Unsupported or ambiguous HTTP framing")
        body = bytearray()
        while True:
            line = await reader.readuntil(b"\r\n")
            if len(line) > 1024:
                raise ValueError("HTTP chunk header too large")
            raw_size = line[:-2].split(b";", 1)[0]
            if not re.fullmatch(rb"[0-9a-fA-F]{1,16}", raw_size):
                raise ValueError("Invalid HTTP chunk size")
            size = int(raw_size, 16)
            if size == 0:
                total = 0
                for _ in range(100):
                    trailer = await reader.readuntil(b"\r\n")
                    total += len(trailer)
                    if total > 16384:
                        raise ValueError("HTTP trailers too large")
                    if trailer == b"\r\n":
                        return bytes(body), False
                raise ValueError("Too many HTTP trailers")
            remaining = limit - len(body)
            if size > remaining:
                body.extend(await reader.readexactly(remaining))
                return bytes(body), True
            body.extend(await reader.readexactly(size))
            if await reader.readexactly(2) != b"\r\n":
                raise ValueError("Invalid HTTP chunk terminator")
    length = headers.get("content-length")
    if length is not None:
        if not re.fullmatch(r"[0-9]{1,20}", length):
            raise ValueError("Invalid HTTP Content-Length")
        count = int(length)
        return await reader.readexactly(min(count, limit)), count > limit
    body = bytearray()
    while len(body) <= limit:
        part = await reader.read(min(16384, limit + 1 - len(body)))
        if not part:
            return bytes(body), False
        body.extend(part)
    return bytes(body[:limit]), True


async def _http_exchange(ip: str, hostname: str, path: str, *, port: int = 443,
                         method: str = "GET", request_body: bytes = b"",
                         max_bytes: int = 262144, on_tls=None) -> dict:
    reader, writer = await _connect_tls(ip, hostname, port)
    try:
        tls = _cert_details(writer.get_extra_info("ssl_object"))
        if on_tls is not None:
            on_tls(tls)
        host = hostname if port == 443 else f"{hostname}:{port}"
        request = (
            f"{method} {_safe_path(path)} HTTP/1.1\r\nHost: {host}\r\n"
            "User-Agent: DNSWatch/1.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
        )
        if method == "POST":
            request += ("Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n"
                        f"Content-Length: {len(request_body)}\r\n")
        else:
            request += "Accept: text/html, application/xhtml+xml\r\n"
        writer.write(request.encode("ascii") + b"\r\n" + request_body)
        await writer.drain()
        status, headers = await _read_headers(reader)
        # Redirect evidence needs only headers and must not wait on an unbounded body.
        if status in {301, 302, 303, 307, 308} or status in {204, 304}:
            body, truncated = b"", False
        else:
            body, truncated = await _read_body(reader, headers, max_bytes)
        return {"status": status, "headers": headers, "body": body,
                "truncated": truncated, "tls": tls}
    except Exception as error:
        # Preserve a successful handshake when a later HTTP read fails.
        if "tls" in locals():
            setattr(error, "tls_evidence", tls)
        raise
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
        except Exception:
            pass


def _records(message) -> list[dict]:
    values = []
    for rrset in message.answer:
        kind = dns.rdatatype.to_text(rrset.rdtype)
        if kind not in {"A", "AAAA", "CNAME"}:
            continue
        for item in rrset:
            value = item.to_text()
            values.append({"type": kind, "name": rrset.name.to_text().rstrip(".").lower(),
                           "value": value.rstrip(".") if kind == "CNAME" else value,
                           "ttl": rrset.ttl})
    return values


def _terminal(domain: str, records: list[dict], qtype: str) -> tuple[str, list[str]]:
    current, seen = domain.rstrip(".").lower(), set()
    aliases = {item["name"]: item["value"].lower() for item in records if item["type"] == "CNAME"}
    while current in aliases:
        if current in seen or len(seen) >= 12:
            raise ValueError("CNAME loop or chain exceeds 12 links")
        seen.add(current)
        current = aliases[current]
    return current, [item["value"] for item in records if item["name"] == current and item["type"] == qtype]


async def _dns_exchange(query, resolver: dict, timeout: float, evidence: list[dict]):
    address = str(ipaddress.ip_address(resolver["address"]))
    transport = resolver.get("transport", "udp")
    port = int(resolver.get("port") or 53)
    if transport == "doh":
        parsed = urlsplit(resolver.get("doh_url") or "")
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            raise ValueError("DoH URL must use HTTPS without credentials or fragment")
        hostname = _hostname(parsed.hostname)
        path = parsed.path or "/dns-query"
        if parsed.query:
            path += "?" + parsed.query
        async with asyncio.timeout(timeout):
            response = await _http_exchange(address, hostname, path, port=parsed.port or 443,
                                            method="POST", request_body=query.to_wire(), max_bytes=65535)
        if response["status"] != 200 or response["truncated"]:
            raise ValueError(f"DoH returned HTTP {response['status']} or oversized body")
        if response["headers"].get("content-type", "").split(";", 1)[0].lower() != "application/dns-message":
            raise ValueError("Invalid DoH Content-Type")
        answer = dns.message.from_wire(response["body"])
        if not query.is_response(answer):
            raise ValueError("DoH DNS response does not match question or transaction ID")
        return answer, "doh"
    if transport == "tcp":
        return await dns.asyncquery.tcp(query, address, timeout=timeout, port=port), "tcp"
    if transport != "udp":
        raise ValueError("Unsupported DNS transport")
    answer = await dns.asyncquery.udp(query, address, timeout=timeout, port=port)
    if answer.flags & dns.flags.TC:
        evidence.append(_query_evidence(query, answer, "udp", "truncated; retrying over TCP"))
        answer = await dns.asyncquery.tcp(query, address, timeout=timeout, port=port)
        return answer, "tcp"
    return answer, "udp"


def _query_evidence(query, answer, transport: str, error: str | None = None) -> dict:
    return {"name": query.question[0].name.to_text().rstrip("."),
            "qtype": dns.rdatatype.to_text(query.question[0].rdtype),
            "rcode": dns.rcode.to_text(answer.rcode()) if answer is not None else None,
            "records": _records(answer) if answer is not None else [],
            "wire_base64": base64.b64encode(answer.to_wire()).decode("ascii") if answer is not None else None,
            "transport": transport, "error": error}


async def query_dns(domain: str, resolver: dict, timeout: float = 5.0) -> dict:
    """Query both families and retain every answer, including failed/partial results."""
    started = time.monotonic()
    result = {"resolver_id": resolver.get("id"), "resolver_name": resolver.get("name", ""),
              "role": resolver.get("role", "monitored"), "transport": resolver.get("transport", "udp"),
              "status": "error", "error": None, "latency_ms": 0, "records": [],
              "ips": [], "queries": [], "checked_at": _now()}
    try:
        domain = _hostname(domain)
        ipaddress.ip_address(resolver["address"])
    except (ValueError, KeyError) as error:
        result["error"] = str(error)
        return result

    async def family(qtype: str):
        evidence, combined, current, seen = [], [], domain, set()
        state, error = "ok", None
        for _ in range(12):
            query = dns.message.make_query(current, qtype, use_edns=True, payload=1232)
            try:
                answer, actual_transport = await _dns_exchange(query, resolver, timeout, evidence)
                evidence.append(_query_evidence(query, answer, actual_transport))
                combined.extend(_records(answer))
                code = answer.rcode()
                if code != dns.rcode.NOERROR:
                    state = "nxdomain" if code == dns.rcode.NXDOMAIN else "servfail" if code == dns.rcode.SERVFAIL else "error"
                    error = dns.rcode.to_text(code)
                    break
                terminal, addresses = _terminal(domain, combined, qtype)
                if addresses or terminal == current:
                    return "ok", None, evidence, combined, addresses
                if terminal in seen:
                    raise ValueError("CNAME loop")
                seen.add(current)
                current = terminal
            except (TimeoutError, dns.exception.Timeout) as exception:
                state, error = "timeout", str(exception) or "DNS query timed out"
                evidence.append(_query_evidence(query, None, resolver.get("transport", "udp"), error))
                break
            except Exception as exception:
                state, error = "error", f"{type(exception).__name__}: {exception}"
                evidence.append(_query_evidence(query, None, resolver.get("transport", "udp"), error))
                break
        else:
            state, error = "error", "CNAME chain exceeds query limit"
        return state, error, evidence, combined, []

    answers = await asyncio.gather(family("A"), family("AAAA"))
    states = [answer[0] for answer in answers]
    result["status"] = states[0] if len(set(states)) == 1 else "error"
    result["error"] = "; ".join(f"{kind}: {answer[1]}" for kind, answer in zip(("A", "AAAA"), answers) if answer[1]) or None
    if len(set(states)) > 1 and not result["error"]:
        result["error"] = "Inconsistent A/AAAA query results"
    seen_records = set()
    for _, _, evidence, records, addresses in answers:
        result["queries"].extend(evidence)
        for record in records:
            key = tuple(record.items())
            if key not in seen_records:
                result["records"].append(record)
                seen_records.add(key)
        result["ips"].extend(addresses)
    result["ips"] = sorted(set(result["ips"]))
    result["latency_ms"] = round((time.monotonic() - started) * 1000, 2)
    return result


class _PageFeatures(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url, self.base_seen = base_url, False
        self.title, self.text = [], []
        self.in_title, self.ignored = False, 0
        self.script_hosts, self.form_hosts, self.redirect_hosts = set(), set(), set()

    def _host(self, value: str) -> str | None:
        try:
            parsed = urlsplit(urljoin(self.base_url, value))
            return parsed.hostname.encode("idna").decode("ascii").lower() if parsed.hostname else None
        except (ValueError, UnicodeError):
            return None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "base" and attrs.get("href") and not self.base_seen:
            self.base_url = urljoin(self.base_url, attrs["href"])
            self.base_seen = True
        if tag in {"script", "style", "noscript", "template"}:
            self.ignored += 1
        if tag == "title":
            self.in_title = True
        if tag == "script" and attrs.get("src"):
            host = self._host(attrs["src"])
            if host:
                self.script_hosts.add(host)
        if tag == "form":
            host = self._host(attrs.get("action") or self.base_url)
            if host:
                self.form_hosts.add(host)
        if tag == "meta" and (attrs.get("http-equiv") or "").lower() == "refresh":
            match = re.search(r"(?:^|;)\s*url\s*=\s*['\"]?(.+?)['\"]?\s*$", attrs.get("content") or "", re.I)
            if match:
                host = self._host(match.group(1))
                if host:
                    self.redirect_hosts.add(host)

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        if tag in {"script", "style", "noscript", "template"}:
            self.ignored = max(0, self.ignored - 1)

    def handle_data(self, data):
        if self.in_title:
            self.title.append(data)
        if not self.ignored:
            self.text.append(data)


def _normalise(value: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", value).split())


def _empty_endpoint(ip: str, domain: str, path: str) -> dict:
    return {"ip": ip, "checked_at": _now(),
            "tls": {"status": "unknown", "reason": "尚未完成验证", "reason_code": "not_checked",
                    "subject": None, "issuer": None, "not_before": None, "not_after": None,
                    "fingerprint": None, "san": []},
            "content": {"status": "unknown", "reason": "尚未获取页面", "reason_code": "not_checked",
                        "title": "", "text": "", "final_url": f"https://{domain}{path}",
                        "redirect_hosts": [], "script_hosts": [], "form_hosts": [], "body_sha256": None,
                        "status_code": None, "truncated": False}}


async def inspect_endpoint(domain: str, ip: str, target: dict, timeout: float = 5.0,
                           max_bytes: int = 262144) -> dict:
    """Verify HTTPS on exactly the observed IP. Cross-host redirects are never fetched."""
    result = _empty_endpoint(ip, domain, target.get("https_path") or "/")
    try:
        domain = _hostname(domain)
        path = _safe_path(target.get("https_path") or "/")
        if not destination_allowed(ip, bool(target.get("allow_private"))):
            result["blocked"] = True
            result["tls"].update(reason="目标地址被探测访问策略拦截", reason_code="blocked_destination")
            result["content"].update(reason="目标地址被探测访问策略拦截", reason_code="blocked_destination")
            return result
        allowed_redirects = {_hostname(host) for host in target.get("allowed_redirect_hosts", [])}
        async with asyncio.timeout(timeout):
            for redirect_count in range(4):
                response = await _http_exchange(ip, domain, path, max_bytes=max_bytes,
                                                on_tls=lambda evidence: result.update(tls=evidence))
                result["tls"] = response["tls"]
                content = result["content"]
                content.update(status_code=response["status"], final_url=f"https://{domain}{path}",
                               truncated=response["truncated"])
                if response["status"] in {301, 302, 303, 307, 308}:
                    location = response["headers"].get("location")
                    if not location:
                        raise ValueError("Redirect without Location")
                    url = urljoin(content["final_url"], location)
                    parsed = urlsplit(url)
                    next_host = _hostname(parsed.hostname or "")
                    content["redirect_hosts"].append(next_host)
                    content["final_url"] = url[:2048]
                    if parsed.scheme != "https" or parsed.port not in {None, 443} or parsed.username or parsed.password:
                        content.update(status="fail", reason="页面跳转至非 HTTPS、非标准端口或含凭据的地址", reason_code="unsafe_redirect")
                        return result
                    if next_host != domain:
                        permitted = next_host in allowed_redirects
                        content.update(status="unknown" if permitted else "fail",
                                       reason="已记录允许的跨域跳转；未继续访问" if permitted else "页面跳向未配置允许的其他域名",
                                       reason_code="allowed_redirect" if permitted else "unapproved_redirect")
                        return result
                    if redirect_count == 3:
                        content.update(reason="同域跳转超过三次", reason_code="redirect_limit")
                        return result
                    path = parsed.path or "/"
                    if parsed.query:
                        path += "?" + parsed.query
                    continue
                body = response["body"]
                content["body_sha256"] = hashlib.sha256(body).hexdigest()
                if response["truncated"]:
                    content.update(reason="页面超过采集大小限制，不能判断内容是否匹配", reason_code="body_limit")
                    return result
                if response["status"] < 200 or response["status"] >= 300:
                    content.update(reason=f"HTTP {response['status']}；可能是 WAF 或可用性故障", reason_code="http_status")
                    return result
                content_type = response["headers"].get("content-type", "")
                if not any(kind in content_type.lower() for kind in ("text/html", "application/xhtml+xml")):
                    content.update(reason="响应不是 HTML，未进行网页特征判断", reason_code="not_html")
                    return result
                charset = re.search(r"charset\s*=\s*['\"]?([a-zA-Z0-9_-]+)", content_type, re.I)
                try:
                    html = body.decode(charset.group(1) if charset else "utf-8", errors="replace")
                except LookupError:
                    html = body.decode("utf-8", errors="replace")
                features = _PageFeatures(content["final_url"])
                features.feed(html)
                content.update(status="pass", reason="HTTPS 页面采集完成", reason_code="fetched",
                               title=_normalise(" ".join(features.title))[:512],
                               text=_normalise(" ".join(features.text))[:32768],
                               script_hosts=sorted(features.script_hosts), form_hosts=sorted(features.form_hosts))
                content["redirect_hosts"].extend(sorted(features.redirect_hosts))
                if features.redirect_hosts - {domain} - allowed_redirects:
                    content.update(status="fail", reason="页面含跳向未允许域名的 meta refresh", reason_code="unapproved_redirect")
                return result
    except ssl.SSLCertVerificationError as error:
        code = "hostname_mismatch" if error.verify_code in {62, 64} else "certificate_expired" if error.verify_code == 10 else "certificate_untrusted"
        result["tls"].update(status="fail", reason=f"TLS 证书验证失败：{error.verify_message}", reason_code=code)
        result["content"].update(reason="TLS 验证失败，未发送 HTTP 请求", reason_code="tls_failed")
    except Exception as error:
        if hasattr(error, "tls_evidence"):
            result["tls"] = error.tls_evidence
        reason = "探测超时" if isinstance(error, TimeoutError) else f"{type(error).__name__}: {error}"
        if result["tls"]["status"] != "pass":
            result["tls"].update(reason=reason, reason_code="timeout" if isinstance(error, TimeoutError) else "connection_error")
        result["content"].update(reason=reason, reason_code="timeout" if isinstance(error, TimeoutError) else "fetch_error")
    return result
