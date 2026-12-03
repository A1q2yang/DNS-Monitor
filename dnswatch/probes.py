"""Bounded DNS and pinned-IP HTTPS probes. No system DNS or proxy is used."""

from __future__ import annotations

import asyncio
import base64
import errno
import gzip
import hashlib
import io
import ipaddress
import re
import socket
import ssl
import time
import unicodedata
import zlib
from collections import Counter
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


def _family_unavailable(error: OSError) -> bool:
    codes = {getattr(error, "errno", None), getattr(error, "winerror", None)}
    return bool(codes & {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EAFNOSUPPORT,
                        errno.EADDRNOTAVAIL, 10022, 10047, 10049, 10051, 10065})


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


def _decode_body(body: bytes, encoding: str, limit: int) -> tuple[bytes, bool]:
    """Decompress a bounded response body; a decompression bomb stays truncated."""
    encoding = (encoding or "").strip().lower()
    if not body or encoding in {"", "identity"}:
        return body[:limit], len(body) > limit
    try:
        if encoding in {"gzip", "x-gzip"}:
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as stream:
                decoded = stream.read(limit + 1)
        elif encoding == "deflate":
            decoded = zlib.decompressobj().decompress(body, limit + 1)
        else:
            raise ValueError(f"Unsupported Content-Encoding: {encoding}")
    except (OSError, EOFError, zlib.error) as error:
        raise ValueError("Invalid compressed response") from error
    return decoded[:limit], len(decoded) > limit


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
            "User-Agent: DNSMonitor/1.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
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
        body, decoded_truncated = _decode_body(body, headers.get("content-encoding", ""), max_bytes)
        return {"status": status, "headers": headers, "body": body,
                "truncated": truncated or decoded_truncated, "tls": tls}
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


async def query_dns(domain: str, resolver: dict, timeout: float = 5.0,
                    families: tuple[str, ...] = ("A", "AAAA")) -> dict:
    """Query the selected families and retain every answer, including failures."""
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

    qtypes = tuple(families)
    answers = await asyncio.gather(*(family(qtype) for qtype in qtypes))
    states = [answer[0] for answer in answers]
    result["status"] = states[0] if len(set(states)) == 1 else "error"
    result["error"] = "; ".join(f"{kind}: {answer[1]}" for kind, answer in zip(qtypes, answers) if answer[1]) or None
    if len(set(states)) > 1 and not result["error"]:
        result["error"] = "Inconsistent family query results"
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


def _same_origin_path(url, origin, path):
    try:
        parsed = urlsplit(url)
        return (parsed.scheme == "https" and parsed.hostname == urlsplit(origin).hostname
                and parsed.port in {None, 443} and parsed.username is None and parsed.password is None
                and (parsed.path or "/") == path)
    except ValueError:
        return False


class _PageFeatures(HTMLParser):
    def __init__(self, base_url: str, checks=None):
        super().__init__(convert_charrefs=True)
        self.base_url, self.base_seen = base_url, False
        self.document_url = base_url
        self.checks = checks or {}
        self.element_found = False
        self.form_matches = []
        self.ignore_stack = []
        self.comparison_text = []
        self.title, self.text = [], []
        self.in_title, self.ignored = False, 0
        self.form_hosts, self.redirect_hosts = set(), set()
        self.scripts, self.links, self.images = [], [], []
        self.integrity, self.inline_scripts, self.inline_buffer = [], [], []
        self.in_script, self.inline_count, self.nonce = False, 0, 0
        self.meta, self.canonical = {}, ""
        self.tags, self.headings = [], []
        self.heading_tag, self.heading_buffer = None, []

    def _url(self, value: str) -> str:
        try:
            return urljoin(self.base_url, value)
        except ValueError:
            return ""

    def _host(self, value: str) -> str | None:
        try:
            parsed = urlsplit(urljoin(self.base_url, value))
            return parsed.hostname.encode("idna").decode("ascii").lower() if parsed.hostname else None
        except (ValueError, UnicodeError):
            return None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        element_id = attrs.get("id")
        selectors = {"#" + element_id, tag + "#" + element_id} if element_id else set()
        if self.checks.get("element") in selectors:
            self.element_found = True
        if self.ignore_stack or self.checks.get("ignore") in selectors:
            if tag not in {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}:
                self.ignore_stack.append(tag)
        if len(self.tags) < 1000:
            self.tags.append(tag)
        if tag == "base" and attrs.get("href") and not self.base_seen:
            self.base_url = urljoin(self.base_url, attrs["href"])
            self.base_seen = True
        if tag in {"script", "style", "noscript", "template"}:
            self.ignored += 1
        if tag == "title":
            self.in_title = True
        if tag in {"h1", "h2"}:
            self.heading_tag, self.heading_buffer = tag, []
        if tag == "script":
            if attrs.get("src"):
                self.scripts.append(self._url(attrs["src"]))
            else:
                self.inline_count += 1
                self.in_script, self.inline_buffer = True, []
            if attrs.get("nonce"):
                self.nonce += 1
            if attrs.get("integrity"):
                self.integrity.append(attrs["integrity"])
        if tag == "form":
            form_path = self.checks.get("form_path")
            selector = self.checks.get("element") or ""
            if form_path and (not selector.startswith("form#") or selector in selectors):
                action = self._url(attrs.get("action") or self.document_url)
                self.form_matches.append(_same_origin_path(action, self.document_url, form_path)
                                         and (attrs.get("method") or "get").lower() == self.checks.get("form_method", "post"))
            host = self._host(attrs.get("action") or self.document_url)
            if host:
                self.form_hosts.add(host)
        if tag == "meta":
            key = (attrs.get("property") or attrs.get("name") or "").lower()
            if key:
                self.meta[key] = attrs.get("content") or ""
            if (attrs.get("http-equiv") or "").lower() == "refresh":
                match = re.search(r"(?:^|;)\s*url\s*=\s*['\"]?(.+?)['\"]?\s*$", attrs.get("content") or "", re.I)
                if match:
                    host = self._host(match.group(1))
                    if host:
                        self.redirect_hosts.add(host)
        if tag == "link" and attrs.get("href"):
            url = self._url(attrs["href"])
            if url:
                self.links.append(url)
                rel = (attrs.get("rel") or "").lower()
                if "canonical" in rel and not self.canonical:
                    self.canonical = url
        if tag == "img" and attrs.get("src"):
            url = self._url(attrs["src"])
            if url:
                self.images.append(url)

    def handle_endtag(self, tag):
        if tag in self.ignore_stack:
            while self.ignore_stack.pop() != tag:
                pass
        if tag == "title":
            self.in_title = False
        if tag in {"h1", "h2"} and self.heading_tag == tag:
            self.headings.append((tag, " ".join(self.heading_buffer)))
            self.heading_tag, self.heading_buffer = None, []
        if tag == "script" and self.in_script:
            self.inline_scripts.append("".join(self.inline_buffer))
            self.in_script, self.inline_buffer = False, []
        if tag in {"script", "style", "noscript", "template"}:
            self.ignored = max(0, self.ignored - 1)

    def handle_data(self, data):
        if self.in_script:
            self.inline_buffer.append(data)
        if self.in_title:
            self.title.append(data)
        if self.heading_tag:
            self.heading_buffer.append(data)
        if not self.ignored:
            self.text.append(data)
            if self.checks.get("ignore") and not self.ignore_stack:
                self.comparison_text.append(data)


def _normalise(value: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", value).split())


META_KEYS = ("description", "og:title", "og:description", "og:url", "og:type", "twitter:title",
             "viewport", "application-name", "generator", "theme-color")
SECURITY_HEADERS = ("strict-transport-security", "x-content-type-options", "x-frame-options",
                    "referrer-policy", "permissions-policy", "content-security-policy")


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _url_host(value: str) -> str:
    try:
        host = urlsplit(value).hostname or ""
        return host.encode("idna").decode("ascii").lower()
    except (ValueError, UnicodeError):
        return ""


def _hosts(urls) -> list[str]:
    return sorted({host for url in urls if (host := _url_host(url))})


def _simhash64(value: str) -> str:
    """Compact text fingerprint; four-character shingles tolerate markup churn."""
    value = _normalise(value)[:12000]
    if len(value) < 4:
        return "0" * 16
    weights = [0] * 64
    counts = Counter(value[index:index + 4] for index in range(len(value) - 3))
    for shingle, weight in counts.items():
        digest = int.from_bytes(hashlib.blake2b(shingle.encode("utf-8"), digest_size=8).digest(), "big")
        for bit in range(64):
            weights[bit] += weight if digest & (1 << bit) else -weight
    result = 0
    for bit, weight in enumerate(weights):
        if weight >= 0:
            result |= 1 << bit
    return f"{result:016x}"


def _fingerprint(kind: str, response: dict, features: _PageFeatures | None = None,
                 text: str = "", final_url: str = "") -> dict:
    headers = response.get("headers") or {}
    normalised = _normalise(text)[:32768]
    security = {}
    for header in SECURITY_HEADERS:
        value = headers.get(header, "")
        if value:
            security[header] = _sha(value) if header == "content-security-policy" else value[:200]
    fingerprint = {
        "version": 1,
        "kind": kind,
        "status_code": response.get("status"),
        "content_type": (headers.get("content-type") or "").split(";")[0].strip().lower(),
        "body_sha256": hashlib.sha256(response.get("body") or b"").hexdigest(),
        "truncated": bool(response.get("truncated")),
        "final_url": final_url[:2048],
        "headers": {**security, "server": (headers.get("server") or "")[:80]},
        "text": {"len": len(normalised), "simhash": _simhash64(normalised), "sha256": _sha(normalised) if normalised else ""},
        "html": None,
    }
    if headers.get("location"):
        fingerprint["redirect"] = {"location": headers["location"][:2048]}
    if features is None:
        return fingerprint
    meta = {key: _normalise(features.meta[key])[:300] for key in META_KEYS if features.meta.get(key)}
    if features.canonical:
        meta.setdefault("canonical", features.canonical[:300])
    tags = features.tags[:300]
    fingerprint["html"] = {
        "title": _normalise(" ".join(features.title))[:300],
        "headings": [[tag, _normalise(value)[:160]] for tag, value in features.headings[:8]],
        "meta": meta,
        "meta_sha": _sha("|".join(f"{key}={meta[key]}" for key in sorted(meta))),
        "dom_tags": tags,
        "skeleton_sha": _sha(",".join(tags)),
        "elements": len(features.tags),
        "script_hosts": _hosts(features.scripts),
        "link_hosts": _hosts(features.links),
        "img_hosts": _hosts(features.images),
        "form_hosts": sorted(features.form_hosts),
        "scripts": len(features.scripts),
        "inline_scripts": features.inline_count,
        "nonce": features.nonce,
        "sri_sha": _sha("|".join(sorted(features.integrity))) if features.integrity else "",
        "inline_sha": _sha("\n".join(features.inline_scripts)) if features.inline_scripts else "",
    }
    return fingerprint


def _content_kind(content_type: str) -> str:
    value = (content_type or "").lower()
    if "text/html" in value or "application/xhtml+xml" in value:
        return "html"
    if value.startswith("text/") or any(item in value for item in ("application/json", "application/xml", "text/xml")):
        return "text"
    return "other"


def _decode_text(body: bytes, content_type: str) -> str:
    charset = re.search(r"charset\s*=\s*['\"]?([a-zA-Z0-9_-]+)", content_type or "", re.I)
    try:
        return body.decode(charset.group(1) if charset else "utf-8", errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def _empty_endpoint(ip: str, domain: str, path: str) -> dict:
    return {"ip": ip, "checked_at": _now(),
            "tls": {"status": "unknown", "reason": "尚未完成验证", "reason_code": "not_checked",
                    "subject": None, "issuer": None, "not_before": None, "not_after": None,
                    "fingerprint": None, "san": []},
            "content": {"status": "unknown", "reason": "尚未获取页面", "reason_code": "not_checked",
                        "title": "", "text": "", "final_url": f"https://{domain}{path}",
                        "redirect_hosts": [], "script_hosts": [], "form_hosts": [], "link_hosts": [], "img_hosts": [],
                        "body_sha256": None, "status_code": None, "truncated": False, "kind": None, "fingerprint": None}}


def _extract_response_content(response: dict, domain: str, final_url: str,
                              allowed_redirects: set[str], checks=None) -> tuple[dict, list[str]]:
    """CPU-bound HTML/text parsing and fingerprinting, run off the event loop."""
    body = response["body"]
    content_type = response["headers"].get("content-type", "")
    kind = _content_kind(content_type)
    updates: dict = {"body_sha256": hashlib.sha256(body).hexdigest()}
    extra_redirects: list[str] = []
    if response["truncated"]:
        if kind == "html":
            features = _PageFeatures(final_url)
            features.feed(_decode_text(body, content_type))
            fingerprint = _fingerprint("html", response, features, text=" ".join(features.text), final_url=final_url)
        elif kind == "text":
            fingerprint = _fingerprint("text", response, text=_decode_text(body, content_type), final_url=final_url)
        else:
            fingerprint = _fingerprint("other", response, final_url=final_url)
        updates.update(kind=kind, fingerprint=fingerprint,
                       reason="页面超过采集大小限制，不能判断内容是否匹配", reason_code="body_limit")
        return updates, extra_redirects
    if response["status"] < 200 or response["status"] >= 300:
        updates.update(kind="other", fingerprint=_fingerprint("other", response, final_url=final_url),
                       reason=f"HTTP {response['status']}；可能是 WAF 或可用性故障", reason_code="http_status")
        return updates, extra_redirects
    if kind == "other":
        updates.update(kind="other", fingerprint=_fingerprint("other", response, final_url=final_url),
                       reason="响应不是 HTML 或文本，未进行内容特征判断", reason_code="not_html")
        return updates, extra_redirects
    decoded = _decode_text(body, content_type)
    if kind == "text":
        normalised = _normalise(decoded)[:32768]
        updates.update(status="pass", reason="文本响应采集完成", reason_code="fetched_text",
                       title="", text=normalised, kind="text",
                       fingerprint=_fingerprint("text", response, text=normalised, final_url=final_url))
        return updates, extra_redirects
    checks = checks or {}
    features = _PageFeatures(final_url, checks)
    features.feed(decoded)
    visible = _normalise(" ".join(features.text))[:32768]
    fingerprint = _fingerprint("html", response, features, text=visible, final_url=final_url)
    html = fingerprint["html"]
    html["element_found"] = features.element_found
    html["form_matches"] = bool(features.form_matches) and all(features.form_matches)
    html["canonical_matches"] = bool(features.canonical) and _same_origin_path(
        features.canonical, final_url, checks.get("canonical_path"))
    if checks.get("ignore"):
        fingerprint["ignore"] = checks["ignore"]
        fingerprint["comparison_text"] = _normalise(" ".join(features.comparison_text))[:32768]
    updates.update(status="pass", reason="HTTPS 页面采集完成", reason_code="fetched",
                   title=_normalise(" ".join(features.title))[:512], text=visible,
                   script_hosts=fingerprint["html"]["script_hosts"], form_hosts=fingerprint["html"]["form_hosts"],
                   link_hosts=fingerprint["html"]["link_hosts"], img_hosts=fingerprint["html"]["img_hosts"],
                   kind="html", fingerprint=fingerprint)
    extra_redirects = sorted(features.redirect_hosts)
    if features.redirect_hosts - {domain} - allowed_redirects:
        updates.update(status="fail", reason="页面含跳向未允许域名的 meta refresh", reason_code="unapproved_redirect")
    return updates, extra_redirects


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
                    content.update(kind="redirect", fingerprint=_fingerprint("redirect", response, final_url=content["final_url"]))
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
                updates, extra_redirects = await asyncio.to_thread(
                    _extract_response_content, response, domain, content["final_url"], allowed_redirects, target.get("page_checks"),
                )
                content.update(updates)
                content["redirect_hosts"].extend(extra_redirects)
                return result
    except ssl.SSLCertVerificationError as error:
        code = "hostname_mismatch" if error.verify_code in {62, 64} else "certificate_expired" if error.verify_code == 10 else "certificate_untrusted"
        result["tls"].update(status="fail", reason=f"TLS 证书验证失败：{error.verify_message}", reason_code=code)
        result["content"].update(reason="TLS 验证失败，未发送 HTTP 请求", reason_code="tls_failed")
    except Exception as error:
        if isinstance(error, OSError) and ":" in ip and _family_unavailable(error):
            result["skipped"] = True
            result["tls"].update(status="skipped", reason="本机没有可用的对应地址族出口，未执行 TLS/网页验证", reason_code="family_unavailable")
            result["content"].update(status="skipped", reason="本机没有可用的对应地址族出口，未执行 TLS/网页验证", reason_code="family_unavailable")
            return result
        if hasattr(error, "tls_evidence"):
            result["tls"] = error.tls_evidence
        reason = "探测超时" if isinstance(error, TimeoutError) else f"{type(error).__name__}: {error}"
        if result["tls"]["status"] != "pass":
            if isinstance(error, OSError):
                code = "timeout" if isinstance(error, TimeoutError) else "connection_error"
                result["tls"].update(status="fail", reason=reason, reason_code=code)
            else:
                result["tls"].update(reason=reason, reason_code="probe_error")
        result["content"].update(reason=reason, reason_code="timeout" if isinstance(error, TimeoutError) else "fetch_error")
    return result
