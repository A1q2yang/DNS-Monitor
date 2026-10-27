"""Real loopback DNS and TLS exchanges; these tests never contact the Internet."""

import asyncio
import socket
import ssl
import subprocess
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, patch

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import pytest

from dnswatch import probes


def _answer(query, *, truncated=False, alias=False):
    answer = dns.message.make_response(query)
    if truncated:
        answer.flags |= dns.flags.TC
        return answer
    name = query.question[0].name.to_text()
    if alias and name == "alias.test.":
        answer.answer.append(dns.rrset.from_text(name, 15, "IN", "CNAME", "edge.test."))
    elif query.question[0].rdtype == 1:
        answer.answer.append(dns.rrset.from_text(name, 60, "IN", "A", "93.184.216.34"))
    elif query.question[0].rdtype == 28:
        answer.answer.append(dns.rrset.from_text(name, 90, "IN", "AAAA", "2606:4700:4700::1111"))
    return answer


class _DNSDatagram(asyncio.DatagramProtocol):
    def __init__(self, events, truncated, alias):
        self.events, self.truncated, self.alias = events, truncated, alias

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        query = dns.message.from_wire(data)
        self.events.append(("udp", query.question[0].name.to_text(), query.question[0].rdtype))
        self.transport.sendto(_answer(query, truncated=self.truncated, alias=self.alias).to_wire(), address)


@asynccontextmanager
async def _dns_server(*, truncated=False, alias=False):
    events = []

    async def tcp(reader, writer):
        try:
            size = int.from_bytes(await reader.readexactly(2), "big")
            query = dns.message.from_wire(await reader.readexactly(size))
            events.append(("tcp", query.question[0].name.to_text(), query.question[0].rdtype))
            wire = _answer(query, alias=alias).to_wire()
            writer.write(len(wire).to_bytes(2, "big") + wire)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(tcp, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: _DNSDatagram(events, truncated, alias), local_addr=("127.0.0.1", port),
        )
    except BaseException:
        server.close()
        await server.wait_closed()
        raise
    try:
        yield port, events
    finally:
        transport.close()
        server.close()
        await server.wait_closed()
        await asyncio.sleep(0)


def test_real_udp_dual_stack_and_cname_continuation():
    async def scenario():
        async with _dns_server(alias=True) as (port, events):
            with patch.object(socket, "getaddrinfo", side_effect=AssertionError("system DNS must not be used")):
                result = await probes.query_dns("alias.test", {"address": "127.0.0.1", "port": port}, timeout=1)
        assert result["status"] == "ok"
        assert result["ips"] == ["2606:4700:4700::1111", "93.184.216.34"]
        assert len(result["queries"]) == 4
        assert {event[1] for event in events} == {"alias.test.", "edge.test."}
        assert all(item["wire_base64"] for item in result["queries"])
        assert {item["type"] for item in result["records"]} == {"A", "AAAA", "CNAME"}
    asyncio.run(scenario())


def test_real_udp_truncation_retries_over_real_tcp():
    async def scenario():
        async with _dns_server(truncated=True) as (port, events):
            result = await probes.query_dns("probe.test", {"address": "127.0.0.1", "port": port}, timeout=1)
        assert result["status"] == "ok"
        assert result["ips"] == ["2606:4700:4700::1111", "93.184.216.34"]
        assert len(result["queries"]) == 4
        assert [event[0] for event in events].count("udp") == 2
        assert [event[0] for event in events].count("tcp") == 2
        assert [item["transport"] for item in result["queries"]].count("tcp") == 2
        assert sum(bool(item["error"]) for item in result["queries"]) == 2
    asyncio.run(scenario())


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    directory = tmp_path_factory.mktemp("probe-tls")
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-keyout", str(key), "-out", str(cert), "-subj", "/CN=probe.test",
        "-addext", "subjectAltName=DNS:probe.test",
        "-addext", "basicConstraints=critical,CA:FALSE",
        "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
        "-addext", "extendedKeyUsage=serverAuth",
    ], check=True, capture_output=True)
    return cert, key


@asynccontextmanager
async def _tls_server(certificate, *, body=None, chunked=False, doh=False, raw_response=None):
    cert, key = certificate
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    state = {"sni": [], "requests": []}
    context.set_servername_callback(lambda sock, hostname, ctx: state["sni"].append(hostname))

    async def handle(reader, writer):
        try:
            headers = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2)
            state["requests"].append(headers.decode("ascii"))
            if doh:
                length = next(int(line.split(b":", 1)[1]) for line in headers.split(b"\r\n")
                              if line.lower().startswith(b"content-length:"))
                query = dns.message.from_wire(await reader.readexactly(length))
                payload = _answer(query).to_wire()
                response = (b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                            + f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload)
            elif raw_response is not None:
                response = raw_response
            elif chunked:
                payload = body or b"<html><title>Chunked Portal</title><p>Healthy</p></html>"
                response = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n"
                            + f"{len(payload):x}\r\n".encode("ascii") + payload + b"\r\n0\r\n\r\n")
            else:
                payload = body or b"<html><title>Local Portal</title><p>Healthy application</p></html>"
                response = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                            + f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload)
            writer.write(response)
            await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=context, ssl_handshake_timeout=2)
    try:
        yield server.sockets[0].getsockname()[1], state
    finally:
        server.close()
        await server.wait_closed()
        await asyncio.sleep(0)


@asynccontextmanager
async def _local_endpoint(certificate, **server_options):
    original_context, original_connect = ssl.create_default_context, probes._connect_tls
    async with _tls_server(certificate, **server_options) as (port, state):
        async def connect(ip, hostname, requested_port=443):
            assert requested_port == 443
            return await original_connect(ip, hostname, port)

        with patch.object(probes, "destination_allowed", side_effect=lambda ip, private: ip == "127.0.0.1"), \
             patch.object(probes, "_connect_tls", side_effect=connect), \
             patch.object(probes.ssl, "create_default_context", side_effect=lambda: original_context(cafile=str(certificate[0]))), \
             patch.object(socket, "getaddrinfo", side_effect=AssertionError("system DNS must not be used")):
            yield state


def test_real_tls_verifies_certificate_and_uses_original_sni_and_host(certificate):
    async def scenario():
        async with _local_endpoint(certificate) as state:
            loop = asyncio.get_running_loop()
            with patch.object(loop, "sock_connect", new=AsyncMock(wraps=loop.sock_connect)) as connect:
                result = await probes.inspect_endpoint("probe.test", "127.0.0.1", {"https_path": "/health?check=1"}, timeout=2)
            assert connect.await_count == 1
            assert connect.call_args.args[1][0] == "127.0.0.1"
        assert result["tls"]["status"] == "pass"
        assert result["tls"]["san"] == ["probe.test"]
        assert len(result["tls"]["fingerprint"]) == 64
        assert result["content"]["status"] == "pass"
        assert result["content"]["title"] == "Local Portal"
        assert state["sni"] == ["probe.test"]
        assert len(state["requests"]) == 1
        assert "Host: probe.test\r\n" in state["requests"][0]
        assert state["requests"][0].startswith("GET /health?check=1 HTTP/1.1\r\n")
    asyncio.run(scenario())


def test_real_tls_wrong_hostname_fails_before_any_http_request(certificate):
    async def scenario():
        async with _local_endpoint(certificate) as state:
            result = await probes.inspect_endpoint("wrong.test", "127.0.0.1", {}, timeout=2)
        assert result["tls"]["status"] == "fail"
        assert result["tls"]["reason_code"] == "hostname_mismatch"
        assert result["content"]["status"] == "unknown"
        assert state["sni"] == ["wrong.test"]
        assert state["requests"] == []
    asyncio.run(scenario())


def test_real_doh_posts_dns_wire_to_fixed_bootstrap_ip(certificate):
    async def scenario():
        original_context = ssl.create_default_context
        async with _tls_server(certificate, doh=True) as (port, state):
            with patch.object(probes.ssl, "create_default_context", side_effect=lambda: original_context(cafile=str(certificate[0]))), \
                 patch.object(socket, "getaddrinfo", side_effect=AssertionError("system DNS must not be used")):
                result = await probes.query_dns("probe.test", {
                    "address": "127.0.0.1", "transport": "doh",
                    "doh_url": f"https://probe.test:{port}/dns-query",
                }, timeout=2)
        assert result["status"] == "ok"
        assert result["ips"] == ["2606:4700:4700::1111", "93.184.216.34"]
        assert state["sni"] == ["probe.test", "probe.test"]
        assert len(state["requests"]) == 2
        assert all(request.startswith("POST /dns-query HTTP/1.1\r\n") for request in state["requests"])
        assert all(f"Host: probe.test:{port}\r\n" in request for request in state["requests"])
    asyncio.run(scenario())


def test_real_chunked_https_body_is_decoded_and_size_limited(certificate):
    async def scenario():
        async with _local_endpoint(certificate, chunked=True):
            result = await probes.inspect_endpoint("probe.test", "127.0.0.1", {}, timeout=2)
        assert result["tls"]["status"] == "pass"
        assert result["content"]["title"] == "Chunked Portal"
        async with _local_endpoint(certificate, chunked=True, body=b"x" * 4096):
            result = await probes.inspect_endpoint("probe.test", "127.0.0.1", {}, timeout=2, max_bytes=128)
        assert result["tls"]["status"] == "pass"
        assert result["content"]["status"] == "unknown"
        assert result["content"]["truncated"]
    asyncio.run(scenario())


def test_real_oversized_http_headers_fail_closed(certificate):
    async def scenario():
        response = b"HTTP/1.1 200 OK\r\nX-Padding: " + b"x" * 40000 + b"\r\nContent-Length: 0\r\n\r\n"
        async with _local_endpoint(certificate, raw_response=response):
            result = await probes.inspect_endpoint("probe.test", "127.0.0.1", {}, timeout=2)
        assert result["tls"]["status"] == "pass"
        assert result["content"]["status"] == "unknown"
        assert result["content"]["reason_code"] == "fetch_error"
    asyncio.run(scenario())
