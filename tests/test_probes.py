"""No Internet is used: protocol and destination guarantees use synthetic replies."""

import asyncio
import base64
import socket
import ssl
from unittest.mock import AsyncMock, MagicMock, patch

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import pytest

from dnswatch import probes


def run(coroutine):
    return asyncio.run(coroutine)


def reader_for(data: bytes):
    reader = asyncio.StreamReader(limit=32768)
    reader.feed_data(data)
    reader.feed_eof()
    return reader


def response_for(query, address="93.184.216.34"):
    answer = dns.message.make_response(query)
    kind = query.question[0].rdtype
    if kind == 1:
        answer.answer.append(dns.rrset.from_text("example.com.", 120, "IN", "A", address))
    return answer


def tls_evidence():
    return {"status": "pass", "reason": "verified", "fingerprint": "a" * 64}


def page_response(body=b"<html><title>Example</title><p>Welcome</p></html>", **overrides):
    response = {"status": 200, "headers": {"content-type": "text/html; charset=utf-8"},
                "body": body, "truncated": False, "tls": tls_evidence()}
    response.update(overrides)
    return response


@pytest.mark.parametrize("address", ["127.0.0.1", "::1", "169.254.169.254", "100.100.100.200",
                                     "0.0.0.0", "224.0.0.1", "ff02::1", "::ffff:127.0.0.1",
                                     "::ffff:169.254.169.254", "2002:7f00:1::", "fd00:ec2::254",
                                     "fd20:ce::254", "64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1",
                                     "2606:4700:4700::1111%lo0", "not-an-ip"])
def test_local_control_addresses_stay_forbidden_even_when_private_is_enabled(address):
    assert not probes.destination_allowed(address, True)


@pytest.mark.parametrize("address", ["10.0.0.12", "172.31.1.2", "192.168.0.1", "fd00::123",
                                     "::ffff:10.0.0.1"])
def test_private_destinations_require_explicit_opt_in(address):
    assert not probes.destination_allowed(address)
    assert probes.destination_allowed(address, True)


def test_public_destination_and_unrelated_reserved_space():
    assert probes.destination_allowed("1.1.1.1")
    assert probes.destination_allowed("2606:4700:4700::1111")
    assert not probes.destination_allowed("192.0.2.1", True)


def test_dns_queries_both_families_and_retains_wire_without_system_lookup():
    async def udp(query, where, **kwargs):
        assert where == "10.0.0.53"
        assert kwargs["port"] == 5353
        return response_for(query)

    with patch.object(probes.dns.asyncquery, "udp", side_effect=udp) as mock, \
         patch.object(socket, "getaddrinfo", side_effect=AssertionError("unexpected system DNS")):
        result = run(probes.query_dns("example.com", {"id": 1, "address": "10.0.0.53", "port": 5353}))
    assert mock.call_count == 2
    assert result["status"] == "ok"
    assert result["ips"] == ["93.184.216.34"]
    assert {item["qtype"] for item in result["queries"]} == {"A", "AAAA"}
    for item in result["queries"]:
        assert dns.message.from_wire(base64.b64decode(item["wire_base64"])).rcode() == 0


def test_udp_truncation_falls_back_and_preserves_both_replies():
    async def udp(query, where, **kwargs):
        answer = dns.message.make_response(query)
        answer.flags |= dns.flags.TC
        return answer

    async def tcp(query, where, **kwargs):
        return response_for(query)

    with patch.object(probes.dns.asyncquery, "udp", side_effect=udp), \
         patch.object(probes.dns.asyncquery, "tcp", side_effect=tcp) as mock:
        result = run(probes.query_dns("example.com", {"address": "1.1.1.1"}))
    assert mock.call_count == 2
    assert result["status"] == "ok"
    assert len(result["queries"]) == 4
    assert [item["transport"] for item in result["queries"]] == ["udp", "tcp", "udp", "tcp"]


def test_partial_query_failure_is_not_reported_as_success():
    async def udp(query, where, **kwargs):
        if query.question[0].rdtype == 28:
            raise TimeoutError("IPv6 lookup timeout")
        return response_for(query)

    with patch.object(probes.dns.asyncquery, "udp", side_effect=udp):
        result = run(probes.query_dns("example.com", {"address": "1.1.1.1"}))
    assert result["status"] == "error"
    assert result["ips"] == ["93.184.216.34"]
    assert "AAAA" in result["error"]
    assert result["queries"][1]["wire_base64"] is None


def test_nxdomain_does_not_turn_into_empty_success():
    async def udp(query, where, **kwargs):
        answer = dns.message.make_response(query)
        answer.set_rcode(dns.rcode.NXDOMAIN)
        return answer

    with patch.object(probes.dns.asyncquery, "udp", side_effect=udp):
        result = run(probes.query_dns("example.com", {"address": "1.1.1.1"}))
    assert result["status"] == "nxdomain"
    assert result["ips"] == []


def test_cname_chain_is_followed_but_unrelated_answer_addresses_are_not_probed():
    async def udp(query, where, **kwargs):
        answer = dns.message.make_response(query)
        if query.question[0].name.to_text() == "example.com.":
            answer.answer.append(dns.rrset.from_text("example.com.", 10, "IN", "CNAME", "edge.example.net."))
            answer.answer.append(dns.rrset.from_text("unrelated.example.", 10, "IN", "A", "10.0.0.1"))
        elif query.question[0].rdtype == 1:
            answer.answer.append(dns.rrset.from_text("edge.example.net.", 10, "IN", "A", "93.184.216.34"))
        return answer

    with patch.object(probes.dns.asyncquery, "udp", side_effect=udp):
        result = run(probes.query_dns("example.com", {"address": "1.1.1.1"}))
    assert result["status"] == "ok"
    assert result["ips"] == ["93.184.216.34"]
    assert len(result["queries"]) == 4
    assert any(item["value"] == "10.0.0.1" for item in result["records"])


def test_doh_uses_bootstrap_ip_and_checks_dns_response_question():
    async def exchange(ip, hostname, path, **kwargs):
        assert ip == "1.1.1.1"
        assert hostname == "cloudflare-dns.com"
        query = dns.message.from_wire(kwargs["request_body"])
        return {"status": 200, "headers": {"content-type": "application/dns-message"},
                "body": response_for(query).to_wire(), "truncated": False}

    with patch.object(probes, "_http_exchange", side_effect=exchange), \
         patch.object(socket, "getaddrinfo", side_effect=AssertionError("unexpected system DNS")):
        result = run(probes.query_dns("example.com", {"address": "1.1.1.1", "transport": "doh",
                                                       "doh_url": "https://cloudflare-dns.com/dns-query"}))
    assert result["status"] == "ok"
    assert result["ips"] == ["93.184.216.34"]


def test_doh_refuses_mismatched_wire_answer():
    wrong = dns.message.make_response(dns.message.make_query("attacker.example", "A"))
    with patch.object(probes, "_http_exchange", new=AsyncMock(return_value={
        "status": 200, "headers": {"content-type": "application/dns-message"},
        "body": wrong.to_wire(), "truncated": False,
    })):
        result = run(probes.query_dns("example.com", {"address": "1.1.1.1", "transport": "doh",
                                                       "doh_url": "https://dns.example/dns-query"}))
    assert result["status"] == "error"
    assert "does not match" in result["error"]


def test_tls_socket_pins_numeric_ip_and_preserves_sni():
    raw = MagicMock()
    context = MagicMock()
    loop = MagicMock()
    loop.sock_connect = AsyncMock()
    connection = AsyncMock(return_value=("reader", "writer"))
    event_loop = asyncio.new_event_loop()
    with patch.object(probes.socket, "socket", return_value=raw) as make_socket, \
         patch.object(probes.ssl, "create_default_context", return_value=context), \
         patch.object(probes.asyncio, "get_running_loop", return_value=loop), \
         patch.object(probes.asyncio, "open_connection", new=connection):
        async def invoke():
            return await probes._connect_tls("93.184.216.34", "example.com")
        # Create the real event loop before patching socket.socket (the loop uses a socketpair).
        try:
            result = event_loop.run_until_complete(invoke())
        finally:
            event_loop.close()
    assert result == ("reader", "writer")
    make_socket.assert_called_with(socket.AF_INET, socket.SOCK_STREAM)
    loop.sock_connect.assert_awaited_once_with(raw, ("93.184.216.34", 443))
    assert connection.call_args.kwargs["server_hostname"] == "example.com"
    assert connection.call_args.kwargs["sock"] is raw
    assert connection.call_args.kwargs["ssl"] is context
    context.set_alpn_protocols.assert_called_once_with(["http/1.1"])


def test_http_request_uses_original_host_and_no_credentials():
    async def invoke():
        reader = reader_for(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
        writer = MagicMock()
        writer.drain = AsyncMock()
        writer.wait_closed = AsyncMock()
        with patch.object(probes, "_connect_tls", new=AsyncMock(return_value=(reader, writer))) as connect, \
             patch.object(probes, "_cert_details", return_value=tls_evidence()):
            response = await probes._http_exchange("93.184.216.34", "example.com", "/health?q=yes")
        connect.assert_awaited_once_with("93.184.216.34", "example.com", 443)
        request = writer.write.call_args.args[0]
        assert b"Host: example.com\r\n" in request
        assert b"GET /health?q=yes HTTP/1.1\r\n" in request
        assert b"Cookie:" not in request and b"Authorization:" not in request
        return response
    assert run(invoke())["body"] == b"hello"


def test_certificate_failure_never_sends_http():
    error = ssl.SSLCertVerificationError(1, "hostname mismatch")
    error.verify_code, error.verify_message = 62, "hostname mismatch"
    with patch.object(probes, "_connect_tls", new=AsyncMock(side_effect=error)) as connect:
        result = run(probes.inspect_endpoint("example.com", "93.184.216.34", {}))
    assert connect.await_count == 1
    assert result["tls"]["status"] == "fail"
    assert result["tls"]["reason_code"] == "hostname_mismatch"
    assert result["content"]["status"] == "unknown"
    assert result["content"]["status_code"] is None


def test_blocked_destination_never_opens_socket():
    with patch.object(probes, "_connect_tls", new=AsyncMock()) as connect:
        result = run(probes.inspect_endpoint("example.com", "169.254.169.254", {"allow_private": True}))
    connect.assert_not_awaited()
    assert result["blocked"]
    assert result["tls"]["status"] == "unknown"


def test_cross_host_redirect_is_recorded_without_fetching_it():
    response = page_response(status=302, headers={"location": "https://evil.example/login"})
    with patch.object(probes, "_http_exchange", new=AsyncMock(return_value=response)) as exchange:
        result = run(probes.inspect_endpoint("example.com", "93.184.216.34", {}))
    assert exchange.await_count == 1
    assert result["content"]["status"] == "fail"
    assert result["content"]["redirect_hosts"] == ["evil.example"]


def test_allowlisted_redirect_still_is_not_followed_and_is_not_a_content_pass():
    response = page_response(status=302, headers={"location": "https://www.example.com/"})
    with patch.object(probes, "_http_exchange", new=AsyncMock(return_value=response)) as exchange:
        result = run(probes.inspect_endpoint("example.com", "93.184.216.34",
                                             {"allowed_redirect_hosts": ["www.example.com"]}))
    assert exchange.await_count == 1
    assert result["content"]["status"] == "unknown"
    assert result["content"]["reason_code"] == "allowed_redirect"


def test_same_host_redirects_preserve_ip_and_sni_and_have_a_limit():
    response = page_response(status=302, headers={"location": "/again"})
    with patch.object(probes, "_http_exchange", new=AsyncMock(return_value=response)) as exchange:
        result = run(probes.inspect_endpoint("example.com", "93.184.216.34", {}))
    assert exchange.await_count == 4
    assert all(call.args[:2] == ("93.184.216.34", "example.com") for call in exchange.call_args_list)
    assert result["content"]["status"] == "unknown"
    assert result["content"]["reason_code"] == "redirect_limit"


def test_page_features_normalize_whitespace_and_do_not_include_script_text():
    body = b'''<html><title>  Example\n Portal </title><body><p> Hello   World </p>
    <script src="https://cdn.example/app.js">window.location='evil';</script>
    <style>.hidden { color:red }</style><form action="https://auth.example/login"></form></body></html>'''
    with patch.object(probes, "_http_exchange", new=AsyncMock(return_value=page_response(body))):
        result = run(probes.inspect_endpoint("example.com", "93.184.216.34", {}))
    assert result["content"]["status"] == "pass"
    assert result["content"]["title"] == "Example Portal"
    assert "Hello World" in result["content"]["text"]
    assert "window.location" not in result["content"]["text"]
    assert result["content"]["script_hosts"] == ["cdn.example"]
    assert result["content"]["form_hosts"] == ["auth.example"]


def test_meta_refresh_is_evidence_and_never_executed():
    body = b'<html><meta http-equiv="refresh" content="0;url=https://evil.example/login"><title>Hi</title></html>'
    with patch.object(probes, "_http_exchange", new=AsyncMock(return_value=page_response(body))) as exchange:
        result = run(probes.inspect_endpoint("example.com", "93.184.216.34", {}))
    assert exchange.await_count == 1
    assert result["content"]["status"] == "fail"
    assert result["content"]["redirect_hosts"] == ["evil.example"]


def test_oversized_page_is_unknown_not_feature_mismatch():
    with patch.object(probes, "_http_exchange", new=AsyncMock(return_value=page_response(truncated=True))):
        result = run(probes.inspect_endpoint("example.com", "93.184.216.34", {}))
    assert result["tls"]["status"] == "pass"
    assert result["content"]["status"] == "unknown"
    assert result["content"]["truncated"]


def test_bounded_chunked_and_content_length_reads():
    async def invoke():
        data = reader_for(b"a\r\n0123456789\r\n0\r\n\r\n")
        assert await probes._read_body(data, {"transfer-encoding": "chunked"}, 4) == (b"0123", True)
        data = reader_for(b"1234567890")
        assert await probes._read_body(data, {"content-length": "10"}, 4) == (b"1234", True)
        data = reader_for(b"1234567890")
        assert await probes._read_body(data, {}, 4) == (b"1234", True)
    run(invoke())


def test_unreachable_address_family_is_skipped_not_unknown():
    for code in (10051, 10022):
        error = OSError(code, "network is unreachable")
        with patch.object(probes, "_connect_tls", new=AsyncMock(side_effect=error)):
            result = run(probes.inspect_endpoint("example.com", "2603:1047:1:168::12", {}))
        assert result["skipped"] is True
        assert result["tls"]["status"] == "skipped"
        assert result["tls"]["reason_code"] == "family_unavailable"
        assert result["content"]["status"] == "skipped"


def test_dns_can_query_a_single_family():
    async def udp(query, where, **kwargs):
        return response_for(query)

    with patch.object(probes.dns.asyncquery, "udp", side_effect=udp) as mock:
        result = run(probes.query_dns("example.com", {"address": "1.1.1.1"}, families=("A",)))
    assert mock.call_count == 1
    assert {item["qtype"] for item in result["queries"]} == {"A"}
    assert result["status"] == "ok"


def test_compressed_body_is_decoded_with_size_limit():
    import gzip
    import zlib

    assert probes._decode_body(gzip.compress(b"hello world"), "gzip", 100) == (b"hello world", False)
    assert probes._decode_body(zlib.compress(b"hello"), "deflate", 100) == (b"hello", False)
    decoded, truncated = probes._decode_body(gzip.compress(b"x" * 4096), "gzip", 128)
    assert decoded == b"x" * 128 and truncated
    with pytest.raises(ValueError, match="Unsupported"):
        probes._decode_body(b"data", "br", 100)


def test_ambiguous_framing_is_rejected():
    async def invoke():
        with pytest.raises(ValueError, match="ambiguous"):
            await probes._read_body(reader_for(b""), {"transfer-encoding": "chunked", "content-length": "5"}, 100)
    run(invoke())


def test_html_fingerprint_collects_metadata_assets_and_structure():
    body = b'''<html><head><title>Example Portal</title>
      <meta name="description" content="Stable business portal">
      <meta property="og:title" content="Example Portal">
      <link rel="canonical" href="https://example.com/">
      <link rel="stylesheet" href="/app.css">
      <script src="https://cdn.example/app.js" integrity="sha384-abc" nonce="n1"></script>
      <script nonce="n2">window.x=1</script></head>
      <body><h1>Welcome</h1><img src="https://img.example/logo.png"><form action="https://auth.example/login"></form></body></html>'''
    with patch.object(probes, "_http_exchange", new=AsyncMock(return_value=page_response(body))):
        result = run(probes.inspect_endpoint("example.com", "93.184.216.34", {}))
    fingerprint = result["content"]["fingerprint"]
    html = fingerprint["html"]
    assert fingerprint["kind"] == "html"
    assert html["title"] == "Example Portal"
    assert html["meta"]["description"] == "Stable business portal"
    assert html["meta"]["canonical"] == "https://example.com/"
    assert html["script_hosts"] == ["cdn.example"]
    assert html["link_hosts"] == ["example.com"]
    assert html["img_hosts"] == ["img.example"]
    assert html["form_hosts"] == ["auth.example"]
    assert html["headings"] == [["h1", "Welcome"]]
    assert "html" in html["dom_tags"] and "body" in html["dom_tags"]
    assert html["elements"] >= 10
    assert html["sri_sha"] and html["inline_scripts"] == 1 and html["nonce"] == 2


def test_text_plain_response_gets_text_fingerprint():
    body = b"User-agent: *\nDisallow: /private\nAllow: /\n"
    response = page_response(body, headers={"content-type": "text/plain; charset=utf-8"})
    with patch.object(probes, "_http_exchange", new=AsyncMock(return_value=response)):
        result = run(probes.inspect_endpoint("example.com", "93.184.216.34", {}))
    content = result["content"]
    assert content["status"] == "pass"
    assert content["reason_code"] == "fetched_text"
    assert content["kind"] == "text"
    assert "User-agent" in content["text"]
    assert content["fingerprint"]["kind"] == "text"
    assert content["fingerprint"]["html"] is None


def test_redirect_response_has_redirect_fingerprint():
    response = page_response(status=302, headers={"location": "https://evil.example/login"})
    with patch.object(probes, "_http_exchange", new=AsyncMock(return_value=response)):
        result = run(probes.inspect_endpoint("example.com", "93.184.216.34", {}))
    assert result["content"]["status"] == "fail"
    assert result["content"]["kind"] == "redirect"
    assert result["content"]["fingerprint"]["kind"] == "redirect"
    assert result["content"]["fingerprint"]["redirect"]["location"] == "https://evil.example/login"


def test_inline_script_nonce_does_not_change_hash():
    first = page_response(b'<html><head><title>X</title><script nonce="a">var x=1;</script></head></html>')
    second = page_response(b'<html><head><title>X</title><script nonce="b">var x=1;</script></head></html>')
    with patch.object(probes, "_http_exchange", new=AsyncMock(return_value=first)):
        one = run(probes.inspect_endpoint("example.com", "93.184.216.34", {}))
    with patch.object(probes, "_http_exchange", new=AsyncMock(return_value=second)):
        two = run(probes.inspect_endpoint("example.com", "93.184.216.34", {}))
    assert one["content"]["fingerprint"]["html"]["inline_sha"] == two["content"]["fingerprint"]["html"]["inline_sha"]
    assert one["content"]["fingerprint"]["body_sha256"] != two["content"]["fingerprint"]["body_sha256"]


def test_http_timeout_keeps_successful_tls_evidence():
    async def exchange(*args, on_tls=None, **kwargs):
        on_tls(tls_evidence())
        await asyncio.sleep(0.1)
    with patch.object(probes, "_http_exchange", side_effect=exchange):
        result = run(probes.inspect_endpoint("example.com", "93.184.216.34", {}, timeout=0.01))
    assert result["tls"]["status"] == "pass"
    assert result["content"]["status"] == "unknown"
    assert result["content"]["reason_code"] == "timeout"


@pytest.mark.parametrize("path", ["//other.example/", "/ok\r\nInjected: yes", "https://other.example/", "/a b"])
def test_invalid_http_path_cannot_inject_headers(path):
    with patch.object(probes, "_http_exchange", new=AsyncMock()) as exchange:
        result = run(probes.inspect_endpoint("example.com", "93.184.216.34", {"https_path": path}))
    exchange.assert_not_awaited()
    assert result["content"]["status"] == "unknown"
