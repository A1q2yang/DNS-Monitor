from dataclasses import replace
import re

import pytest

from dnswatch import notify, ranges
from conftest import add_resolver, add_target, dns_answer, endpoint


def result(severity):
    return {"severity": severity, "category": "suspected_pollution" if severity != "normal" else "normal",
            "reasons": [f"{severity} evidence"], "signals": {"dns": {"status": "fail" if severity != "normal" else "pass", "reference_count": 2}}}


def test_three_email_templates_escape_content_and_color_by_severity():
    payload = notify.test_payload("high")
    payload["domain"] = "<script>alert(1)</script>.example.com"
    for template in ("classic", "card", "compact"):
        subject, text, html = notify.render_email(template, payload, "http://127.0.0.1:8765")
        assert "高危" in subject
        assert payload["domain"] not in html
        assert "&lt;script&gt;" in html
        assert "#b3261e" in html
        assert "查看详情" in html or "打开管理页面" in html
        assert "203.0.113.10" in text and "203.0.113.10" in html


def test_unknown_template_falls_back_to_card():
    subject, text, html = notify.render_email("missing", notify.test_payload("medium"), "http://localhost")
    assert "中危" in subject and "#c2410c" in html


def test_email_templates_use_white_backgrounds_and_keep_severity_text_colors():
    for template in ("classic", "card", "compact"):
        for severity in ("high", "medium", "low", "fault"):
            _, _, html = notify.render_email(template, notify.test_payload(severity), "http://localhost")
            backgrounds = set(re.findall(r"background:\s*(#[0-9a-fA-F]{6})", html))
            assert backgrounds == {"#ffffff"}, (template, severity, backgrounds)
            assert notify.SEVERITY[severity]["color"] in html


def test_microsoft365_parser_accepts_and_validates_cidrs():
    cidrs = ranges.parse_microsoft365([{"ips": ["10.0.0.0/8", "2001:db8::/32", "not-a-cidr"]}])
    assert cidrs == ["10.0.0.0/8", "2001:db8::/32"]
    with pytest.raises(ValueError):
        ranges.parse_microsoft365([{"ips": ["bad"]}])


@pytest.mark.asyncio
async def test_ranges_refresh_and_load(db, settings, monkeypatch):
    def fake_fetch():
        return ["10.0.0.0/8", "2001:db8::/32"], "etag-1"
    monkeypatch.setattr(ranges, "fetch_microsoft365", fake_fetch)
    out = await ranges.refresh_ranges(db, settings)
    assert out["count"] == 2
    stored = db.official_ranges("microsoft365")
    assert stored["cidrs"] == ["10.0.0.0/8", "2001:db8::/32"]
    loaded = ranges.load_networks(db, "microsoft365")
    assert loaded["count"] == 2 and loaded["stale"] is False
    status = ranges.source_status(db, settings)[0]
    assert status["configured"] is True and status["count"] == 2


def test_smtp_settings_api_and_test_email(client, monkeypatch):
    payload = {"enabled": True, "host": "mail.intranet.local", "port": 25, "security": "starttls",
               "username": "dnswatch", "sender": "dnswatch@example.com",
               "recipients": ["noc@example.com"], "template": "classic", "min_severity": "medium"}
    saved = client.patch("/api/notifications/settings", json=payload)
    assert saved.status_code == 200
    data = saved.json()
    assert data["settings"]["template"] == "classic"
    assert "password" not in data["settings"]
    assert data["password_configured"] is False
    assert client.patch("/api/notifications/settings", json={**payload, "enabled": True, "host": ""}).status_code == 422

    sent = {}

    def fake_send(config, password, subject, text, html):
        sent.update({"config": config, "password": password, "subject": subject, "html": html})

    monkeypatch.setattr(notify, "send_email", fake_send)
    response = client.post("/api/notifications/test?severity=high")
    assert response.status_code == 200
    assert response.json()["recipients"] == ["noc@example.com"]
    assert sent["config"]["host"] == "mail.intranet.local"
    assert "高危" in sent["subject"]


@pytest.mark.asyncio
async def test_alert_open_and_escalation_enqueue_notifications(db, settings, monkeypatch):
    target, resolver = add_target(db), add_resolver(db)
    answer = dns_answer(resolver)
    db.save_observation(target, resolver, answer, [], [endpoint()], result("low"))
    db.save_observation(target, resolver, answer, [], [endpoint()], result("low"))
    pending = db.pending_notifications()
    assert len(pending) == 1 and pending[0]["event"] == "opened"
    db.save_observation(target, resolver, answer, [], [endpoint()], result("high"))
    pending = db.pending_notifications()
    assert {item["event"] for item in pending} == {"opened", "escalated"}

    db.update_smtp_settings({"enabled": True, "host": "mail.intranet.local", "port": 25,
                             "security": "starttls", "username": "", "sender": "dnswatch@example.com",
                             "recipients": ["noc@example.com"], "template": "card", "min_severity": "low"})
    delivered = []
    monkeypatch.setattr(notify, "send_email", lambda *args: delivered.append(args[2]))
    settings = replace(settings, smtp_password="")
    sent = await notify.send_pending(db, settings)
    assert sent == 2 and len(delivered) == 2
    assert db.pending_notifications() == []


@pytest.mark.asyncio
async def test_notification_min_severity_is_skipped(db, settings):
    target, resolver = add_target(db), add_resolver(db)
    answer = dns_answer(resolver)
    db.save_observation(target, resolver, answer, [], [endpoint()], result("low"))
    db.save_observation(target, resolver, answer, [], [endpoint()], result("low"))
    db.update_smtp_settings({"enabled": True, "host": "mail.intranet.local", "port": 25,
                             "security": "none", "username": "", "sender": "dnswatch@example.com",
                             "recipients": ["noc@example.com"], "template": "compact", "min_severity": "medium"})
    sent = await notify.send_pending(db, settings)
    assert sent == 0
    assert db.pending_notifications() == []


def test_ranges_refresh_api(client, monkeypatch):
    async def fake_refresh(db, settings, source):
        return {"source": source, "count": 3, "fetched_at": "2026-10-27T00:00:00+00:00"}
    monkeypatch.setattr("dnswatch.web.refresh_ranges", fake_refresh)
    response = client.post("/api/ranges/refresh")
    assert response.status_code == 200
    assert response.json()["count"] == 3
    listed = client.get("/api/ranges")
    assert listed.status_code == 200
    assert listed.json()["sources"][0]["source"] == "microsoft365"


def test_notification_history_and_template_preview(client, db):
    target, resolver = add_target(db), add_resolver(db)
    answer = dns_answer(resolver)
    db.save_observation(target, resolver, answer, [], [endpoint()], result("low"))
    db.save_observation(target, resolver, answer, [], [endpoint()], result("low"))
    items = client.get("/api/notifications").json()["items"]
    assert items and items[0]["event"] == "opened"
    assert items[0]["status"] == "pending"
    preview = client.get("/api/notifications/preview?template=card&severity=high")
    assert preview.status_code == 200
    assert "DNS Monitor" in preview.text and "#b3261e" in preview.text