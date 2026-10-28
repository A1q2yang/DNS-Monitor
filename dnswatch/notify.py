"""SMTP alert delivery and three inline-CSS email templates."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from html import escape
import smtplib
import ssl

from .config import Settings
from .db import Database, after, now_utc

SEVERITY = {
    "high": {"label": "高危", "color": "#b3261e", "bg": "#fdecea", "text": "#7f1d1d"},
    "medium": {"label": "中危", "color": "#c2410c", "bg": "#fff4e8", "text": "#7c2d12"},
    "low": {"label": "低危", "color": "#b45309", "bg": "#fffbeb", "text": "#78350f"},
    "fault": {"label": "可用性故障", "color": "#1d4ed8", "bg": "#eff6ff", "text": "#1e3a8a"},
    "unknown": {"label": "未知", "color": "#6b7280", "bg": "#f3f4f6", "text": "#374151"},
    "normal": {"label": "正常", "color": "#15803d", "bg": "#ecfdf3", "text": "#14532d"},
}
RANK = {"low": 1, "medium": 2, "high": 3, "fault": 2, "unknown": 0, "normal": 0}
TEMPLATES = {
    "classic": {"name": "经典表格", "description": "白底信息表，适合邮件客户端兼容性优先。"},
    "card": {"name": "告警卡片", "description": "彩色卡片和醒目等级徽标，默认推荐。"},
    "compact": {"name": "紧凑摘要", "description": "单栏摘要，适合高频通知和手机阅读。"},
}
CATEGORY = {"suspected_pollution": "疑似 DNS 污染", "change": "解析变化", "availability": "可用性故障",
            "incomplete": "验证不完整", "normal": "正常"}


def _theme(severity: str) -> dict:
    return SEVERITY.get(severity, SEVERITY["unknown"])


def _time(value) -> str:
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return stamp.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return str(value or "—")


def _ips(payload: dict, limit: int = 20) -> list[str]:
    values = [str(item) for item in (payload.get("ips") or []) if item]
    return values[:limit]


def _subject(payload: dict) -> str:
    theme = _theme(payload.get("severity", "unknown"))
    return f"[DNS Monitor][{theme['label']}] {payload.get('domain', '未知域名')} 解析告警"


def _common(payload: dict, public_url: str) -> dict:
    severity = payload.get("severity", "unknown")
    theme = _theme(severity)
    reasons = [str(item) for item in payload.get("reasons") or []][:8]
    ips = _ips(payload)
    more = max(0, len(payload.get("ips") or []) - len(ips))
    return {
        "theme": theme,
        "domain": payload.get("domain", "—"),
        "resolver": payload.get("resolver", "—"),
        "category": CATEGORY.get(payload.get("category", ""), payload.get("category", "—")),
        "severity_label": theme["label"],
        "reasons": reasons,
        "ips": ips,
        "more": more,
        "first_seen": _time(payload.get("first_seen")),
        "last_seen": _time(payload.get("last_seen")),
        "occurrences": payload.get("occurrences", 1),
        "link": public_url.rstrip("/") + "/#alerts",
        "event": "escaped" if payload.get("event") == "escalated" else "opened",
    }


def render_email(template: str, payload: dict, public_url: str) -> tuple[str, str, str]:
    """Return (subject, plain text, HTML) for a notification payload."""
    data = _common(payload, public_url)
    subject = _subject(payload)
    theme = data["theme"]
    reason_text = "\n".join(f"- {reason}" for reason in data["reasons"]) or "- 无详细原因"
    ip_text = ", ".join(data["ips"]) or "无地址记录"
    text = (
        f"DNS Monitor {data['severity_label']}告警\n"
        f"域名: {data['domain']}\n解析服务器: {data['resolver']}\n类型: {data['category']}\n"
        f"首次: {data['first_seen']}\n最近: {data['last_seen']}\n复现: {data['occurrences']} 次\n"
        f"地址: {ip_text}" + (f"（另 {data['more']} 个）" if data["more"] else "") + "\n"
        f"原因:\n{reason_text}\n\n查看详情: {data['link']}\n"
    )
    if template == "compact":
        html = _compact(data, theme)
    elif template == "classic":
        html = _classic(data, theme)
    else:
        html = _card(data, theme)
    return subject, text, html


def _reason_list(data: dict, color: str) -> str:
    items = "".join(
        f'<li style="margin:0 0 6px;color:#334155;font-size:13px;line-height:1.7">{escape(reason)}</li>'
        for reason in data["reasons"]
    ) or '<li style="color:#64748b;font-size:13px">无详细原因</li>'
    return f'<ul style="margin:8px 0 0;padding-left:20px;border-left:3px solid {color}">{items}</ul>'


def _ip_line(data: dict) -> str:
    if not data["ips"]:
        return '<span style="color:#94a3b8;font-size:12px">无地址记录</span>'
    chips = "".join(
        f'<span style="display:inline-block;margin:2px 4px 2px 0;padding:3px 7px;border:1px solid #e2e8f0;'
        f'border-radius:4px;background:#ffffff;color:#334155;font-family:ui-monospace,Menlo,monospace;font-size:11px">{escape(ip)}</span>'
        for ip in data["ips"]
    )
    if data["more"]:
        chips += f'<span style="color:#64748b;font-size:11px">另 {data["more"]} 个</span>'
    return chips


def _button(data: dict) -> str:
    return (f'<a href="{escape(data["link"])}" style="display:inline-block;margin-top:18px;padding:10px 18px;'
            f'border-radius:7px;background:#ffffff;color:#1f6f5c;border:1px solid #1f6f5c;text-decoration:none;font-size:13px;font-weight:600">'
            f'打开管理页面</a>')


def _card(data: dict, theme: dict) -> str:
    return f"""<!doctype html><html lang="zh-CN"><body style="margin:0;padding:0;background:#ffffff;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','Microsoft YaHei',sans-serif">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#ffffff;padding:28px 12px"><tr><td align="center">
<table role="presentation" width="640" cellpadding="0" cellspacing="0" style="max-width:640px;width:100%;background:#ffffff;border-radius:12px;overflow:hidden;border:1px solid #dbe7e1;border-left:3px solid {theme['color']}">
<tr><td style="padding:26px 30px 20px"><div style="font-size:10px;letter-spacing:.16em;color:#7c9489;text-transform:uppercase">DNS Monitor Security Alert</div>
<h1 style="margin:8px 0 6px;font-size:22px;line-height:1.35;color:#122b2d">{escape(data['domain'])}</h1>
<div style="color:{theme['color']};font-size:12px;font-weight:700">{theme['label']} · {escape(data['category'])}</div></td></tr>
<tr><td style="padding:0 30px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-top:1px solid #edf2ef;font-size:13px;color:#334155">
<tr><td style="padding:12px 0;color:#7c9489;width:96px">解析服务器</td><td style="padding:12px 0">{escape(data['resolver'])}</td></tr>
<tr><td style="padding:12px 0;color:#7c9489;border-top:1px solid #f1f5f3">首次 / 最近</td><td style="padding:12px 0;border-top:1px solid #f1f5f3">{escape(data['first_seen'])}<br><span style="color:#64748b">{escape(data['last_seen'])}</span></td></tr>
<tr><td style="padding:12px 0;color:#7c9489;border-top:1px solid #f1f5f3">复现次数</td><td style="padding:12px 0;border-top:1px solid #f1f5f3">{escape(str(data['occurrences']))} 次</td></tr>
<tr><td style="padding:12px 0;color:#7c9489;border-top:1px solid #f1f5f3;vertical-align:top">解析地址</td><td style="padding:12px 0;border-top:1px solid #f1f5f3">{_ip_line(data)}</td></tr>
</table></td></tr>
<tr><td style="padding:18px 30px 6px"><div style="font-size:12px;font-weight:700;color:#122b2d">告警原因</div>{_reason_list(data, theme['color'])}</td></tr>
<tr><td style="padding:6px 30px 28px">{_button(data)}<div style="margin-top:12px;color:#94a3b8;font-size:10px">此邮件由 DNS Monitor 自动发送。确认或处置请登录管理页面。</div></td></tr>
</table></td></tr></table></body></html>"""


def _classic(data: dict, theme: dict) -> str:
    rows = [
        ("域名", data["domain"]), ("解析服务器", data["resolver"]), ("告警类型", data["category"]),
        ("等级", data["severity_label"]), ("首次发现", data["first_seen"]), ("最近出现", data["last_seen"]),
        ("复现次数", f"{data['occurrences']} 次"),
    ]
    row_html = "".join(
        f'<tr><td style="padding:9px 12px;border:1px solid #e5e7eb;background:#ffffff;color:#64748b;width:110px;font-size:12px">{escape(label)}</td>'
        f'<td style="padding:9px 12px;border:1px solid #e5e7eb;color:#1f2937;font-size:13px">{escape(str(value))}</td></tr>'
        for label, value in rows
    )
    return f"""<!doctype html><html lang="zh-CN"><body style="margin:0;background:#ffffff;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','Microsoft YaHei',sans-serif;padding:24px 12px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center">
<table role="presentation" width="620" cellpadding="0" cellspacing="0" style="max-width:620px;width:100%;background:#ffffff;border:1px solid #dfe7e3;border-radius:8px;overflow:hidden">
<tr><td style="padding:18px 22px;background:#ffffff;color:#122b2d;border-bottom:2px solid {theme['color']}"><div style="font-size:18px;font-weight:700">DNS Monitor · 安全告警</div><div style="margin-top:4px;font-size:11px;color:{theme['color']}">等级：{theme['label']} · {escape(data['category'])}</div></td></tr>
<tr><td style="padding:20px 22px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse">{row_html}
<tr><td style="padding:9px 12px;border:1px solid #e5e7eb;background:#ffffff;color:#64748b;font-size:12px;vertical-align:top">解析地址</td><td style="padding:9px 12px;border:1px solid #e5e7eb">{_ip_line(data)}</td></tr></table>
<div style="margin-top:18px;font-size:12px;font-weight:700;color:#122b2d">告警原因</div>{_reason_list(data, theme['color'])}
<div style="margin-top:20px">{_button(data)}</div></td></tr>
<tr><td style="padding:12px 22px;border-top:1px solid #edf2ef;color:#94a3b8;font-size:10px">DNS Monitor 自动告警邮件，请勿直接回复。</td></tr>
</table></td></tr></table></body></html>"""


def _compact(data: dict, theme: dict) -> str:
    reasons = "".join(f'<div style="margin:3px 0;color:#475569;font-size:12px">• {escape(reason)}</div>' for reason in data["reasons"])
    return f"""<!doctype html><html lang="zh-CN"><body style="margin:0;background:#ffffff;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','Microsoft YaHei',sans-serif;padding:18px 10px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center">
<table role="presentation" width="580" cellpadding="0" cellspacing="0" style="max-width:580px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-left:5px solid {theme['color']};border-radius:6px">
<tr><td style="padding:18px 20px">
<div style="font-size:10px;letter-spacing:.12em;color:#94a3b8">DNS Monitor · {escape(data['severity_label'])}</div>
<div style="margin:5px 0 8px;font-size:17px;font-weight:700;color:#122b2d">{escape(data['domain'])}</div>
<div style="color:#64748b;font-size:12px">{escape(data['resolver'])} · {escape(data['category'])} · 复现 {escape(str(data['occurrences']))} 次</div>
<div style="margin-top:10px">{_ip_line(data)}</div>
<div style="margin-top:10px">{reasons or '<span style="color:#94a3b8;font-size:12px">无详细原因</span>'}</div>
<div style="margin-top:10px;color:#94a3b8;font-size:10px">首次 {escape(data['first_seen'])} · 最近 {escape(data['last_seen'])}</div>
<div style="margin-top:12px"><a href="{escape(data['link'])}" style="color:#1f6f5c;font-size:12px;font-weight:600;text-decoration:none">查看详情 →</a></div>
</td></tr></table></td></tr></table></body></html>"""


def _connect(config: dict, password: str):
    host, port = config["host"], int(config["port"])
    security = config.get("security", "starttls")
    if security == "ssl":
        server = smtplib.SMTP_SSL(host, port, timeout=10, context=ssl.create_default_context())
    else:
        server = smtplib.SMTP(host, port, timeout=10)
        server.ehlo()
        if security == "starttls":
            server.starttls(context=ssl.create_default_context())
            server.ehlo()
    if config.get("username"):
        server.login(config["username"], password)
    return server


def send_email(config: dict, password: str, subject: str, text: str, html: str):
    message = EmailMessage()
    message["From"] = config["sender"]
    message["To"] = ", ".join(config["recipients"])
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain="dnsmonitor.local")
    message.set_content(text)
    message.add_alternative(html, subtype="html")
    server = _connect(config, password)
    try:
        server.send_message(message)
    finally:
        try:
            server.quit()
        except smtplib.SMTPException:
            pass


def test_payload(severity: str = "high") -> dict:
    now = now_utc()
    return {"alert_id": 0, "domain": "login.example.com", "resolver": "企业 DNS", "severity": severity,
            "category": "suspected_pollution", "reasons": ["测试邮件：解析结果与官方地址段不一致",
                                                          "测试邮件：TLS 身份校验异常"],
            "ips": ["203.0.113.10", "2001:db8::10"], "first_seen": now, "last_seen": now,
            "occurrences": 2, "observation_id": 0, "event": "opened"}


def send_test(db: Database, settings: Settings, severity: str = "high"):
    config = db.smtp_settings()
    if not config["host"] or not config["sender"] or not config["recipients"]:
        raise ValueError("请先填写 SMTP 主机、发件人和收件人")
    subject, text, html = render_email(config["template"], test_payload(severity), settings.public_url)
    send_email(config, settings.smtp_password, subject, text, html)
    return {"ok": True, "recipients": config["recipients"], "template": config["template"]}


async def send_pending(db: Database, settings: Settings, limit: int = 10):
    config = db.smtp_settings()
    if not config["enabled"] or not config["host"]:
        return 0
    minimum = RANK.get(config.get("min_severity", "low"), 1)
    sent = 0
    for item in db.pending_notifications(limit):
        if RANK.get(item["severity"], 0) < minimum:
            db.mark_notification(item["id"], "skipped", "低于邮件通知等级")
            continue
        if item["created_at"] < after(-86400):
            db.mark_notification(item["id"], "skipped", "通知已超过 24 小时")
            continue
        payload = {**item["payload"], "event": item["event"]}
        subject, text, html = render_email(config["template"], payload, settings.public_url)
        try:
            await asyncio.to_thread(send_email, config, settings.smtp_password, subject, text, html)
        except Exception as error:
            db.mark_notification(item["id"], "failed", f"{type(error).__name__}: {error}")
        else:
            db.mark_notification(item["id"], "sent")
            sent += 1
    return sent
