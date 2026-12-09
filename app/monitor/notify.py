"""告警通知：邮件 / 企业微信 / 钉钉 / 飞书 / 通用 Webhook。"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import smtplib
import time
from email.message import EmailMessage
from urllib.parse import quote, urlencode

import httpx

from ..db import jloads

LEVEL_CN = {"critical": "严重", "warning": "警告", "info": "提示", "recovery": "已恢复"}


def format_event(event, site_name: str, base_url: str) -> tuple[str, str]:
    level = LEVEL_CN.get(event.level, event.level)
    title = f"[WebSentry][{level}] {event.title}"
    lines = [
        f"**{event.title}**",
        f"> 级别：{level}",
        f"> 站点：{site_name}",
        f"> 类型：{event.type or '-'}",
        "",
        event.message or "",
        "",
        f"时间：{event.created_at.strftime('%Y-%m-%d %H:%M:%S') if event.created_at else '-'}",
        f"控制台：{base_url}/#/events",
    ]
    return title, "\n".join(lines)


def _post(url: str, payload: dict, headers: dict | None = None) -> tuple[bool, str]:
    try:
        r = httpx.post(url, json=payload, headers=headers, timeout=10)
        if 200 <= r.status_code < 300:
            text = r.text[:300]
            # 部分机器人 HTTP 200 但 body 里返回 errcode
            try:
                data = r.json()
                if isinstance(data, dict) and data.get("errcode") not in (None, 0):
                    return False, f"{data.get('errcode')}: {data.get('errmsg')}"
            except ValueError:
                pass
            return True, text
        return False, f"HTTP {r.status_code}: {r.text[:200]}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _send(channel, subject: str, body: str) -> tuple[bool, str]:
    cfg = jloads(channel.config, {})
    ctype = channel.type
    if ctype == "email":
        return _send_email(cfg, subject, body)
    if ctype == "wecom":
        payload = {"msgtype": "markdown", "markdown": {"content": body}}
        return _post(cfg.get("webhook", ""), payload)
    if ctype == "dingtalk":
        url = cfg.get("webhook", "")
        if cfg.get("secret"):
            ts = str(round(time.time() * 1000))
            sign = quote(base64.b64encode(hmac.new(
                cfg["secret"].encode(), f"{ts}\n{cfg['secret']}".encode(),
                hashlib.sha256).digest()).decode())
            url = url + ("&" if "?" in url else "?") + urlencode(
                {"timestamp": ts, "sign": sign})
        return _post(url, {"msgtype": "markdown",
                           "markdown": {"title": subject, "text": body}})
    if ctype == "feishu":
        payload = {"msg_type": "interactive", "card": {
            "header": {"title": {"tag": "plain_text", "content": subject}},
            "elements": [{"tag": "div", "text": {"tag": "lark_md", "content": body}}],
        }}
        if cfg.get("secret"):
            ts = str(int(time.time()))
            sign = base64.b64encode(hmac.new(
                f"{ts}\n{cfg['secret']}".encode(), b"", hashlib.sha256
            ).digest()).decode()
            payload["timestamp"] = ts
            payload["sign"] = sign
        return _post(cfg.get("webhook", ""), payload)
    if ctype == "generic":
        headers = {"Content-Type": "application/json"}
        headers.update(cfg.get("headers") or {})
        payload = {"title": subject, "content": body, "level": "alert",
                   "source": "websentry"}
        return _post(cfg.get("webhook", ""), payload, headers)
    return False, f"未知渠道类型：{ctype}"


def _send_email(cfg: dict, subject: str, body: str) -> tuple[bool, str]:
    try:
        host = cfg.get("smtp_host", "")
        port = int(cfg.get("smtp_port", 465))
        user = cfg.get("username", "")
        password = cfg.get("password", "")
        recipients = [x.strip() for x in str(cfg.get("recipients", "")).split(",") if x.strip()]
        if not host or not recipients:
            return False, "SMTP 主机或收件人未配置"
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = cfg.get("from") or user
        msg["To"] = ", ".join(recipients)
        msg.set_content(body)
        if port == 465:
            server = smtplib.SMTP_SSL(host, port, timeout=10)
        else:
            server = smtplib.SMTP(host, port, timeout=10)
            if cfg.get("use_tls", True):
                server.starttls()
        with server:
            if user:
                server.login(user, password)
            server.send_message(msg)
        return True, "sent"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def dispatch(s, event, site_name: str, base_url: str) -> dict:
    """按 min_level 过滤，向所有启用渠道推送。返回各渠道结果。"""
    from ..config import LEVEL_ORDER
    from ..db import Channel, utcnow
    subject, body = format_event(event, site_name, base_url)
    results = {}
    q = s.query(Channel).filter(Channel.enabled.is_(True))
    tid = getattr(event, "tenant_id", None)
    if tid is not None:
        q = q.filter(Channel.tenant_id == tid)
    channels = q.all()
    for ch in channels:
        if LEVEL_ORDER.get(event.level, 0) < LEVEL_ORDER.get(ch.min_level, 1):
            continue
        ok, info = _send(ch, subject, body)
        ch.last_error = "" if ok else info[:300]
        ch.last_sent_at = utcnow()
        results[ch.name] = {"ok": ok, "info": info[:200]}
    return results


def test_channel(channel) -> tuple[bool, str]:
    class _E:
        level = "warning"
        title = "通知渠道连通性测试"
        type = "test"
        message = "这是一条来自 WebSentry 的测试消息，收到说明配置正确。"
        created_at = None
    return _send(channel, "[WebSentry] 通知测试",
                 "**WebSentry 通知测试**\n\n" + _E.message + "\n\n若收到此消息，说明渠道配置正确。")
