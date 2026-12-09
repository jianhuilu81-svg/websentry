"""合规 Web 漏洞探测：被动指纹识别 + 已知漏洞库匹配 + 被动风险配置检查。

不发送攻击载荷、不做注入/爆破/目录遍历利用；仅读取已获取页面的响应头与 HTML。
"""
from __future__ import annotations

import re

from ..db import VulnRule
from .checks import Outcome
from .vulnlib import match_rules


def _clean_version(raw: str) -> str:
    return (raw or "").strip()[:80]


def passive_fingerprints(pc) -> list[dict]:
    """从响应头与 HTML 中被动提取组件指纹。"""
    fps: list[dict] = []
    h = {str(k).lower(): str(v) for k, v in (pc.headers or {}).items()}
    html = pc.html or ""

    server = h.get("server", "")
    m = re.search(r"(?i)\b(nginx|apache|iis|lighttpd|caddy)[/ ]?v?(\d[\d.]*)", server)
    if m:
        comp = {"iis": "iis"}.get(m.group(1).lower(), m.group(1).lower())
        fps.append({"component": comp, "version": _clean_version(m.group(2)),
                    "source": "Server"})

    powered = h.get("x-powered-by", "")
    m = re.search(r"(?i)\b(php|asp\.net|express|jsp|servlet)[/ ]?v?(\d[\d.]*)", powered)
    if m:
        fps.append({"component": m.group(1).lower().replace(" ", ""),
                    "version": _clean_version(m.group(2)), "source": "X-Powered-By"})

    gen = h.get("x-generator", "")
    m = re.search(r"(?i)\b(wordpress|drupal|joomla)[/ ]?v?(\d[\d.]*)", gen)
    if m:
        fps.append({"component": m.group(1).lower(),
                    "version": _clean_version(m.group(2)), "source": "X-Generator"})

    for match in re.finditer(
            r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)',
            html, re.I):
        content = match.group(1)
        m = re.search(r"(?i)(wordpress|drupal|joomla|typo3)[/ ]?v?(\d[\d.]*)", content)
        if m:
            fps.append({"component": m.group(1).lower(),
                        "version": _clean_version(m.group(2)), "source": "meta generator"})
            break

    m = re.search(r'(?i)(?:jquery[./-]|jquery\.)(\d+\.\d+(?:\.\d+)?)', html)
    if m:
        fps.append({"component": "jquery", "version": _clean_version(m.group(1)),
                    "source": "HTML script"})

    out: list[dict] = []
    seen = set()
    for fp in fps:
        key = (fp["component"], fp["version"])
        if key not in seen:
            seen.add(key)
            out.append(fp)
    return out[:20]


def passive_issues(site, cfg: dict, pc) -> list[dict]:
    """仅根据现有响应做被动风险判定，不发起额外探测。"""
    issues: list[dict] = []
    h = {str(k).lower(): str(v) for k, v in (pc.headers or {}).items()}
    html = pc.html or ""
    host = (pc.final_url or site.url or "").lower()

    acao = h.get("access-control-allow-origin", "").strip()
    if acao == "*":
        issues.append({
            "type": "cors_wildcard", "severity": "warning",
            "desc": "Access-Control-Allow-Origin 为通配符 *，任意站点可跨域读取响应",
        })

    if (pc.status_code or 0) >= 500:
        low = html[:6000].lower()
        for token in ("traceback (most recent call last)", "stack trace",
                      "at system.", "sqlstate", "fatal error", "org.apache.catalina"):
            if token in low:
                issues.append({
                    "type": "error_leak", "severity": "warning",
                    "desc": "错误页面疑似泄露堆栈或数据库错误细节，建议统一错误页",
                })
                break

    if re.search(r"(?i)<title>\s*index of\s*/", html):
        issues.append({
            "type": "directory_listing", "severity": "warning",
            "desc": "页面疑似开启目录列表，可能暴露站点文件结构",
        })

    if host.startswith("https://") and h.get("set-cookie"):
        cookies = h.get("set-cookie", "").lower()
        if "secure" not in cookies:
            issues.append({
                "type": "insecure_cookie", "severity": "warning",
                "desc": "HTTPS 页面下 Cookie 未标记 Secure",
            })

    return issues


def check_vuln(s, site, cfg: dict, pc) -> Outcome:
    """生成漏洞探测结果。s 为数据库会话，pc 为已抓取页面上下文。"""
    fps = passive_fingerprints(pc)
    hits = match_rules(s, fps) if fps else []
    issues = passive_issues(site, cfg, pc)
    all_items = hits + issues
    order = {"critical": 3, "warning": 2, "info": 1}
    level = "info"
    if all_items:
        level = max((i.get("severity", "info") for i in all_items),
                    key=lambda x: order.get(x, 0))
    critical = sum(1 for i in all_items if i.get("severity") == "critical")
    detail = {
        "fingerprints": fps,
        "vulnerabilities": hits,
        "passive_issues": issues,
        "rule_count": s.query(VulnRule).count(),
        "mode": "passive-only",
        "disclaimer": "仅做只读指纹与已知风险匹配，不含漏洞利用行为；结果需人工复核",
    }
    msg_parts = []
    if fps:
        msg_parts.append("识别到 " + ", ".join(
            f"{f['component']} {f['version']}" for f in fps[:4]))
    if hits:
        msg_parts.append(f"命中 {len(hits)} 条已知漏洞规则")
    if issues:
        msg_parts.append(f"发现 {len(issues)} 项被动风险")
    if not msg_parts:
        msg_parts.append("未识别到已知组件版本或被动风险")
    return Outcome(
        check_type="vuln", ok=not all_items, level=level,
        title="Web 漏洞探测正常" if not all_items else "Web 漏洞探测发现风险",
        message="；".join(msg_parts)[:500],
        event_type="vuln_found",
        detail=detail,
    )
