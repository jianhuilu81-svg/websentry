"""Web 漏洞规则库：内置基线 + 官方 OSV API 定时更新。

合规边界：
  - 本模块只保存「组件版本 × 已知受影响范围」的规则，不含任何漏洞利用代码；
  - 探测端只读取响应头、HTML meta 与脚本路径做被动指纹识别；
  - 不发送攻击载荷，不做注入、爆破、目录遍历利用。
"""
from __future__ import annotations

import logging
import re
from datetime import timedelta

import httpx

from ..db import VulnRule, get_db, get_settings, jdumps, jloads, set_setting, utcnow

log = logging.getLogger("websentry.vulnlib")

OSV_QUERY_URL = "https://api.osv.dev/v1/query"

# OSV 查询必须带 ecosystem；按组件类型选择官方源
OSV_ECOSYSTEMS: dict[str, list[str]] = {
    "nginx": ["Debian", "Alpine"],
    "apache": ["Debian", "Alpine"],
    "php": ["Debian"],
    "openssh": ["Debian", "Alpine"],
    "openssl": ["Debian", "Alpine"],
    "tomcat": ["Debian", "Maven"],
    "jquery": ["npm", "Debian"],
    "wordpress": ["Debian"],
    "django": ["PyPI"],
    "spring-framework": ["Maven"],
}
DEFAULT_ECOSYSTEMS = ["Debian", "npm", "PyPI", "Maven", "Alpine"]

# 内置规则提供开箱即用的基线；联网更新后会持续补充官方数据。
BUILTIN_RULES: list[dict] = [
    {
        "component": "nginx", "cve": "BUILTIN-NGINX-OLD",
        "severity": "warning", "title": "检测到较旧的 Nginx 版本",
        "description": "旧版本可能存在已知安全缺陷，建议升级至发行版支持的最新稳定版本。",
        "reference": "https://nginx.org/en/security_advisories.html",
        "affected": [{"events": [{"introduced": "0"}, {"fixed": "1.24.0"}]}],
    },
    {
        "component": "apache", "cve": "BUILTIN-APACHE-OLD",
        "severity": "warning", "title": "检测到较旧的 Apache HTTP Server 版本",
        "description": "旧版本可能存在已知安全缺陷，建议升级至 2.4 最新稳定版。",
        "reference": "https://httpd.apache.org/security/vulnerabilities_24.html",
        "affected": [{"events": [{"introduced": "0"}, {"fixed": "2.4.58"}]}],
    },
    {
        "component": "php", "cve": "BUILTIN-PHP-OLD",
        "severity": "warning", "title": "检测到已停止维护的 PHP 版本",
        "description": "PHP 7.x 系列已停止安全支持，建议升级到受支持版本。",
        "reference": "https://www.php.net/supported-versions.php",
        "affected": [{"events": [{"introduced": "0"}, {"fixed": "8.1.0"}]}],
    },
    {
        "component": "jquery", "cve": "BUILTIN-JQUERY-OLD",
        "severity": "info", "title": "检测到较旧的 jQuery 版本",
        "description": "旧版 jQuery 存在若干已公开的前端风险，建议升级。",
        "reference": "https://github.com/jquery/jquery/security/advisories",
        "affected": [{"events": [{"introduced": "0"}, {"fixed": "3.5.0"}]}],
    },
    {
        "component": "tomcat", "cve": "BUILTIN-TOMCAT-OLD",
        "severity": "warning", "title": "检测到较旧的 Tomcat 版本",
        "description": "旧版 Tomcat 可能存在已知漏洞，建议升级到当前维护分支。",
        "reference": "https://tomcat.apache.org/security.html",
        "affected": [{"events": [{"introduced": "0"}, {"fixed": "9.0.80"}]}],
    },
]


def seed_builtin() -> int:
    """幂等写入内置基线规则，返回新增条数。"""
    added = 0
    with get_db() as s:
        for item in BUILTIN_RULES:
            if s.query(VulnRule.id).filter(
                    VulnRule.component == item["component"],
                    VulnRule.cve == item["cve"]).first():
                continue
            s.add(VulnRule(
                component=item["component"], cve=item["cve"],
                severity=item["severity"], title=item["title"],
                description=item["description"], reference=item["reference"],
                affected=jdumps(item["affected"]), source="builtin",
                updated_at=utcnow(),
            ))
            added += 1
    return added


def _version_tuple(version: str) -> tuple[int, ...]:
    m = re.search(r"(\d+(?:\.\d+){0,4})", version or "")
    if not m:
        return ()
    return tuple(int(x) for x in m.group(1).split("."))


def _cmp(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    aa = a + (0,) * (n - len(a))
    bb = b + (0,) * (n - len(b))
    return (aa > bb) - (aa < bb)


def is_affected(rule: VulnRule, version: str) -> bool:
    """判断指纹版本是否落在规则声明的受影响范围内。"""
    v = _version_tuple(version)
    if not v:
        return False
    entries = jloads(rule.affected, []) or []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        for known in entry.get("versions", []) or []:
            if _version_tuple(str(known)) == v:
                return True
        lower = None
        upper = None
        upper_inclusive = False
        for ev in entry.get("events", []) or []:
            kind = ev.get("introduced") or ev.get("fixed") or ev.get("last_affected")
            if not kind:
                continue
            if "introduced" in ev:
                lower = None if kind in ("0", "") else _version_tuple(str(kind))
            elif "fixed" in ev:
                upper = _version_tuple(str(kind))
                upper_inclusive = False
            elif "last_affected" in ev:
                upper = _version_tuple(str(kind))
                upper_inclusive = True
        if lower is not None and _cmp(v, lower) < 0:
            continue
        if upper is not None:
            c = _cmp(v, upper)
            if c > 0 or (c == 0 and not upper_inclusive):
                continue
        if lower is not None or upper is not None:
            return True
    return False


def match_rules(s, fingerprints: list[dict]) -> list[dict]:
    """把被动指纹与规则库比对，返回命中的风险列表。"""
    hits: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for fp in fingerprints:
        comp = str(fp.get("component") or "").lower().strip()
        ver = str(fp.get("version") or "").strip()
        if not comp or not ver:
            continue
        rules = s.query(VulnRule).filter(VulnRule.component == comp).all()
        for rule in rules:
            if (rule.component, rule.cve) in seen:
                continue
            if not is_affected(rule, ver):
                continue
            seen.add((rule.component, rule.cve))
            hits.append({
                "component": comp, "version": ver, "cve": rule.cve,
                "severity": rule.severity, "title": rule.title,
                "description": rule.description, "reference": rule.reference,
                "source": rule.source,
            })
    order = {"critical": 3, "warning": 2, "info": 1}
    hits.sort(key=lambda x: order.get(x["severity"], 0), reverse=True)
    return hits[:20]


_SEVERITY_MAP = {
    "CRITICAL": "critical", "HIGH": "critical",
    "MEDIUM": "warning", "MODERATE": "warning",
    "LOW": "info",
}


def _osv_to_rule(vuln: dict, component: str) -> dict | None:
    cve = next((a for a in vuln.get("aliases", []) or []
                if str(a).startswith("CVE-")), "") or str(vuln.get("id") or "")
    if not cve:
        return None
    sev = "warning"
    db_specific = vuln.get("database_specific") or {}
    raw_sev = str(db_specific.get("severity") or "").upper()
    if raw_sev in _SEVERITY_MAP:
        sev = _SEVERITY_MAP[raw_sev]
    elif vuln.get("affected"):
        urgency = str(((vuln["affected"][0].get("ecosystem_specific") or {})
                       .get("urgency") or "")).upper()
        if urgency in _SEVERITY_MAP:
            sev = _SEVERITY_MAP[urgency]
    if sev == "warning" and vuln.get("severity"):
        for item in vuln["severity"]:
            score = str(item.get("score") or "")
            if "CVSS:3" in score:
                m = re.search(r"/(CRITICAL|HIGH|MEDIUM|LOW)/", score)
                if m:
                    sev = _SEVERITY_MAP.get(m.group(1), sev)
                break
    affected = []
    for item in vuln.get("affected", []) or []:
        pkg = item.get("package") or {}
        name = str(pkg.get("name") or component).lower()
        # OSV 的 Debian 源可能用别名（如 apache2），查询本身已限定包，
        # 因此只在存在严格匹配时优先取匹配项，否则接受该条目的范围。
        entry = {}
        if item.get("versions"):
            entry["versions"] = list(item["versions"])[:500]
        ranges = []
        for r in item.get("ranges", []) or []:
            if r.get("type") in ("SEMVER", "ECOSYSTEM"):
                ranges.extend(r.get("events", []) or [])
        if ranges:
            entry["events"] = ranges[:100]
        if entry:
            affected.append(entry)
    if not affected:
        return None
    refs = vuln.get("references") or []
    reference = next((r.get("url") for r in refs if r.get("url")), "")
    return {
        "component": component, "cve": cve, "severity": sev,
        "title": (vuln.get("summary") or cve)[:250],
        "description": (vuln.get("details") or vuln.get("summary") or "")[:2000],
        "reference": str(reference)[:500],
        "affected": jdumps(affected[:20]),
        "source": "osv", "published": str(vuln.get("published") or "")[:32],
    }


def update_from_osv(packages: list[str] | None = None, timeout: int = 20) -> dict:
    """从 OSV 官方 API 拉取组件漏洞并 upsert 到本地库。"""
    cfg_all = get_settings_without_session()
    packages = packages or cfg_all.get("vulnlib_packages", [])
    packages = [str(p).strip().lower() for p in packages if str(p).strip()][:30]
    result = {"source": "osv", "packages": len(packages),
              "added": 0, "updated": 0, "errors": []}
    if not packages:
        result["errors"].append("没有配置要跟踪的组件")
        return result
    with httpx.Client(timeout=timeout, headers={
            "User-Agent": "WebSentry-VulnLib/1.0 (authorized-asset-monitoring)"}) as client:
        for name in packages:
            try:
                vulns: list[dict] = []
                used_eco = ""
                for eco in OSV_ECOSYSTEMS.get(name, DEFAULT_ECOSYSTEMS):
                    r = client.post(OSV_QUERY_URL, json={
                        "package": {"name": name, "ecosystem": eco}})
                    if r.status_code != 200:
                        continue
                    vulns = (r.json() or {}).get("vulns", []) or []
                    used_eco = eco
                    if vulns:
                        break
                if not used_eco:
                    result["errors"].append(f"{name}: 没有可用的 OSV ecosystem")
                    continue
                with get_db() as s:
                    existing = {
                        r.cve: r for r in s.query(VulnRule).filter(
                            VulnRule.component == name).all()
                    }
                    for vuln in vulns[:120]:
                        data = _osv_to_rule(vuln, name)
                        if not data:
                            continue
                        row = existing.get(data["cve"])
                        if row:
                            for k, v in data.items():
                                if k != "component":
                                    setattr(row, k, v)
                            row.updated_at = utcnow()
                            result["updated"] += 1
                        else:
                            s.add(VulnRule(**data, updated_at=utcnow()))
                            result["added"] += 1
            except Exception as exc:
                result["errors"].append(f"{name}: {type(exc).__name__}: {exc}"[:200])
    with get_db() as s:
        set_setting(s, "vulnlib_last_update", utcnow().isoformat(timespec="seconds"))
        result["total_rules"] = s.query(VulnRule).count()
    log.info("vulnlib updated: %s", {k: v for k, v in result.items() if k != "errors"})
    return result


def get_settings_without_session() -> dict:
    """只读取全局设置，用于定时任务。"""
    with get_db() as s:
        return get_settings(s)


def update_vuln_library(force: bool = False) -> dict:
    """供 API 和调度器调用的统一入口。"""
    cfg = get_settings_without_session()
    sources = cfg.get("vulnlib_sources", ["osv"]) or []
    out = {"forced": force, "sources": sources, "results": []}
    seed_builtin()
    if "osv" in sources or force:
        out["results"].append(update_from_osv(cfg.get("vulnlib_packages")))
    return out


def library_status() -> dict:
    with get_db() as s:
        rows = s.query(VulnRule.source, VulnRule.component).all()
        cfg = get_settings(s)
        return {
            "total": len(rows),
            "by_source": {src: sum(1 for r in rows if r[0] == src)
                          for src in {r[0] for r in rows}},
            "components": sorted({r[1] for r in rows}),
            "last_update": cfg.get("vulnlib_last_update"),
            "auto_update": bool(cfg.get("vulnlib_auto_update", True)),
            "update_hours": int(cfg.get("vulnlib_update_hours", 24) or 24),
        }
