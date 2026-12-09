"""监测检查项集合（对标 SCANV 的网站安全监测能力）。

重要合规约束：
  1. 平台只对用户在界面中显式添加并勾选「已获授权」的站点发起探测；
  2. 所有检查均为被动/轻量只读探测（GET / HEAD / DNS / TLS 握手 / TCP 连通性），
     不含漏洞利用、口令爆破、注入攻击等主动攻击行为；
  3. 敏感路径探测默认关闭，需管理员显式开启。
"""
from __future__ import annotations

import difflib
import re
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import dns.resolver
import httpx
from bs4 import BeautifulSoup
from cryptography import x509
from cryptography.hazmat.backends import default_backend

from ..config import registrable_domain
from ..db import jdumps, jloads, utcnow


@dataclass
class Outcome:
    check_type: str
    ok: bool
    level: str = "info"
    title: str = ""
    message: str = ""
    latency_ms: int = 0
    status_code: int | None = None
    detail: dict = field(default_factory=dict)
    event_type: str = ""


@dataclass
class PageContext:
    html: str = ""
    headers: dict = field(default_factory=dict)
    status_code: int | None = None
    final_url: str = ""
    latency_ms: int = 0
    redirects: int = 0
    size: int = 0


def _host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def _registrable(host: str) -> str:
    return registrable_domain(host)


def _norm_text(html: str) -> str:
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    text = soup.get_text(separator=" ")
    return re.sub(r"\s+", " ", text).strip()[:20000]


def _availability_outcome(site, url: str, pc: PageContext) -> Outcome:
    """根据已抓取的页面上下文生成可用性结果（爬虫模式复用发现阶段响应）。"""
    expected = site.expected_status or 200
    ok = pc.status_code == expected
    keyword_ok = True
    if ok and site.expected_keyword:
        keyword_ok = site.expected_keyword in pc.html
        ok = keyword_ok
    msg = f"HTTP {pc.status_code}，耗时 {pc.latency_ms} ms"
    if site.expected_keyword and not keyword_ok:
        msg += "，未命中预期关键字"
    if pc.redirects:
        msg += f"，跳转 {pc.redirects} 次"
    return Outcome(
        check_type="availability", ok=ok,
        level="info" if ok else "critical",
        title="页面可用性正常" if ok else "页面可用性异常",
        message=msg, latency_ms=pc.latency_ms, status_code=pc.status_code,
        event_type="availability_down",
        detail={
            "url": url, "final_url": pc.final_url, "status_code": pc.status_code,
            "latency_ms": pc.latency_ms, "redirects": pc.redirects,
            "content_length": pc.size, "expected_status": expected,
            "keyword_matched": keyword_ok,
        },
    )


def check_availability(client: httpx.Client, site, cfg: dict,
                       path: str | None = None, url_override: str | None = None
                       ) -> tuple[Outcome, PageContext]:
    """可用性：状态码 / 响应时间 / 关键字 / 跳转链。支持爬虫逐页调用。"""
    path = path or (jloads(site.monitor_paths, ["/"]) or ["/"])[0]
    url = url_override or (site.url.rstrip("/") + "/" + str(path).lstrip("/"))
    t0 = datetime.now()
    pc = PageContext()
    try:
        r = client.get(url)
        pc.latency_ms = int((datetime.now() - t0).total_seconds() * 1000)
        pc.status_code = r.status_code
        pc.final_url = str(r.url)
        pc.headers = {k.lower(): v for k, v in r.headers.items()}
        pc.size = len(r.content)
        enc = r.encoding or "utf-8"
        pc.html = r.content.decode(enc, errors="replace")
        pc.redirects = len(r.history)
        return _availability_outcome(site, url, pc), pc
    except Exception as exc:
        pc.latency_ms = int((datetime.now() - t0).total_seconds() * 1000)
        return Outcome(
            check_type="availability", ok=False, level="critical",
            title="站点不可达", message=f"请求失败：{type(exc).__name__}: {exc}"[:400],
            latency_ms=pc.latency_ms, event_type="availability_down",
            detail={"url": url, "error": str(exc)[:300]},
        ), pc


def check_content(site, cfg: dict, pc: PageContext, baseline=None) -> Outcome:
    """页面内容安全：篡改基线 / 暗链 / 挂马特征 / 敏感词。

    baseline 为 PageBaseline 对象时按页面独立比对；不传则沿用站点级单页基线。
    """
    issues: list[dict] = []
    level = "info"
    host = _host_of(site.url)
    main_domain = _registrable(host)
    allowed = {_registrable(str(d).lower().strip()) for d in jloads(site.allowed_domains, [])}
    allow_list = allowed | {main_domain}
    text = _norm_text(pc.html)
    import hashlib
    digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()

    # 1. 页面篡改（文本相似度基线，按页面独立）
    sim = 1.0
    threshold = float(cfg.get("content_similarity_threshold", 0.82))
    use_page_baseline = baseline is not None
    old_hash = baseline.content_hash if use_page_baseline else site.baseline_hash
    old_text = baseline.content_text if use_page_baseline else site.baseline_text
    if not old_hash:
        if use_page_baseline:
            baseline.content_hash = digest
            baseline.content_text = text[:4000]
            baseline.updated_at = utcnow()
        else:
            site.baseline_hash = digest
            site.baseline_text = text[:4000]
            site.baseline_at = utcnow()
    else:
        sim = difflib.SequenceMatcher(
            None, old_text or "", text[:4000], autojunk=False
        ).ratio()
        if digest != old_hash and sim < threshold:
            sev = "critical" if sim < threshold * 0.7 else "warning"
            issues.append({
                "type": "defacement", "severity": sev,
                "desc": f"页面内容与基线相似度 {sim:.1%}（阈值 {threshold:.0%}），疑似被篡改",
            })
            level = sev if sev == "critical" else level

    soup = BeautifulSoup(pc.html, "html.parser")

    # 2. 暗链 / 黑链：锚文本命中黑产词，或视觉隐藏的外链
    black_words = [str(w) for w in cfg.get("blacklink_words", []) if w]
    hidden_hits: list[str] = []
    keyword_hits: list[str] = []
    external = set()
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        label = a.get_text(" ", strip=True)
        style = (a.get("style") or "").lower()
        hidden = (
            "display:none" in style.replace(" ", "")
            or "visibility:hidden" in style.replace(" ", "")
            or a.get("hidden") is not None
            or a.get("width") in ("0", "0px")
            or a.get("height") in ("0", "0px")
        )
        link_host = ""
        if href.startswith("//") or href.startswith("http"):
            link_host = _registrable(_host_of(href if href.startswith("http") else "https:" + href))
            if link_host and link_host not in allow_list:
                external.add(link_host)
        if any(w in label for w in black_words):
            keyword_hits.append(f"{label[:24]} -> {href[:90]}")
        elif hidden and link_host and link_host not in allow_list:
            hidden_hits.append(f"{label[:24]} -> {href[:90]}")
    if keyword_hits or hidden_hits:
        issues.append({
            "type": "blacklink", "severity": "critical",
            "desc": f"发现疑似暗链：关键词命中 {len(keyword_hits)} 条 / 隐藏外链 {len(hidden_hits)} 条",
            "samples": (keyword_hits + hidden_hits)[:6],
        })
        level = "critical"

    # 3. 挂马 / 恶意脚本特征
    malware: list[str] = []
    for tag in soup.find_all(["iframe", "frame"]):
        style = (tag.get("style") or "").lower().replace(" ", "")
        if ("display:none" in style or "visibility:hidden" in style
                or tag.get("width") in ("0", "0px") or tag.get("height") in ("0", "0px")):
            malware.append(f"隐藏 iframe: {(tag.get('src') or '')[:100]}")
    for sc in soup.find_all("script", src=True):
        src = sc["src"]
        s_host = ""
        if src.startswith("//") or src.startswith("http"):
            s_host = _registrable(_host_of(src if src.startswith("http") else "https:" + src))
        if s_host and s_host not in allow_list:
            malware.append(f"外部脚本: {src[:100]}")
    for sc in soup.find_all("script"):
        body = (sc.string or sc.get_text() or "")
        low = body.lower()
        if ("eval(" in low and ("unescape(" in low or "fromcharcode" in low)) or (
            "document.write(" in low and "fromcharcode" in low
        ):
            malware.append(f"混淆脚本特征: {body.strip()[:100]}")
    if malware:
        issues.append({
            "type": "malware", "severity": "critical",
            "desc": f"发现 {len(malware)} 处可疑脚本/挂马特征", "samples": malware[:6],
        })
        level = "critical"

    # 4. 敏感词 / 违规内容
    words = [str(w) for w in cfg.get("sensitive_words", []) if w]
    words += [str(w) for w in jloads(site.sensitive_words, []) if w]
    word_hits = []
    for w in dict.fromkeys(words):
        idx = text.find(w)
        if idx >= 0:
            word_hits.append({"word": w, "context": text[max(0, idx - 25): idx + len(w) + 25]})
    if word_hits:
        issues.append({
            "type": "sensitive_word", "severity": "warning",
            "desc": f"命中 {len(word_hits)} 个敏感词", "samples": word_hits[:6],
        })
        if level == "info":
            level = "warning"

    ok = not issues
    desc = "；".join(i["desc"] for i in issues[:4]) if issues else "页面内容基线一致，未发现暗链/挂马/敏感词"
    return Outcome(
        check_type="content", ok=ok, level=level,
        title="页面内容安全" if ok else "页面内容安全风险",
        message=desc[:500], status_code=pc.status_code,
        event_type="content_risk",
        detail={
            "similarity": round(sim, 4),
            "baseline_hash": (baseline.content_hash if use_page_baseline
                              else site.baseline_hash) if old_hash else digest,
            "external_domains": sorted(external)[:20],
            "issue_count": len(issues), "issues": issues,
        },
    )


def check_tls(site, cfg: dict) -> Outcome:
    """SSL/TLS：到期时间 / 域名匹配 / 颁发者 / 协议版本。"""
    p = urlparse(site.url)
    if p.scheme != "https":
        return Outcome(check_type="tls", ok=True, level="info",
                       title="非 HTTPS 站点", message="站点未使用 HTTPS，跳过证书检查",
                       detail={"skipped": True})
    host = p.hostname or ""
    port = p.port or 443
    timeout = site.timeout_sec or int(cfg.get("default_timeout_sec", 10))
    try:
        ctx = ssl.create_default_context()
        if not cfg.get("verify_tls", True):
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
                version = tls.version()
        if not der:
            raise ValueError("未获取到证书")
        cert = x509.load_der_x509_certificate(der, default_backend())
        not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
        if not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=timezone.utc)
        days = (not_after - datetime.now(timezone.utc)).days
        san: list[str] = []
        try:
            san = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            pass
        def _match(pattern: str) -> bool:
            if pattern.lower() == host.lower():
                return True
            if pattern.startswith("*."):
                suffix = pattern[2:].lower()
                return host.lower().endswith("." + suffix)
            return False
        matched = any(_match(d) for d in san) if san else True
        warn_days = int(cfg.get("tls_expire_warn_days", 30))
        issues = []
        if days < 0:
            issues.append(("critical", "证书已过期"))
        elif days <= 7:
            issues.append(("critical", f"证书将在 {days} 天后过期"))
        elif days <= warn_days:
            issues.append(("warning", f"证书将在 {days} 天后过期"))
        if not matched:
            issues.append(("critical", "证书域名与站点域名不匹配"))
        if version in ("TLSv1", "TLSv1.1", "SSLv3"):
            issues.append(("warning", f"使用了过时的协议版本 {version}"))
        level = "critical" if any(i[0] == "critical" for i in issues) else (
            "warning" if issues else "info")
        return Outcome(
            check_type="tls", ok=not issues, level=level,
            title="证书状态正常" if not issues else "证书风险",
            message="；".join(i[1] for i in issues) or f"证书有效，剩余 {days} 天",
            event_type="tls_risk",
            detail={
                "host": host, "port": port, "days_left": days,
                "not_after": not_after.isoformat(),
                "issuer": cert.issuer.rfc4514_string()[:200],
                "subject": cert.subject.rfc4514_string()[:200],
                "san": san[:20], "tls_version": version,
                "domain_matched": matched, "issues": [i[1] for i in issues],
            },
        )
    except Exception as exc:
        return Outcome(
            check_type="tls", ok=False, level="critical", title="证书检查失败",
            message=f"TLS 握手或解析失败：{type(exc).__name__}: {exc}"[:400],
            event_type="tls_risk",
            detail={"host": host, "error": str(exc)[:300]},
        )


def check_dns(site, cfg: dict) -> Outcome:
    """DNS：A/AAAA/CNAME/NS 解析结果变化（劫持发现）。"""
    host = _host_of(site.url)
    res = dns.resolver.Resolver()
    servers = cfg.get("dns_servers") or []
    if servers:
        res.nameservers = list(servers)
    res.timeout = 3
    res.lifetime = 6
    current: dict[str, list[str]] = {}
    errors = []
    for rtype in ("A", "AAAA", "CNAME", "NS", "MX"):
        try:
            ans = res.resolve(host, rtype)
            current[rtype] = sorted(str(r).rstrip(".").lower() for r in ans)[:20]
        except Exception as exc:
            if isinstance(exc, (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN)):
                current[rtype] = []
            else:
                errors.append(f"{rtype}:{type(exc).__name__}")
    baseline = jloads(site.dns_baseline, {})
    if not baseline and current.get("A"):
        site.dns_baseline = jdumps(current)
        # 重置 DNS 基线后的首次检测走这里；带事件键以便自动关闭历史 dns_changed 告警
        return Outcome(check_type="dns", ok=True, level="info",
                       title="DNS 基线已建立", message=f"A 记录 {len(current.get('A', []))} 条",
                       event_type="dns_changed",
                       detail={"current": current, "recovered": True})
    changed = []
    for key in ("A", "AAAA", "CNAME", "NS"):
        old = set(baseline.get(key, []) or [])
        new = set(current.get(key, []) or [])
        if old and new and old != new:
            changed.append({"type": key, "old": sorted(old)[:8], "new": sorted(new)[:8]})
    if changed:
        # CDN 场景识别：CNAME 指向云加速域名时，A 记录是动态边缘节点池，
        # 少量节点上下线属正常扩容/缩容，不应报严重告警。
        cname_now = current.get("CNAME") or []
        cname_old = baseline.get("CNAME") or []
        cdn = bool(cname_now or cname_old)
        change_types = {c["type"] for c in changed}
        severe = False
        reason = ""
        # 1) CNAME / NS 变化：劫持风险高，直接严重
        if change_types & {"CNAME", "NS"}:
            severe, reason = True, "CNAME/NS 解析发生变化"
        else:
            # 2) A 记录变化：CDN 站点做网段判定，非 CDN 站点一律严重
            a_change = next((c for c in changed if c["type"] == "A"), None)
            if a_change:
                old_a, new_a = set(a_change["old"]), set(a_change["new"])
                if not cdn:
                    severe, reason = True, "非 CDN 站点 A 记录发生变化"
                elif not (old_a & new_a):
                    # 全部 IP 都换了，且没有任何交集 → 视为整体切换
                    severe, reason = True, "A 记录整体切换（无保留节点）"
                else:
                    reason = "CDN 节点池调整"
            elif change_types == {"AAAA"} and not cdn:
                severe, reason = True, "非 CDN 站点 AAAA 记录发生变化"
            else:
                reason = "AAAA 记录变化"
        level = "critical" if severe else "warning"
        return Outcome(
            check_type="dns", ok=False, level=level,
            title="域名解析发生变化" if severe else "CDN 节点解析变化",
            message=("解析记录与基线不一致，" + reason + "：" +
                     ", ".join(sorted(change_types))),
            event_type="dns_changed",
            detail={"current": current, "baseline": baseline, "changes": changed,
                    "errors": errors, "cdn": cdn, "severe": severe, "reason": reason},
        )
    if errors and not current.get("A"):
        return Outcome(check_type="dns", ok=False, level="warning",
                       title="DNS 查询异常", message="解析查询失败：" + ", ".join(errors),
                       event_type="dns_error", detail={"errors": errors})
    # 带 event_type 才能在引擎里命中恢复逻辑：解析回到基线时关闭旧的 dns_changed 告警
    return Outcome(check_type="dns", ok=True, level="info", title="域名解析正常",
                   message=f"A 记录 {len(current.get('A', []))} 条，与基线一致",
                   event_type="dns_changed",
                   detail={"current": current, "errors": errors, "recovered": True})


def check_ports(site, cfg: dict) -> Outcome:
    """端口：站点显式配置端口的连通性变化（非端口扫描）。"""
    host = _host_of(site.url)
    ports = [int(p) for p in jloads(site.ports, [80, 443]) if str(p).isdigit()][:20]
    state = {}
    for p in ports:
        try:
            with socket.create_connection((host, p), timeout=3):
                state[str(p)] = "open"
        except Exception:
            state[str(p)] = "closed"
    baseline = jloads(site.port_baseline, {})
    if not baseline:
        site.port_baseline = jdumps(state)
        return Outcome(check_type="ports", ok=True, level="info",
                       title="端口基线已建立", message="开放：" +
                       (", ".join(k for k, v in state.items() if v == "open") or "无"),
                       detail={"state": state})
    newly = [p for p, v in state.items()
             if v == "open" and baseline.get(p) != "open" and p not in ("80", "443")]
    down = [p for p in ("80", "443") if state.get(p) == "closed" and baseline.get(p) == "open"]
    issues = []
    if down:
        issues.append("Web 服务端口不可达：" + ", ".join(down))
    if newly:
        issues.append("出现异常新增开放端口：" + ", ".join(newly))
    if issues:
        return Outcome(check_type="ports", ok=False, level="critical" if down else "warning",
                       title="端口状态异常", message="；".join(issues),
                       event_type="port_changed",
                       detail={"state": state, "baseline": baseline})
    return Outcome(check_type="ports", ok=True, level="info", title="端口状态正常",
                   message="开放：" + (", ".join(k for k, v in state.items() if v == "open") or "无"),
                   detail={"state": state})


def check_headers(site, cfg: dict, pc: PageContext) -> Outcome:
    """安全基线：响应头 / 版本泄露 / Cookie 属性 / 明文传输。"""
    h = pc.headers
    missing = [x for x in cfg.get("security_headers", []) if x.lower() not in h]
    issues = []
    if missing:
        issues.append("缺少安全响应头：" + ", ".join(missing))
    for key in ("server", "x-powered-by", "x-aspnet-version"):
        val = h.get(key, "")
        if val and re.search(r"\d+\.\d+", val):
            issues.append(f"{key} 暴露版本信息：{val[:60]}")
    set_cookie = h.get("set-cookie", "")
    if set_cookie:
        low = set_cookie.lower()
        absent = [x for x in ("httponly", "secure", "samesite") if x not in low]
        if absent:
            issues.append("Cookie 缺少属性：" + ", ".join(absent))
    plaintext = site.url.startswith("http://")
    level = "warning" if issues else "info"
    return Outcome(
        check_type="headers", ok=not issues, level=level,
        title="安全基线正常" if not issues else "安全基线待加固",
        message="；".join(issues)[:500] or "安全响应头齐备",
        event_type="header_weakness",
        detail={"missing_headers": missing, "issues": issues,
                "plaintext_http": plaintext,
                "present_headers": {k: v[:120] for k, v in h.items()
                                    if k in ("server", "x-powered-by", "content-type")}},
    )


def check_sensitive_paths(client: httpx.Client, site, cfg: dict) -> Outcome:
    """敏感文件暴露检查（默认关闭，仅 HEAD 只读探测）。"""
    paths = cfg.get("sensitive_paths", [])
    found = []
    for path in paths[:15]:
        url = site.url.rstrip("/") + "/" + str(path).lstrip("/")
        try:
            r = client.head(url)
            if r.status_code == 200:
                found.append({"path": path, "status": 200,
                              "length": r.headers.get("content-length", "")})
        except Exception:
            continue
    if found:
        return Outcome(check_type="sensitive_paths", ok=False, level="critical",
                       title="敏感文件可访问",
                       message="发现可访问的敏感路径：" + ", ".join(f["path"] for f in found),
                       event_type="sensitive_file_exposed", detail={"found": found})
    return Outcome(check_type="sensitive_paths", ok=True, level="info",
                   title="敏感路径检查通过", message=f"已检查 {len(paths)} 个常见路径",
                   detail={"checked": len(paths)})


def build_client(site, cfg: dict) -> httpx.Client:
    return httpx.Client(
        timeout=site.timeout_sec or int(cfg.get("default_timeout_sec", 10)),
        follow_redirects=True,
        verify=bool(cfg.get("verify_tls", True)),
        headers={"User-Agent": cfg.get("user_agent", "WebSentry-Monitor/1.0"),
                 "Accept": "text/html,application/xhtml+xml,*/*"},
    )


def _tag(outcomes: list[Outcome], path: str, depth: int = 0) -> None:
    """给结果打上页面路径与深度标记。"""
    for o in outcomes:
        o.detail["path"] = path
        o.detail["depth"] = depth


def execute_checks(s, site, cfg: dict) -> list[Outcome]:
    """按站点开关执行检查。

    单页模式：沿用原逻辑，结果无 path 标记（兼容旧数据）。
    爬虫模式：发现同站页面后逐页执行可用性/安全头/内容检查，
              每页使用独立 PageBaseline 做篡改比对，结果按页面标记。
    """
    from .crawler import crawl
    from ..db import PageBaseline

    outcomes: list[Outcome] = []
    client = build_client(site, cfg)
    try:
        if site.check_tls:
            outcomes.append(check_tls(site, cfg))
        if site.check_dns:
            outcomes.append(check_dns(site, cfg))
        if site.check_ports:
            outcomes.append(check_ports(site, cfg))
        if site.check_sensitive_paths and cfg.get("check_sensitive_paths", False):
            outcomes.append(check_sensitive_paths(client, site, cfg))

        crawl_mode = bool(getattr(site, "crawl_enabled", False))
        pages = []
        cr = None
        if crawl_mode:
            cr = crawl(client, site, cfg)
            pages = cr.pages
            # 把爬虫的摘要信息作为一条信息型结果落库
            outcomes.append(Outcome(
                check_type="crawl", ok=True, level="info",
                title="站点页面发现完成",
                message=(f"发现 {len(pages)} 个页面（深度≤{site.crawl_depth}，"
                         f"上限 {site.crawl_max_pages}）；跳过站外 {cr.skipped_external}、"
                         f"robots {cr.skipped_robots}、非HTML {cr.skipped_type}"
                         + ("；已达页数上限" if cr.truncated else "")),
                event_type="",
                detail={"pages": [{"path": p.path, "depth": p.depth, "url": p.url}
                                  for p in pages],
                        "skipped_external": cr.skipped_external,
                        "skipped_robots": cr.skipped_robots,
                        "skipped_type": cr.skipped_type,
                        "truncated": cr.truncated, "error": cr.error},
            ))
        else:
            path = (jloads(site.monitor_paths, ["/"]) or ["/"])[0]
            pages = [type("P", (), {"path": str(path), "depth": 0,
                                    "url": site.url.rstrip("/") + "/" + str(path).lstrip("/")})()]

        cached_ctx = cr.contexts if cr is not None else {}
        site_registrable = _registrable(urlparse(site.url).hostname or "")
        allowed_registrable = {
            _registrable(str(d).lower().strip())
            for d in jloads(site.allowed_domains, [])
        }
        sample_pc = None
        for page in pages:
            # 防御：越域页面不得参与逐页检查。否则不同站点的根路径都会
            # 记为 "/"，共用同一条 PageBaseline，产生假的篡改告警。
            page_host = urlparse(page.url).hostname or ""
            page_registrable = _registrable(page_host)
            if (crawl_mode and page_host
                    and page_registrable != site_registrable
                    and page_registrable not in allowed_registrable):
                continue
            pc = cached_ctx.get(page.url)
            if site.check_availability:
                if pc is not None:
                    o = _availability_outcome(site, page.url, pc)
                else:
                    o, pc = check_availability(client, site, cfg,
                                               path=page.path, url_override=page.url)
                _tag([o], page.path, page.depth)
                outcomes.append(o)
            # 安全头/内容检查需要页面上下文；可用性关闭或发现阶段抓取失败时补抓一次
            if (site.check_headers or site.check_content) and pc is None:
                try:
                    _, pc = check_availability(client, site, cfg,
                                               path=page.path, url_override=page.url)
                except Exception:
                    pc = PageContext()
            # 只启用 TLS/DNS/端口/敏感路径等检查时不需要页面，pc 仍可能是 None
            if pc is None:
                pc = PageContext()
            if sample_pc is None and (pc.html or pc.headers):
                sample_pc = pc
            if site.check_headers and pc.status_code:
                o = check_headers(site, cfg, pc)
                _tag([o], page.path, page.depth)
                outcomes.append(o)
            if site.check_content and pc.html:
                baseline = None
                if crawl_mode:
                    baseline = (s.query(PageBaseline)
                                .filter(PageBaseline.site_id == site.id,
                                        PageBaseline.path == page.path).first())
                    if not baseline:
                        baseline = PageBaseline(
                            site_id=site.id, path=page.path,
                            tenant_id=int(getattr(site, "tenant_id", 1) or 1))
                        s.add(baseline)
                        s.flush()
                o = check_content(site, cfg, pc, baseline=baseline)
                _tag([o], page.path, page.depth)
                outcomes.append(o)

        # 漏洞探测：全局开关 + 站点开关双重启用，只读指纹匹配
        if (getattr(site, "check_vuln", False)
                and cfg.get("vuln_scan_enabled", False) and sample_pc is not None):
            from .vuln import check_vuln
            o = check_vuln(s, site, cfg, sample_pc)
            _tag([o], "/", 0)
            outcomes.append(o)
    finally:
        client.close()
    return outcomes
