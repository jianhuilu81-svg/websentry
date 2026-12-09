"""受限站内爬虫：在授权资产范围内发现同源页面。

设计原则（合规）：
  - 只跟随同主域或白名单域名下的链接，绝不越域；
  - 最大深度、最大页面数双重上限，且请求间有可配置延时；
  - 可选严格遵守 robots.txt（Disallow 路径不抓取），默认开启；
  - 只解析 <a href>，忽略 JS 事件、表单、非 HTTP 协议；
  - 只读取 HTML 页面，跳过图片/脚本/下载文件等二进制资源。
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from urllib.parse import (
    urldefrag, urljoin, urlparse, urlencode, parse_qsl,
)

import httpx
from bs4 import BeautifulSoup

from ..config import registrable_domain
from ..db import jloads

SKIP_EXT = (
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".bmp",
    ".css", ".js", ".json", ".xml", ".pdf", ".doc", ".docx", ".xls",
    ".xlsx", ".ppt", ".pptx", ".zip", ".rar", ".tar", ".gz", ".exe",
    ".mp3", ".mp4", ".avi", ".woff", ".woff2", ".ttf", ".eot",
)


@dataclass
class DiscoveredPage:
    url: str
    path: str
    depth: int
    parent: str = ""


@dataclass
class CrawlResult:
    pages: list[DiscoveredPage] = field(default_factory=list)
    skipped_robots: int = 0
    skipped_external: int = 0
    skipped_type: int = 0
    truncated: bool = False
    error: str = ""
    # 发现阶段已抓取的页面上下文，复用给检查阶段，避免同一页请求两次
    contexts: dict = field(default_factory=dict)


def _registrable(host: str) -> str:
    return registrable_domain(host)


def _normalize(url: str) -> str:
    """去 fragment、排序查询参数，减少重复抓取。"""
    url, _ = urldefrag(url)
    p = urlparse(url)
    if p.query:
        q = sorted(parse_qsl(p.query, keep_blank_values=True))
        url = f"{p.scheme}://{p.netloc}{p.path}?{urlencode(q)}"
    return url.rstrip("/") or "/"


def _allowed(host: str, site, cfg: dict) -> bool:
    main = _registrable(urlparse(site.url).hostname or "")
    allowed = {_registrable(str(d).lower().strip()) for d in jloads(site.allowed_domains, [])}
    allowed.add(main)
    return _registrable(host) in allowed


def _load_robots(client: httpx.Client, base: str) -> list[str]:
    """返回本主域的 Disallow 路径列表。取不到或报错时视为无限制。"""
    try:
        p = urlparse(base)
        r = client.get(f"{p.scheme}://{p.netloc}/robots.txt", timeout=4)
        if r.status_code != 200:
            return []
        disallows = []
        agent = None
        for line in r.text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            k, v = k.strip().lower(), v.strip()
            if k == "user-agent":
                agent = v.lower()
            elif k == "disallow" and agent in ("*", "websentry", "websentry-monitor"):
                if v:
                    disallows.append(v)
        return disallows
    except Exception:
        return []


def _blocked_by_robots(path: str, disallows: list[str]) -> bool:
    return any(path.startswith(d) for d in disallows if d)


def crawl(client: httpx.Client, site, cfg: dict) -> CrawlResult:
    """BFS 发现页面。返回入口页 + 同站链接（受深度/页数/白名单/robots 限制）。"""
    from .checks import PageContext  # 局部导入，避免与 checks 形成循环依赖

    result = CrawlResult()
    raw_depth = getattr(site, "crawl_depth", 1)
    # 注意：0 是合法值（仅入口页），不能用 `or 1` 兜底
    max_depth = max(0, min(5, int(raw_depth) if raw_depth is not None else 1))
    hard_cap = max(1, min(200, int(cfg.get("crawl_max_pages", 50) or 50)))
    max_pages = max(1, min(hard_cap, int(getattr(site, "crawl_max_pages", 20) or 20)))
    delay = max(0, min(5000, int(getattr(site, "crawl_delay_ms", 300) or 0))) / 1000.0
    obey = bool(getattr(site, "crawl_obey_robots", True))
    base = site.url.rstrip("/")
    base_host = urlparse(base).hostname or ""

    entries = jloads(site.monitor_paths, ["/"]) or ["/"]
    queue: list[DiscoveredPage] = []
    seen: set[str] = set()
    for path in entries[:10]:
        url = _normalize(base + "/" + str(path).lstrip("/"))
        if url not in seen:
            seen.add(url)
            # 路径统一取完整 URL 的 path（含站点 URL 自带的前缀），
            # 否则入口页写 "/crawl"、子页写 "/site99/crawl/level1" 会导致
            # 逐页基线与告警去重键对不上同一页面。
            ep = urlparse(url)
            entry_path = ep.path or "/"
            if ep.query:
                entry_path += "?" + ep.query
            queue.append(DiscoveredPage(url=url, path=entry_path, depth=0))

    disallows = _load_robots(client, base) if obey else []
    if obey and disallows:
        before = len(queue)
        queue = [p for p in queue
                 if not _blocked_by_robots(urlparse(p.url).path or "/", disallows)]
        result.skipped_robots += before - len(queue)

    while queue:
        cur = queue.pop(0)
        if len(result.pages) >= max_pages:
            result.truncated = True
            break
        result.pages.append(cur)
        if cur.depth >= max_depth:
            continue
        if delay:
            time.sleep(delay)
        try:
            t0 = time.monotonic()
            r = client.get(cur.url, timeout=site.timeout_sec or 10)
            latency = int((time.monotonic() - t0) * 1000)
        except Exception:
            # 抓取失败不缓存，检查阶段会重试并生成可用性告警
            continue
        # 发现阶段的响应直接复用，避免检查阶段重复请求同一 URL
        result.contexts[cur.url] = PageContext(
            html=r.content.decode(r.encoding or "utf-8", errors="replace"),
            headers={k.lower(): v for k, v in r.headers.items()},
            status_code=r.status_code, final_url=str(r.url),
            latency_ms=latency, redirects=len(r.history), size=len(r.content),
        )
        ctype = r.headers.get("content-type", "").lower()
        if "html" not in ctype and "<html" not in r.text[:500].lower():
            result.skipped_type += 1
            continue
        soup = BeautifulSoup(r.text, "html.parser")
        for a in soup.find_all("a", href=True):
            href = str(a["href"]).strip()
            if not href or href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
                continue
            nxt = _normalize(urljoin(cur.url, href))
            p = urlparse(nxt)
            if p.scheme not in ("http", "https"):
                continue
            if not _allowed(p.hostname or "", site, cfg):
                result.skipped_external += 1
                continue
            if p.path.lower().endswith(SKIP_EXT):
                result.skipped_type += 1
                continue
            if nxt in seen:
                continue
            if obey and _blocked_by_robots(p.path or "/", disallows):
                result.skipped_robots += 1
                continue
            seen.add(nxt)
            queue.append(DiscoveredPage(
                url=nxt, path=(p.path or "/") + (("?" + p.query) if p.query else ""),
                depth=cur.depth + 1, parent=cur.url,
            ))
    return result
