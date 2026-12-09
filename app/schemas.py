"""请求/响应模型与序列化辅助。"""
from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field, field_validator

from .db import jloads


class LoginIn(BaseModel):
    username: str
    password: str


class PasswordIn(BaseModel):
    old_password: str
    new_password: str = Field(min_length=8, max_length=128)


class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)
    display_name: str = ""
    role: str = "tenant_admin"
    tenant_id: int | None = None


class TenantIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    slug: str = Field(min_length=1, max_length=64)
    contact: str = ""
    note: str = ""
    enabled: bool = True
    max_sites: int = Field(default=50, ge=1, le=10000)

    @field_validator("slug")
    @classmethod
    def _slug(cls, v: str) -> str:
        v = re.sub(r"[^a-zA-Z0-9_-]", "", v.strip().lower())
        if not v:
            raise ValueError("租户标识只能包含字母、数字、下划线和连字符")
        return v


class SiteIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    url: str = Field(min_length=8, max_length=512)
    group_name: str = "默认分组"
    tags: list[str] = []
    owner: str = ""
    note: str = ""
    enabled: bool = True
    authorized: bool = False
    interval_sec: int = Field(default=300, ge=30, le=86400)
    timeout_sec: int = Field(default=10, ge=1, le=60)
    expected_status: int = Field(default=200, ge=100, le=599)
    expected_keyword: str = ""
    check_availability: bool = True
    check_content: bool = True
    check_tls: bool = True
    check_dns: bool = True
    check_ports: bool = False
    check_headers: bool = True
    check_sensitive_paths: bool = False
    check_vuln: bool = False
    ports: list[int] = [80, 443]
    allowed_domains: list[str] = []
    sensitive_words: list[str] = []
    monitor_paths: list[str] = ["/"]

    # 受限站内爬虫（默认单页模式）
    crawl_enabled: bool = False
    crawl_depth: int = Field(default=1, ge=0, le=5)
    crawl_max_pages: int = Field(default=20, ge=1, le=200)
    crawl_obey_robots: bool = True
    crawl_delay_ms: int = Field(default=300, ge=0, le=5000)
    tenant_id: int | None = None   # 仅平台管理员可在创建时指定归属租户

    @field_validator("url")
    @classmethod
    def _url(cls, v: str) -> str:
        v = v.strip()
        if not v.startswith(("http://", "https://")):
            raise ValueError("URL 必须以 http:// 或 https:// 开头")
        return v.rstrip("/")

    @field_validator("tags", "allowed_domains", "sensitive_words", "monitor_paths", "ports")
    @classmethod
    def _limit(cls, v: list) -> list:
        return v[:50]


class ChannelIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    type: str
    config: dict = {}
    enabled: bool = True
    min_level: str = "warning"


class EventActionIn(BaseModel):
    note: str = ""


class BulkEventIn(BaseModel):
    ids: list[int] = Field(default_factory=list)


def site_to_dict(site) -> dict:
    return {
        "id": site.id, "name": site.name, "url": site.url,
        "group_name": site.group_name, "tags": jloads(site.tags, []),
        "owner": site.owner, "note": site.note,
        "enabled": bool(site.enabled), "authorized": bool(site.authorized),
        "interval_sec": site.interval_sec, "timeout_sec": site.timeout_sec,
        "expected_status": site.expected_status,
        "expected_keyword": site.expected_keyword,
        "check_availability": bool(site.check_availability),
        "check_content": bool(site.check_content),
        "check_tls": bool(site.check_tls),
        "check_dns": bool(site.check_dns),
        "check_ports": bool(site.check_ports),
        "check_headers": bool(site.check_headers),
        "check_sensitive_paths": bool(site.check_sensitive_paths),
        "check_vuln": bool(getattr(site, "check_vuln", False)),
        "tenant_id": int(getattr(site, "tenant_id", 1) or 1),
        "ports": jloads(site.ports, [80, 443]),
        "allowed_domains": jloads(site.allowed_domains, []),
        "sensitive_words": jloads(site.sensitive_words, []),
        "monitor_paths": jloads(site.monitor_paths, ["/"]),
        "crawl_enabled": bool(getattr(site, "crawl_enabled", False)),
        "crawl_depth": int(getattr(site, "crawl_depth", 1) or 0),
        "crawl_max_pages": int(getattr(site, "crawl_max_pages", 20) or 1),
        "crawl_obey_robots": bool(getattr(site, "crawl_obey_robots", True)),
        "crawl_delay_ms": int(getattr(site, "crawl_delay_ms", 300) or 0),
        "has_baseline": bool(site.baseline_hash),
        "baseline_at": site.baseline_at.isoformat() if site.baseline_at else None,
        "fail_streak": site.fail_streak or 0,
        "last_check_at": site.last_check_at.isoformat() if site.last_check_at else None,
        "last_status": site.last_status,
        "created_at": site.created_at.isoformat() if site.created_at else None,
    }


def result_to_dict(r, site_name: str = "") -> dict:
    return {
        "id": r.id, "site_id": r.site_id, "site_name": site_name,
        "check_type": r.check_type, "status": r.status, "level": r.level,
        "path": getattr(r, "path", "/") or "/",
        "depth": int(getattr(r, "depth", 0) or 0),
        "title": r.title, "message": r.message, "latency_ms": r.latency_ms,
        "status_code": r.status_code, "detail": jloads(r.detail, {}),
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }


def event_to_dict(e, site_name: str = "") -> dict:
    return {
        "id": e.id, "site_id": e.site_id, "site_name": site_name,
        "level": e.level, "type": e.type, "title": e.title,
        "message": e.message, "detail": jloads(e.detail, {}),
        "state": e.state, "notified": bool(e.notified),
        "created_at": e.created_at.isoformat() if e.created_at else None,
        "acked_at": e.acked_at.isoformat() if e.acked_at else None,
        "resolved_at": e.resolved_at.isoformat() if e.resolved_at else None,
    }


def channel_to_dict(c) -> dict:
    cfg = jloads(c.config, {})
    if isinstance(cfg.get("password"), str):
        cfg = dict(cfg)
        cfg["password"] = "******" if cfg["password"] else ""
    if isinstance(cfg.get("secret"), str):
        cfg = dict(cfg)
        cfg["secret"] = "******" if cfg["secret"] else ""
    return {
        "id": c.id, "name": c.name, "type": c.type, "config": cfg,
        "enabled": bool(c.enabled), "min_level": c.min_level,
        "last_error": c.last_error,
        "last_sent_at": c.last_sent_at.isoformat() if c.last_sent_at else None,
        "created_at": c.created_at.isoformat() if c.created_at else None,
    }
