"""SQLAlchemy 数据模型与会话管理。

默认使用 SQLite（WAL + busy_timeout，支持 api / worker 双进程并发读写）。
若设置 DATABASE_URL 为 postgresql://... 可无缝切换到 PostgreSQL。

多租户：所有业务表都带 tenant_id；平台管理员（role=admin）跨租户，
其他角色只能通过 tenant_id 访问自己的数据。
"""
from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean, Column, DateTime, Float, Integer, String, Text, UniqueConstraint,
    create_engine, event,
)
from sqlalchemy.orm import declarative_base, sessionmaker

from .config import DATABASE_URL

Base = declarative_base()

DEFAULT_TENANT_ID = 1


def utcnow() -> datetime:
    """容器内时区由 TZ 环境变量统一设定（默认 Asia/Shanghai），全库使用本地朴素时间。"""
    return datetime.now()


def jdumps(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def jloads(raw, fallback=None):
    if not raw:
        return fallback if fallback is not None else {}
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return fallback if fallback is not None else {}


_is_sqlite = DATABASE_URL.startswith("sqlite")
_engine_kwargs = {"pool_pre_ping": True, "echo": False}
if _is_sqlite:
    _engine_kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}

engine = create_engine(DATABASE_URL, **_engine_kwargs)

if _is_sqlite:
    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA busy_timeout=20000")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Tenant(Base):
    """租户（SaaS 隔离单元）。"""
    __tablename__ = "tenants"
    id = Column(Integer, primary_key=True)
    name = Column(String(128), nullable=False)
    slug = Column(String(64), unique=True, nullable=False, index=True)
    contact = Column(String(128), default="")
    note = Column(Text, default="")
    enabled = Column(Boolean, default=True)
    max_sites = Column(Integer, default=50)
    created_at = Column(DateTime, default=utcnow)


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    password_hash = Column(String(256), nullable=False)
    display_name = Column(String(64), default="")
    role = Column(String(20), default="tenant_admin")  # admin / tenant_admin / member
    tenant_id = Column(Integer, nullable=False, default=DEFAULT_TENANT_ID, index=True)
    enabled = Column(Boolean, default=True)
    created_at = Column(DateTime, default=utcnow)
    last_login_at = Column(DateTime, nullable=True)


class Site(Base):
    """被监测站点。添加时必须确认 authorized=True（资产授权合规声明）。"""
    __tablename__ = "sites"
    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, nullable=False, default=DEFAULT_TENANT_ID, index=True)
    name = Column(String(128), nullable=False)
    url = Column(String(512), nullable=False)
    group_name = Column(String(64), default="默认分组")
    tags = Column(Text, default="[]")
    owner = Column(String(64), default="")
    note = Column(Text, default="")
    enabled = Column(Boolean, default=True)
    authorized = Column(Boolean, default=False)

    interval_sec = Column(Integer, default=300)
    timeout_sec = Column(Integer, default=10)
    expected_status = Column(Integer, default=200)
    expected_keyword = Column(String(256), default="")

    # 受限站内爬虫（默认关闭，保持单页模式兼容）
    crawl_enabled = Column(Boolean, default=False)
    crawl_depth = Column(Integer, default=1)          # 0=仅入口页, 1=再跟一跳
    crawl_max_pages = Column(Integer, default=20)
    crawl_obey_robots = Column(Boolean, default=True)
    crawl_delay_ms = Column(Integer, default=300)

    check_availability = Column(Boolean, default=True)
    check_content = Column(Boolean, default=True)
    check_tls = Column(Boolean, default=True)
    check_dns = Column(Boolean, default=True)
    check_ports = Column(Boolean, default=False)
    check_headers = Column(Boolean, default=True)
    check_sensitive_paths = Column(Boolean, default=False)
    check_vuln = Column(Boolean, default=False)        # 只读指纹+漏洞库匹配，默认关闭

    ports = Column(Text, default="[80, 443]")
    allowed_domains = Column(Text, default="[]")
    sensitive_words = Column(Text, default="[]")
    monitor_paths = Column(Text, default="[\"/\"]")

    baseline_hash = Column(String(128), default="")
    baseline_text = Column(Text, default="")
    baseline_at = Column(DateTime, nullable=True)
    dns_baseline = Column(Text, default="")
    port_baseline = Column(Text, default="")

    fail_streak = Column(Integer, default=0)
    last_check_at = Column(DateTime, nullable=True)
    last_status = Column(String(20), default="unknown")
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class PageBaseline(Base):
    """逐页面内容基线（爬虫模式下按路径独立保存）。"""
    __tablename__ = "page_baselines"
    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, nullable=False, default=DEFAULT_TENANT_ID, index=True)
    site_id = Column(Integer, nullable=False, index=True)
    path = Column(String(512), nullable=False, default="/")
    content_hash = Column(String(128), default="")
    content_text = Column(Text, default="")
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)
    __table_args__ = (UniqueConstraint("site_id", "path", name="uq_page_baseline"),)


class CheckResult(Base):
    __tablename__ = "check_results"
    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, nullable=False, default=DEFAULT_TENANT_ID, index=True)
    site_id = Column(Integer, nullable=False, index=True)
    path = Column(String(512), default="/", index=True)
    depth = Column(Integer, default=0)
    check_type = Column(String(32), nullable=False, index=True)
    status = Column(String(16), default="ok")          # ok / warning / error
    level = Column(String(16), default="info")
    title = Column(String(256), default="")
    message = Column(Text, default="")
    latency_ms = Column(Integer, default=0)
    status_code = Column(Integer, nullable=True)
    detail = Column(Text, default="{}")
    created_at = Column(DateTime, default=utcnow, index=True)


class Event(Base):
    """告警事件。dedup_key 用于同类未恢复告警去重。"""
    __tablename__ = "events"
    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, nullable=False, default=DEFAULT_TENANT_ID, index=True)
    site_id = Column(Integer, nullable=False, index=True)
    level = Column(String(16), default="warning", index=True)
    type = Column(String(48), default="", index=True)
    title = Column(String(256), default="")
    message = Column(Text, default="")
    detail = Column(Text, default="{}")
    state = Column(String(16), default="open", index=True)  # open/acked/resolved
    dedup_key = Column(String(256), default="", index=True)
    notified = Column(Boolean, default=False)
    created_at = Column(DateTime, default=utcnow, index=True)
    acked_at = Column(DateTime, nullable=True)
    resolved_at = Column(DateTime, nullable=True)


class Channel(Base):
    __tablename__ = "channels"
    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, nullable=False, default=DEFAULT_TENANT_ID, index=True)
    name = Column(String(128), nullable=False)
    type = Column(String(32), nullable=False)   # email / wecom / dingtalk / feishu / generic
    config = Column(Text, default="{}")
    enabled = Column(Boolean, default=True)
    min_level = Column(String(16), default="warning")
    last_error = Column(Text, default="")
    last_sent_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utcnow)


class Setting(Base):
    """全局设置（tenant_id 恒为 NULL）。"""
    __tablename__ = "settings"
    key = Column(String(64), primary_key=True)
    value = Column(Text, default="{}")
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class TenantSetting(Base):
    """租户设置覆盖项。"""
    __tablename__ = "tenant_settings"
    tenant_id = Column(Integer, primary_key=True)
    key = Column(String(64), primary_key=True)
    value = Column(Text, default="{}")
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, nullable=False, default=DEFAULT_TENANT_ID, index=True)
    username = Column(String(64), default="")
    action = Column(String(128), default="")
    target = Column(String(256), default="")
    ip = Column(String(64), default="")
    created_at = Column(DateTime, default=utcnow, index=True)


class DailyStat(Base):
    __tablename__ = "daily_stats"
    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, nullable=False, default=DEFAULT_TENANT_ID, index=True)
    site_id = Column(Integer, nullable=False, index=True)
    date = Column(String(10), nullable=False, index=True)
    total = Column(Integer, default=0)
    ok = Column(Integer, default=0)
    avg_latency = Column(Float, default=0.0)
    uptime = Column(Float, default=100.0)


class VulnRule(Base):
    """漏洞规则库（OSV/NVD 官方源 + 内置基线）。

    只用于「指纹版本 × 已知受影响范围」匹配，不包含任何利用代码。
    """
    __tablename__ = "vuln_rules"
    id = Column(Integer, primary_key=True)
    component = Column(String(64), nullable=False, index=True)
    cve = Column(String(32), default="", index=True)
    severity = Column(String(16), default="warning", index=True)
    title = Column(String(256), default="")
    description = Column(Text, default="")
    reference = Column(String(512), default="")
    affected = Column(Text, default="[]")   # JSON: 版本列表或范围事件
    source = Column(String(32), default="builtin")
    published = Column(String(32), default="")
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)
    __table_args__ = (UniqueConstraint("component", "cve", name="uq_vuln_rule"),)


def _ensure_schema() -> None:
    """轻量迁移：为已有数据库补上新列和新表。"""
    added: list[str] = []
    with engine.begin() as conn:
        def columns(table: str) -> set[str]:
            if _is_sqlite:
                return {r[1] for r in conn.exec_driver_sql(
                    f"PRAGMA table_info({table})").fetchall()}
            rows = conn.exec_driver_sql(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_name = :t", {"t": table}).fetchall()
            return {r[0] for r in rows}

        def add_col(table: str, name: str, ddl: str) -> None:
            if name not in columns(table):
                conn.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")
                added.append(f"{table}.{name}")

        site_cols = columns("sites")
        for name, ddl in (
            ("crawl_enabled", "BOOLEAN DEFAULT 0"),
            ("crawl_depth", "INTEGER DEFAULT 1"),
            ("crawl_max_pages", "INTEGER DEFAULT 20"),
            ("crawl_obey_robots", "BOOLEAN DEFAULT 1"),
            ("crawl_delay_ms", "INTEGER DEFAULT 300"),
            ("check_vuln", "BOOLEAN DEFAULT 0"),
        ):
            if name not in site_cols:
                conn.exec_driver_sql(f"ALTER TABLE sites ADD COLUMN {name} {ddl}")
                added.append(f"sites.{name}")

        result_cols = columns("check_results")
        for name, ddl in (
            ("path", "VARCHAR(512) DEFAULT '/'"),
            ("depth", "INTEGER DEFAULT 0"),
        ):
            if name not in result_cols:
                conn.exec_driver_sql(f"ALTER TABLE check_results ADD COLUMN {name} {ddl}")
                added.append(f"check_results.{name}")

        # 租户列：所有历史数据归入默认租户
        for table in ("users", "sites", "check_results", "events", "channels",
                      "audit_logs", "daily_stats", "page_baselines"):
            add_col(table, "tenant_id", f"INTEGER DEFAULT {DEFAULT_TENANT_ID}")
            if f"{table}.tenant_id" in added:
                conn.exec_driver_sql(
                    f"UPDATE {table} SET tenant_id = {DEFAULT_TENANT_ID} "
                    "WHERE tenant_id IS NULL")
    if added:
        import logging
        logging.getLogger("websentry.db").info("schema upgraded: %s", ", ".join(added))


def ensure_default_tenant() -> None:
    """幂等创建默认租户，并将历史用户/站点归属到它。"""
    with get_db() as s:
        t = s.query(Tenant).filter(Tenant.id == DEFAULT_TENANT_ID).first()
        if not t:
            s.add(Tenant(id=DEFAULT_TENANT_ID, name="默认租户", slug="default",
                         contact="", note="历史数据自动归入", enabled=True))
        else:
            t.name = t.name or "默认租户"
    # 兼容迁移后仍为 NULL 的历史行（用原生 SQL，避免 ORM 触发 onupdate 列）
    with engine.begin() as conn:
        for table in ("users", "sites", "check_results", "events", "channels",
                      "audit_logs", "daily_stats", "page_baselines"):
            conn.exec_driver_sql(
                f"UPDATE {table} SET tenant_id = {DEFAULT_TENANT_ID} "
                "WHERE tenant_id IS NULL")


def init_db() -> None:
    DATA_DIR_HINT = ""
    if _is_sqlite:
        path = DATABASE_URL.split("///")[-1]
        DATA_DIR_HINT = path.rsplit("/", 1)[0]
        if DATA_DIR_HINT.startswith("/"):
            import os
            os.makedirs(DATA_DIR_HINT, exist_ok=True)
    Base.metadata.create_all(engine)
    _ensure_schema()
    ensure_default_tenant()


@contextmanager
def get_db():
    s = SessionLocal()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()


def db_dep():
    with get_db() as s:
        yield s


def get_settings(s, tenant_id: int | None = None) -> dict:
    """全局设置 + 租户覆盖设置。"""
    from .config import DEFAULT_SETTINGS
    cfg = dict(DEFAULT_SETTINGS)
    for row in s.query(Setting).all():
        try:
            cfg[row.key] = json.loads(row.value)
        except (ValueError, TypeError):
            cfg[row.key] = row.value
    if tenant_id:
        for row in s.query(TenantSetting).filter(
                TenantSetting.tenant_id == tenant_id).all():
            try:
                cfg[row.key] = json.loads(row.value)
            except (ValueError, TypeError):
                cfg[row.key] = row.value
    return cfg


def set_setting(s, key: str, value, tenant_id: int | None = None) -> None:
    """tenant_id=None 写全局；否则写租户覆盖表。"""
    raw = jdumps(value)
    if tenant_id:
        row = s.query(TenantSetting).filter(
            TenantSetting.tenant_id == tenant_id,
            TenantSetting.key == key).first()
        if row:
            row.value = raw
        else:
            s.add(TenantSetting(tenant_id=tenant_id, key=key, value=raw))
        return
    row = s.query(Setting).filter(Setting.key == key).first()
    if row:
        row.value = raw
    else:
        s.add(Setting(key=key, value=raw))
