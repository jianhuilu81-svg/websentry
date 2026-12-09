"""通知渠道、全局/租户设置、审计日志与系统信息。"""
from __future__ import annotations

import os
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from .auth import (
    User, audit, client_ip, current_user, is_platform_admin, require_tenant_admin,
    scope_query, tenant_of,
)
from .config import APP_NAME, APP_VERSION, DEFAULT_SETTINGS
from .db import (
    AuditLog, Channel, CheckResult, Event, Setting, Site, TenantSetting, db_dep,
    get_settings, init_db, jdumps, jloads, set_setting, utcnow,
)
from .monitor import notify
from .monitor.engine import trigger_async
from .schemas import ChannelIn, channel_to_dict

router = APIRouter(prefix="/api", tags=["admin"])

VALID_CHANNEL_TYPES = ("email", "wecom", "dingtalk", "feishu", "generic")


def _get_channel(s, cid: int, user) -> Channel:
    c = scope_query(s.query(Channel), Channel, user).filter(Channel.id == cid).first()
    if not c:
        raise HTTPException(status_code=404, detail="渠道不存在")
    return c


@router.get("/channels")
def list_channels(user: User = Depends(current_user), s=Depends(db_dep)):
    q = scope_query(s.query(Channel), Channel, user).order_by(Channel.id)
    return [channel_to_dict(c) for c in q.all()]


@router.post("/channels")
def create_channel(body: ChannelIn, request: Request,
                   user: User = Depends(current_user), s=Depends(db_dep)):
    if body.type not in VALID_CHANNEL_TYPES:
        raise HTTPException(status_code=400, detail="不支持的渠道类型")
    tid = tenant_of(user)
    if tid is None:
        tid = int(body.config.pop("tenant_id", 1) or 1)
    c = Channel(tenant_id=tid, name=body.name, type=body.type,
                config=jdumps(body.config), enabled=body.enabled,
                min_level=body.min_level)
    s.add(c)
    s.flush()
    audit(s, user.username, "新增通知渠道", c.name, client_ip(request), tenant_id=tid)
    return {"ok": True, "id": c.id}


@router.put("/channels/{cid}")
def update_channel(cid: int, body: ChannelIn, request: Request,
                   user: User = Depends(current_user), s=Depends(db_dep)):
    c = _get_channel(s, cid, user)
    old = jloads(c.config, {})
    new = dict(body.config)
    for secret_key in ("password", "secret"):
        if new.get(secret_key) == "******":
            new[secret_key] = old.get(secret_key, "")
    c.name, c.type, c.enabled, c.min_level = (
        body.name, body.type, body.enabled, body.min_level)
    c.config = jdumps(new)
    audit(s, user.username, "修改通知渠道", c.name, client_ip(request),
          tenant_id=c.tenant_id)
    return {"ok": True}


@router.delete("/channels/{cid}")
def delete_channel(cid: int, request: Request,
                   user: User = Depends(current_user), s=Depends(db_dep)):
    c = _get_channel(s, cid, user)
    name, tid = c.name, c.tenant_id
    s.delete(c)
    audit(s, user.username, "删除通知渠道", name, client_ip(request), tenant_id=tid)
    return {"ok": True}


@router.post("/channels/{cid}/test")
def test_channel(cid: int, request: Request,
                 user: User = Depends(current_user), s=Depends(db_dep)):
    c = _get_channel(s, cid, user)
    ok, info = notify.test_channel(c)
    c.last_error = "" if ok else info[:300]
    c.last_sent_at = utcnow()
    audit(s, user.username, "测试通知渠道", c.name, client_ip(request),
          tenant_id=c.tenant_id)
    return {"ok": ok, "message": info}


@router.get("/settings")
def get_all_settings(tenant_id: int | None = None,
                     user: User = Depends(current_user), s=Depends(db_dep)):
    tid = tenant_of(user)
    if is_platform_admin(user) and tenant_id:
        tid = tenant_id
    cfg = get_settings(s, tid)
    cfg["_scope"] = "global" if tid is None else f"tenant:{tid}"
    return cfg


@router.put("/settings")
def update_settings(body: dict, request: Request,
                    user: User = Depends(current_user), s=Depends(db_dep)):
    unknown = [k for k in body if k not in DEFAULT_SETTINGS]
    if unknown:
        raise HTTPException(status_code=400, detail="未知配置项：" + ", ".join(unknown[:5]))
    tid = tenant_of(user)
    if tid is None:
        target = body.pop("tenant_id", None)
        tid = int(target) if target else None
    for k, v in body.items():
        set_setting(s, k, v, tenant_id=tid)
    audit(s, user.username, "修改全局设置", ", ".join(body.keys())[:200],
          client_ip(request), tenant_id=tid or 1)
    return {"ok": True, "settings": get_settings(s, tid)}


@router.get("/audit")
def audit_logs(limit: int = 200, user: User = Depends(current_user), s=Depends(db_dep)):
    # 审计日志仅平台管理员可见，租户下任何角色（含租户管理员）都不可访问
    if not is_platform_admin(user):
        raise HTTPException(status_code=403, detail="只有平台管理员可以查看审计日志")
    q = s.query(AuditLog).order_by(
        AuditLog.id.desc()).limit(min(limit, 1000))
    rows = q.all()
    return {"items": [{"id": r.id, "tenant_id": r.tenant_id, "username": r.username,
                       "action": r.action, "target": r.target, "ip": r.ip,
                       "created_at": r.created_at.isoformat() if r.created_at else None}
                      for r in rows]}


@router.get("/system")
def system_info(user: User = Depends(current_user), s=Depends(db_dep)):
    tid = tenant_of(user)
    cfg = get_settings(s, tid)
    db_size = None
    try:
        db_file = "/data/webmonitor.db"
        if os.path.exists(db_file):
            db_size = round(os.path.getsize(db_file) / 1024 / 1024, 2)
    except OSError:
        pass

    def scoped_count(model):
        q = s.query(model)
        q = scope_query(q, model, user)
        return q.count()

    return {
        "app": APP_NAME, "version": APP_VERSION,
        "server_time": utcnow().isoformat(timespec="seconds"),
        "worker_heartbeat": cfg.get("worker_heartbeat"),
        "results": scoped_count(CheckResult),
        "events": scoped_count(Event),
        "sites": scoped_count(Site),
        "channels": scope_query(
            s.query(Channel).filter(Channel.enabled.is_(True)), Channel, user).count(),
        "db_size_mb": db_size,
        "tenant_scope": "all" if tid is None else tid,
        "check_types": [
            {"key": "availability", "name": "可用性与响应时间"},
            {"key": "content", "name": "页面篡改 / 暗链 / 挂马 / 敏感词"},
            {"key": "tls", "name": "SSL 证书与协议"},
            {"key": "dns", "name": "域名解析与劫持"},
            {"key": "ports", "name": "端口连通性"},
            {"key": "headers", "name": "安全基线响应头"},
            {"key": "sensitive_paths", "name": "敏感文件暴露（默认关闭）"},
            {"key": "crawl", "name": "受限站内爬虫页面发现摘要"},
            {"key": "vuln", "name": "Web 漏洞探测（只读指纹匹配）"},
        ],
    }


@router.post("/system/check-all")
def check_all(request: Request,
              user: User = Depends(current_user), s=Depends(db_dep)):
    q = scope_query(s.query(Site.id).filter(Site.enabled.is_(True)), Site, user)
    ids = [r[0] for r in q.all()]
    for sid in ids:
        trigger_async(sid)
    audit(s, user.username, "全量立即检测", f"{len(ids)} 个站点", client_ip(request),
          tenant_id=tenant_of(user) or 1)
    return {"ok": True, "submitted": len(ids)}
