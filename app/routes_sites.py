"""站点资产（授权监测目标）管理，带租户隔离。"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from .auth import (
    User, audit, client_ip, current_user, is_platform_admin, scope_query, tenant_of,
)
from .db import (
    DEFAULT_TENANT_ID, CheckResult, DailyStat, Event, PageBaseline, Site, Tenant,
    db_dep, get_settings, jdumps, utcnow,
)
from .monitor.engine import trigger_async
from .schemas import SiteIn, site_to_dict

router = APIRouter(prefix="/api/sites", tags=["sites"])

_LIST_FIELDS = ("tags", "ports", "allowed_domains", "sensitive_words", "monitor_paths")
_IMMUTABLE = ("id", "created_at", "baseline_hash", "baseline_text", "baseline_at",
              "dns_baseline", "port_baseline", "fail_streak", "last_check_at",
              "last_status", "tenant_id")


def _apply(site: Site, body: SiteIn) -> None:
    data = body.model_dump()
    for key, value in data.items():
        if key in _IMMUTABLE:
            continue
        if key in _LIST_FIELDS:
            setattr(site, key, jdumps(value))
        else:
            setattr(site, key, value)
    site.updated_at = utcnow()


def _get_site(s, sid: int, user: User) -> Site:
    site = scope_query(s.query(Site), Site, user).filter(Site.id == sid).first()
    if not site:
        raise HTTPException(status_code=404, detail="站点不存在")
    return site


@router.get("")
def list_sites(tenant_id: int | None = None,
               user: User = Depends(current_user), s=Depends(db_dep)):
    q = scope_query(s.query(Site), Site, user)
    if is_platform_admin(user) and tenant_id:
        q = q.filter(Site.tenant_id == tenant_id)
    sites = q.order_by(Site.id.desc()).all()
    today = utcnow().strftime("%Y-%m-%d")
    out = []
    for site in sites:
        d = site_to_dict(site)
        stat = s.query(DailyStat).filter(
            DailyStat.site_id == site.id, DailyStat.date == today).first()
        last = (s.query(CheckResult)
                .filter(CheckResult.site_id == site.id,
                        CheckResult.check_type == "availability")
                .order_by(CheckResult.id.desc()).first())
        d["today"] = {
            "uptime": stat.uptime if stat else 100.0,
            "total": stat.total if stat else 0,
            "avg_latency": stat.avg_latency if stat else 0,
        }
        d["last_latency_ms"] = last.latency_ms if last else None
        d["last_result_title"] = last.title if last else ""
        out.append(d)
    return {"total": len(out), "items": out}


@router.post("")
def create_site(body: SiteIn, request: Request,
                user: User = Depends(current_user), s=Depends(db_dep)):
    if not body.authorized:
        raise HTTPException(
            status_code=400,
            detail="请确认你对该站点拥有所有权或已获得书面授权；本平台仅允许监测授权资产",
        )

    own = tenant_of(user)
    if own is None:
        tid = int(body.tenant_id or DEFAULT_TENANT_ID)
        tenant = s.get(Tenant, tid)
        if not tenant or not tenant.enabled:
            raise HTTPException(status_code=400, detail="目标租户不存在或已停用")
    else:
        tid = own
    body.tenant_id = tid

    if s.query(Site).filter(Site.tenant_id == tid, Site.url == body.url).first():
        raise HTTPException(status_code=400, detail="该 URL 在本租户内已存在")
    used = s.query(Site.id).filter(Site.tenant_id == tid).count()
    tenant = s.get(Tenant, tid)
    if tenant and used >= int(tenant.max_sites or 50):
        raise HTTPException(status_code=400, detail="已达到该租户的站点数量上限")

    cfg = get_settings(s, tid)
    defaults = {
        "crawl_enabled": "default_crawl_enabled",
        "crawl_depth": "default_crawl_depth",
        "crawl_max_pages": "default_crawl_max_pages",
        "crawl_delay_ms": "default_crawl_delay_ms",
    }
    for field, key in defaults.items():
        if field not in body.model_fields_set and key in cfg:
            setattr(body, field, cfg[key])
    cap = int(cfg.get("crawl_max_pages", 50) or 50)
    body.crawl_max_pages = max(1, min(cap, body.crawl_max_pages))

    site = Site(tenant_id=tid)
    _apply(site, body)
    s.add(site)
    s.flush()
    audit(s, user.username, "新增站点", body.url, client_ip(request), tenant_id=tid)
    return {"ok": True, "id": site.id, "site": site_to_dict(site)}


@router.get("/{sid}")
def get_site(sid: int, user: User = Depends(current_user), s=Depends(db_dep)):
    return site_to_dict(_get_site(s, sid, user))


@router.put("/{sid}")
def update_site(sid: int, body: SiteIn, request: Request,
                user: User = Depends(current_user), s=Depends(db_dep)):
    site = _get_site(s, sid, user)
    if not body.authorized:
        raise HTTPException(status_code=400, detail="必须保留资产授权确认")
    body.tenant_id = site.tenant_id   # 站点归属不可通过编辑接口变更
    _apply(site, body)
    audit(s, user.username, "修改站点", site.url, client_ip(request),
          tenant_id=site.tenant_id)
    return {"ok": True, "site": site_to_dict(site)}


@router.delete("/{sid}")
def delete_site(sid: int, request: Request,
                user: User = Depends(current_user), s=Depends(db_dep)):
    site = _get_site(s, sid, user)
    url, tid = site.url, site.tenant_id
    for model in (CheckResult, Event, DailyStat, PageBaseline):
        s.query(model).filter(model.site_id == sid).delete(synchronize_session=False)
    s.delete(site)
    audit(s, user.username, "删除站点", url, client_ip(request), tenant_id=tid)
    return {"ok": True}


@router.post("/{sid}/check")
def check_now(sid: int, request: Request,
              user: User = Depends(current_user), s=Depends(db_dep)):
    site = _get_site(s, sid, user)
    if not site.enabled:
        raise HTTPException(status_code=400, detail="站点已停用，请先启用")
    trigger_async(sid)
    audit(s, user.username, "立即检测", site.url, client_ip(request),
          tenant_id=site.tenant_id)
    return {"ok": True, "message": "检测任务已提交，约 3~10 秒后刷新查看结果"}


@router.post("/{sid}/baseline")
def reset_baseline(sid: int, request: Request,
                   user: User = Depends(current_user), s=Depends(db_dep)):
    """清除页面/DNS/端口基线，下一次检测将重新建立。"""
    site = _get_site(s, sid, user)
    site.baseline_hash = ""
    site.baseline_text = ""
    site.baseline_at = None
    site.dns_baseline = ""
    site.port_baseline = ""
    s.query(PageBaseline).filter(PageBaseline.site_id == sid).delete(
        synchronize_session=False)
    audit(s, user.username, "重置基线", site.url, client_ip(request),
          tenant_id=site.tenant_id)
    return {"ok": True, "message": "基线已清除（含逐页基线），下次检测将重新建立"}


@router.post("/{sid}/dns-baseline")
def reset_dns_baseline(sid: int, request: Request,
                       user: User = Depends(current_user), s=Depends(db_dep)):
    """仅清除 DNS 基线，不影响内容基线与逐页基线。

    适用于 CDN 节点调整后需要以当前解析结果为新基线的场景。
    """
    site = _get_site(s, sid, user)
    site.dns_baseline = ""
    audit(s, user.username, "重置 DNS 基线", site.url, client_ip(request),
          tenant_id=site.tenant_id)
    return {"ok": True, "message": "DNS 基线已清除，下次检测将以当前解析结果重新建立"}


@router.get("/{sid}/pages")
def site_pages(sid: int, user: User = Depends(current_user), s=Depends(db_dep)):
    """列出爬虫模式下每个页面独立建立的基线。"""
    site = _get_site(s, sid, user)
    rows = (s.query(PageBaseline)
            .filter(PageBaseline.site_id == sid)
            .order_by(PageBaseline.path).all())
    return {
        "site_id": sid, "crawl_enabled": bool(site.crawl_enabled),
        "total": len(rows),
        "items": [{
            "id": r.id, "path": r.path,
            "content_hash": r.content_hash,
            "content_length": len(r.content_text or ""),
            "preview": (r.content_text or "")[:200],
            "updated_at": r.updated_at.isoformat() if r.updated_at else None,
        } for r in rows],
    }


@router.put("/{sid}/toggle")
def toggle_site(sid: int, request: Request,
                user: User = Depends(current_user), s=Depends(db_dep)):
    site = _get_site(s, sid, user)
    site.enabled = not bool(site.enabled)
    audit(s, user.username, "启用站点" if site.enabled else "停用站点",
          site.url, client_ip(request), tenant_id=site.tenant_id)
    return {"ok": True, "enabled": site.enabled}
