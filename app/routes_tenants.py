"""租户管理（仅平台管理员可创建/停用/删除租户）。"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.exc import IntegrityError

from .auth import (
    User, audit, client_ip, current_user, hash_password, is_platform_admin,
    require_tenant_admin, tenant_of,
)
from .db import (
    DEFAULT_TENANT_ID, Channel, CheckResult, DailyStat, Event, PageBaseline,
    Site, Tenant, TenantSetting, User as DbUser, db_dep, utcnow,
)
from .schemas import TenantIn, UserIn

router = APIRouter(prefix="/api/tenants", tags=["tenants"])


def tenant_to_dict(s, t: Tenant) -> dict:
    return {
        "id": t.id, "name": t.name, "slug": t.slug, "contact": t.contact,
        "note": t.note, "enabled": bool(t.enabled), "max_sites": t.max_sites,
        "site_count": s.query(Site.id).filter(Site.tenant_id == t.id).count(),
        "user_count": s.query(DbUser.id).filter(DbUser.tenant_id == t.id).count(),
        "created_at": t.created_at.isoformat() if t.created_at else None,
    }


@router.get("")
def list_tenants(user: User = Depends(current_user), s=Depends(db_dep)):
    if is_platform_admin(user):
        rows = s.query(Tenant).order_by(Tenant.id).all()
    else:
        rows = s.query(Tenant).filter(Tenant.id == tenant_of(user)).all()
    return {"total": len(rows), "items": [tenant_to_dict(s, t) for t in rows]}


@router.post("")
def create_tenant(body: TenantIn, request: Request,
                  user: User = Depends(current_user), s=Depends(db_dep)):
    if not is_platform_admin(user):
        raise HTTPException(status_code=403, detail="只有平台管理员可以创建租户")
    try:
        t = Tenant(
            name=body.name, slug=body.slug, contact=body.contact,
            note=body.note, enabled=body.enabled, max_sites=body.max_sites,
            created_at=utcnow(),
        )
        s.add(t)
        s.flush()
    except IntegrityError:
        raise HTTPException(status_code=400, detail="租户标识已存在")
    audit(s, user.username, "新建租户", body.slug, client_ip(request))
    return {"ok": True, "id": t.id, "tenant": tenant_to_dict(s, t)}


@router.get("/{tid}")
def get_tenant(tid: int, user: User = Depends(current_user), s=Depends(db_dep)):
    if not is_platform_admin(user) and tenant_of(user) != tid:
        raise HTTPException(status_code=403, detail="无权访问其他租户")
    t = s.get(Tenant, tid)
    if not t:
        raise HTTPException(status_code=404, detail="租户不存在")
    return tenant_to_dict(s, t)


@router.put("/{tid}")
def update_tenant(tid: int, body: TenantIn, request: Request,
                  user: User = Depends(current_user), s=Depends(db_dep)):
    if not is_platform_admin(user):
        raise HTTPException(status_code=403, detail="只有平台管理员可以修改租户")
    t = s.get(Tenant, tid)
    if not t:
        raise HTTPException(status_code=404, detail="租户不存在")
    t.name, t.contact, t.note = body.name, body.contact, body.note
    t.enabled, t.max_sites = body.enabled, body.max_sites
    audit(s, user.username, "修改租户", t.slug, client_ip(request))
    return {"ok": True, "tenant": tenant_to_dict(s, t)}


@router.put("/{tid}/toggle")
def toggle_tenant(tid: int, request: Request,
                  user: User = Depends(current_user), s=Depends(db_dep)):
    if not is_platform_admin(user):
        raise HTTPException(status_code=403, detail="只有平台管理员可以停用租户")
    t = s.get(Tenant, tid)
    if not t:
        raise HTTPException(status_code=404, detail="租户不存在")
    if tid == DEFAULT_TENANT_ID:
        raise HTTPException(status_code=400, detail="默认租户不可停用")
    t.enabled = not bool(t.enabled)
    # 租户停用后由 current_user 统一拒绝（403），账号本身状态保持不变
    audit(s, user.username, "启用租户" if t.enabled else "停用租户",
          t.slug, client_ip(request))
    return {"ok": True, "enabled": t.enabled}


@router.delete("/{tid}")
def delete_tenant(tid: int, request: Request,
                  user: User = Depends(current_user), s=Depends(db_dep)):
    if not is_platform_admin(user):
        raise HTTPException(status_code=403, detail="只有平台管理员可以删除租户")
    if tid == DEFAULT_TENANT_ID:
        raise HTTPException(status_code=400, detail="默认租户不可删除")
    t = s.get(Tenant, tid)
    if not t:
        raise HTTPException(status_code=404, detail="租户不存在")
    if s.query(Site.id).filter(Site.tenant_id == tid).first():
        raise HTTPException(status_code=400, detail="请先删除该租户下全部站点")
    if s.query(DbUser.id).filter(DbUser.tenant_id == tid).first():
        raise HTTPException(status_code=400, detail="请先删除该租户下全部账号")
    for model in (CheckResult, Event, DailyStat, PageBaseline, Channel):
        s.query(model).filter(model.tenant_id == tid).delete(synchronize_session=False)
    s.query(TenantSetting).filter(TenantSetting.tenant_id == tid).delete(
        synchronize_session=False)
    s.delete(t)
    audit(s, user.username, "删除租户", str(tid), client_ip(request))
    return {"ok": True}


@router.get("/{tid}/users")
def tenant_users(tid: int, user: User = Depends(current_user), s=Depends(db_dep)):
    if not is_platform_admin(user) and tenant_of(user) != tid:
        raise HTTPException(status_code=403, detail="无权访问其他租户")
    rows = s.query(DbUser).filter(DbUser.tenant_id == tid).order_by(DbUser.id).all()
    return {"items": [{
        "id": u.id, "username": u.username, "display_name": u.display_name,
        "role": u.role, "enabled": bool(u.enabled),
        "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
    } for u in rows]}


@router.post("/{tid}/users")
def create_tenant_user(tid: int, body: UserIn, request: Request,
                       user: User = Depends(current_user), s=Depends(db_dep)):
    if not is_platform_admin(user) and not (
            tenant_of(user) == tid and user.role == "tenant_admin"):
        raise HTTPException(status_code=403, detail="无权在该租户下创建账号")
    t = s.get(Tenant, tid)
    if not t or not t.enabled:
        raise HTTPException(status_code=400, detail="租户不存在或已停用")
    role = body.role if body.role in ("tenant_admin", "member") else "member"
    if is_platform_admin(user) and body.role == "admin":
        role = "admin"
    try:
        s.add(DbUser(
            username=body.username.strip(), password_hash=hash_password(body.password),
            display_name=body.display_name, role=role, tenant_id=tid, enabled=True,
        ))
        s.flush()
    except IntegrityError:
        raise HTTPException(status_code=400, detail="用户名已存在")
    audit(s, user.username, "新建租户账号", f"{tid}/{body.username}",
          client_ip(request), tenant_id=tid)
    return {"ok": True}
