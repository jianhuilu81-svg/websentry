"""认证与用户管理（租户感知）。"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.exc import IntegrityError

from .auth import (
    audit, client_ip, create_token, current_user, hash_password, is_platform_admin,
    require_tenant_admin, scope_query, tenant_of, verify_password,
)
from .db import DEFAULT_TENANT_ID, Tenant, User, db_dep, utcnow
from .schemas import LoginIn, PasswordIn, UserIn

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _user_info(s, u: User) -> dict:
    t = s.get(Tenant, u.tenant_id or DEFAULT_TENANT_ID)
    return {
        "id": u.id, "username": u.username, "display_name": u.display_name,
        "role": u.role, "tenant_id": u.tenant_id or DEFAULT_TENANT_ID,
        "tenant_name": t.name if t else "默认租户",
        "tenant_enabled": bool(t.enabled) if t else True,
        "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
        "created_at": u.created_at.isoformat() if u.created_at else None,
    }


@router.post("/login")
def login(body: LoginIn, request: Request, s=Depends(db_dep)):
    user = s.query(User).filter(User.username == body.username.strip()).first()
    if not user or not user.enabled or not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="账号或密码错误")
    tenant = s.get(Tenant, user.tenant_id or DEFAULT_TENANT_ID)
    if not tenant or not tenant.enabled:
        raise HTTPException(status_code=403, detail="所属租户已停用，请联系平台管理员")
    user.last_login_at = utcnow()
    audit(s, user.username, "登录", ip=client_ip(request), tenant_id=user.tenant_id)
    return {"token": create_token(user.username), "user": {
        "username": user.username, "display_name": user.display_name,
        "role": user.role, "tenant_id": user.tenant_id or DEFAULT_TENANT_ID,
        "tenant_name": tenant.name,
    }}


@router.get("/me")
def me(user: User = Depends(current_user), s=Depends(db_dep)):
    return _user_info(s, user)


@router.post("/logout")
def logout(request: Request, user: User = Depends(current_user), s=Depends(db_dep)):
    audit(s, user.username, "退出登录", ip=client_ip(request), tenant_id=user.tenant_id)
    return {"ok": True}


@router.put("/password")
def change_password(body: PasswordIn, request: Request,
                    user: User = Depends(current_user), s=Depends(db_dep)):
    u = s.query(User).filter(User.username == user.username).first()
    if not u or not verify_password(body.old_password, u.password_hash):
        raise HTTPException(status_code=400, detail="原密码不正确")
    u.password_hash = hash_password(body.new_password)
    audit(s, u.username, "修改密码", ip=client_ip(request), tenant_id=u.tenant_id)
    return {"ok": True, "message": "密码已更新"}


@router.get("/users")
def list_users(user: User = Depends(current_user), s=Depends(db_dep)):
    require_tenant_admin(user)   # 普通成员不能查看账号模块
    rows = scope_query(s.query(User), User, user).order_by(User.id).all()
    return [_user_info(s, u) for u in rows]


@router.post("/users")
def create_user(body: UserIn, request: Request,
                user: User = Depends(current_user), s=Depends(db_dep)):
    own = tenant_of(user)
    if own is None:
        if not is_platform_admin(user):
            raise HTTPException(status_code=403, detail="无权创建账号")
        tid = int(body.tenant_id or DEFAULT_TENANT_ID)
        role = body.role if body.role in ("admin", "tenant_admin", "member") else "member"
    else:
        if user.role != "tenant_admin":
            raise HTTPException(status_code=403, detail="需要租户管理员权限")
        tid = own
        role = body.role if body.role in ("tenant_admin", "member") else "member"
    t = s.get(Tenant, tid)
    if not t or not t.enabled:
        raise HTTPException(status_code=400, detail="租户不存在或已停用")
    try:
        s.add(User(username=body.username.strip(),
                   password_hash=hash_password(body.password),
                   display_name=body.display_name, role=role, tenant_id=tid))
        s.flush()
    except IntegrityError:
        raise HTTPException(status_code=400, detail="用户名已存在")
    audit(s, user.username, "新建用户", body.username, client_ip(request),
          tenant_id=tid)
    return {"ok": True}


@router.delete("/users/{uid}")
def delete_user(uid: int, request: Request,
                user: User = Depends(current_user), s=Depends(db_dep)):
    require_tenant_admin(user)   # 普通成员不能管理账号
    u = scope_query(s.query(User), User, user).filter(User.id == uid).first()
    if not u:
        raise HTTPException(status_code=404, detail="用户不存在")
    if u.username == user.username:
        raise HTTPException(status_code=400, detail="不能删除当前登录账号")
    if u.role == "admin" and not is_platform_admin(user):
        raise HTTPException(status_code=403, detail="无权删除平台管理员")
    name = u.username
    tid = u.tenant_id
    s.delete(u)
    audit(s, user.username, "删除用户", name, client_ip(request), tenant_id=tid)
    return {"ok": True}
