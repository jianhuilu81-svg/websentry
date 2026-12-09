"""认证：PBKDF2 口令散列 + JWT（HS256）。"""
from __future__ import annotations

import hashlib
import hmac
import os
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, Header, HTTPException, status

from .config import ADMIN_PASSWORD, ADMIN_USER, JWT_EXPIRE_HOURS, SECRET_KEY
from .db import DEFAULT_TENANT_ID, Tenant, User, get_db

PLATFORM_ADMIN_ROLE = "admin"
TENANT_ADMIN_ROLE = "tenant_admin"
MEMBER_ROLE = "member"
TENANT_ROLES = (TENANT_ADMIN_ROLE, MEMBER_ROLE)


def is_platform_admin(user) -> bool:
    return bool(user) and user.role == PLATFORM_ADMIN_ROLE


def tenant_of(user) -> int | None:
    """平台管理员返回 None（不限租户）；其他用户返回自身 tenant_id。"""
    return None if is_platform_admin(user) else int(user.tenant_id or DEFAULT_TENANT_ID)


def scope_query(q, model, user):
    """给查询附加租户过滤；平台管理员不加限制。"""
    tid = tenant_of(user)
    return q if tid is None else q.filter(model.tenant_id == tid)


def require_tenant_admin(user) -> None:
    if not (is_platform_admin(user) or user.role == TENANT_ADMIN_ROLE):
        raise HTTPException(status_code=403, detail="需要租户管理员权限")

PBKDF2_ITER = 220_000


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITER)
    return f"pbkdf2_sha256${PBKDF2_ITER}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iterations, salt_hex, digest_hex = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        calc = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations)
        )
        return hmac.compare_digest(calc.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def create_token(username: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": username,
        "iat": now,
        "exp": now + timedelta(hours=JWT_EXPIRE_HOURS),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def current_user(authorization: str | None = Header(default=None)) -> User:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="未登录")
    token = authorization.split(" ", 1)[1].strip()
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="登录已过期，请重新登录")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="无效的凭据")
    with get_db() as s:
        user = s.query(User).filter(User.username == payload.get("sub")).first()
        if not user or not user.enabled:
            raise HTTPException(status_code=401, detail="账号不可用")
        tenant = s.get(Tenant, user.tenant_id or DEFAULT_TENANT_ID)
        if not tenant or not tenant.enabled:
            raise HTTPException(status_code=403, detail="所属租户已停用")
        s.expunge(user)
        return user


def audit(s, username: str, action: str, target: str = "", ip: str = "",
          tenant_id: int | None = None) -> None:
    from .db import AuditLog
    if tenant_id is None:
        row = s.query(User.tenant_id).filter(User.username == username).first()
        tenant_id = row[0] if row and row[0] is not None else DEFAULT_TENANT_ID
    s.add(AuditLog(tenant_id=tenant_id, username=username, action=action,
                   target=target, ip=ip))


def client_ip(request) -> str:
    return request.client.host if request and request.client else ""


def seed_admin() -> str | None:
    """幂等初始化管理员。返回新建时的明文口令（仅首次），供部署脚本展示。"""
    with get_db() as s:
        if s.query(User).count() > 0:
            return None
        password = ADMIN_PASSWORD or ""
        if not password:
            import secrets
            password = "Ws" + secrets.token_urlsafe(10)
            try:
                from .config import DATA_DIR
                DATA_DIR.mkdir(parents=True, exist_ok=True)
                hint = DATA_DIR / "initial_password.txt"
                hint.write_text(
                    f"WebSentry 初始管理员：{ADMIN_USER} / {password}\n"
                    "请登录后立即修改密码，并删除本文件。\n", encoding="utf-8")
                hint.chmod(0o600)
            except OSError:
                pass
        s.add(User(
            username=ADMIN_USER,
            password_hash=hash_password(password),
            display_name="系统管理员",
            role=PLATFORM_ADMIN_ROLE,
            tenant_id=DEFAULT_TENANT_ID,
        ))
        return password
