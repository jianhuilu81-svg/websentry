"""漏洞库管理与漏洞探测结果查询。"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from .auth import (
    User, audit, client_ip, current_user, is_platform_admin, require_tenant_admin,
    scope_query,
)
from .db import CheckResult, Site, VulnRule, db_dep, jloads
from .monitor.vulnlib import library_status, update_vuln_library

router = APIRouter(prefix="/api/vulns", tags=["vulns"])


def rule_to_dict(r: VulnRule) -> dict:
    return {
        "id": r.id, "component": r.component, "cve": r.cve,
        "severity": r.severity, "title": r.title,
        "description": (r.description or "")[:600],
        "reference": r.reference, "source": r.source,
        "affected_count": len(jloads(r.affected, []) or []),
        "published": r.published,
        "updated_at": r.updated_at.isoformat() if r.updated_at else None,
    }


@router.get("")
def list_rules(component: str | None = None, source: str | None = None,
               limit: int = Query(100, ge=1, le=1000),
               _u: User = Depends(current_user), s=Depends(db_dep)):
    q = s.query(VulnRule)
    if component:
        q = q.filter(VulnRule.component == component.strip().lower())
    if source:
        q = q.filter(VulnRule.source == source.strip().lower())
    rows = q.order_by(VulnRule.updated_at.desc()).limit(limit).all()
    return {"total": len(rows), "items": [rule_to_dict(r) for r in rows]}


@router.get("/status")
def status(_u: User = Depends(current_user), s=Depends(db_dep)):
    return library_status()


@router.post("/update")
def update(request: Request, user: User = Depends(current_user), s=Depends(db_dep)):
    if not is_platform_admin(user):
        raise HTTPException(status_code=403, detail="只有平台管理员可以更新全局漏洞库")
    result = update_vuln_library(force=True)
    audit(s, user.username, "更新漏洞库",
          f"新增 {sum(r.get('added', 0) for r in result['results'])} 条",
          client_ip(request))
    return {"ok": True, **result}


@router.get("/findings")
def findings(site_id: int | None = None, limit: int = Query(100, ge=1, le=500),
             user: User = Depends(current_user), s=Depends(db_dep)):
    """返回最近的漏洞探测结果（按租户隔离）。"""
    q = scope_query(s.query(CheckResult), CheckResult, user).filter(
        CheckResult.check_type == "vuln")
    if site_id:
        q = q.filter(CheckResult.site_id == site_id)
    rows = q.order_by(CheckResult.id.desc()).limit(limit).all()
    names = {r.id: r.name for r in scope_query(s.query(Site), Site, user).all()}
    items = []
    for r in rows:
        d = jloads(r.detail, {})
        items.append({
            "id": r.id, "site_id": r.site_id,
            "site_name": names.get(r.site_id, "-"),
            "level": r.level, "status": r.status,
            "message": r.message, "path": r.path,
            "fingerprints": d.get("fingerprints", []),
            "vulnerabilities": d.get("vulnerabilities", []),
            "passive_issues": d.get("passive_issues", []),
            "created_at": r.created_at.isoformat() if r.created_at else None,
        })
    return {"total": len(items), "items": items}
