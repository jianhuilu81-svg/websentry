"""仪表盘、检测记录、告警中心与报表（全部按租户隔离）。"""
from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy import func

from .auth import (
    User, audit, client_ip, current_user, scope_query, tenant_of,
)
from .db import (
    CheckResult, DailyStat, Event, Site, db_dep, get_settings, jloads, utcnow,
)
from .monitor import notify
from .schemas import BulkEventIn, event_to_dict, result_to_dict

router = APIRouter(prefix="/api", tags=["monitor"])


def _site_names(s, user) -> dict:
    return {r.id: r.name for r in scope_query(
        s.query(Site.id, Site.name), Site, user).all()}


def _get_event(s, eid: int, user) -> Event:
    ev = scope_query(s.query(Event), Event, user).filter(Event.id == eid).first()
    if not ev:
        raise HTTPException(status_code=404, detail="事件不存在")
    return ev


def _count(q, model, user):
    return scope_query(q, model, user)


@router.get("/dashboard")
def dashboard(user: User = Depends(current_user), s=Depends(db_dep)):
    names = _site_names(s, user)
    today = utcnow().strftime("%Y-%m-%d")
    since24 = utcnow() - timedelta(hours=24)
    sites = scope_query(s.query(Site), Site, user).all()
    enabled = [x for x in sites if x.enabled]
    stats = scope_query(s.query(DailyStat), DailyStat, user).filter(
        DailyStat.date == today).all()
    total_checks = sum(x.total for x in stats)
    ok_checks = sum(x.ok for x in stats)
    latencies = [x.avg_latency for x in stats if x.avg_latency]
    uptime = round(ok_checks / total_checks * 100, 2) if total_checks else 100.0

    open_events = scope_query(s.query(Event), Event, user).filter(
        Event.state.in_(("open", "acked"))).all()
    level_counts = {
        "critical": sum(1 for e in open_events if e.level == "critical"),
        "warning": sum(1 for e in open_events if e.level == "warning"),
        "info": sum(1 for e in open_events if e.level == "info"),
    }
    q = s.query(func.count(CheckResult.id)).filter(CheckResult.created_at >= since24)
    tid = tenant_of(user)
    if tid is not None:
        q = q.filter(CheckResult.tenant_id == tid)
    checks24 = q.scalar() or 0

    expiring = []
    for site in sites:
        r = (s.query(CheckResult)
             .filter(CheckResult.site_id == site.id,
                     CheckResult.check_type == "tls")
             .order_by(CheckResult.id.desc()).first())
        if not r:
            continue
        d = jloads(r.detail, {})
        days = d.get("days_left")
        if isinstance(days, int) and days <= 30:
            expiring.append({"site_id": site.id, "site_name": site.name,
                             "days_left": days, "not_after": d.get("not_after")})
    expiring.sort(key=lambda x: x["days_left"])
    cfg = get_settings(s, tid)

    site_health = []
    for site in sites:
        st = next((x for x in stats if x.site_id == site.id), None)
        site_health.append({
            "id": site.id, "name": site.name, "url": site.url,
            "enabled": bool(site.enabled), "last_status": site.last_status,
            "uptime": st.uptime if st else 100.0,
            "avg_latency": st.avg_latency if st else 0,
            "last_check_at": site.last_check_at.isoformat() if site.last_check_at else None,
        })

    recent = scope_query(s.query(Event), Event, user).order_by(
        Event.id.desc()).limit(8).all()
    return {
        "summary": {
            "sites_total": len(sites), "sites_enabled": len(enabled),
            "sites_down": sum(1 for x in sites if x.last_status == "down"),
            "uptime_today": uptime,
            "avg_latency": round(sum(latencies) / len(latencies), 1) if latencies else 0,
            "checks_24h": int(checks24),
            "open_alerts": len(open_events), "level_counts": level_counts,
            "cert_expiring": len(expiring),
            "worker_heartbeat": cfg.get("worker_heartbeat"),
        },
        "expiring_certs": expiring[:10],
        "site_health": site_health,
        "recent_events": [event_to_dict(e, names.get(e.site_id, "已删除站点"))
                          for e in recent],
        "site_names": names,
    }


@router.get("/dashboard/trend")
def trend(days: int = Query(7, ge=1, le=90),
          user: User = Depends(current_user), s=Depends(db_dep)):
    start = (utcnow() - timedelta(days=days - 1)).strftime("%Y-%m-%d")
    q = (s.query(DailyStat.date, func.sum(DailyStat.total), func.sum(DailyStat.ok),
                 func.avg(DailyStat.avg_latency))
         .filter(DailyStat.date >= start))
    tid = tenant_of(user)
    if tid is not None:
        q = q.filter(DailyStat.tenant_id == tid)
    rows = q.group_by(DailyStat.date).order_by(DailyStat.date).all()
    by_date = {r[0]: {"total": int(r[1] or 0), "ok": int(r[2] or 0),
                      "latency": round(float(r[3] or 0), 1)} for r in rows}
    out = []
    for i in range(days):
        d = (utcnow() - timedelta(days=days - 1 - i)).strftime("%Y-%m-%d")
        v = by_date.get(d, {"total": 0, "ok": 0, "latency": 0})
        v["date"] = d
        v["uptime"] = round(v["ok"] / v["total"] * 100, 2) if v["total"] else 100.0
        out.append(v)
    return {"items": out}


@router.get("/results")
def results(site_id: int | None = None, check_type: str | None = None,
            level: str | None = None, path: str | None = None,
            limit: int = Query(100, ge=1, le=1000),
            user: User = Depends(current_user), s=Depends(db_dep)):
    q = scope_query(s.query(CheckResult), CheckResult, user)
    if site_id:
        q = q.filter(CheckResult.site_id == site_id)
    if check_type:
        q = q.filter(CheckResult.check_type == check_type)
    if level:
        q = q.filter(CheckResult.level == level)
    if path:
        q = q.filter(CheckResult.path.contains(path))
    rows = q.order_by(CheckResult.id.desc()).limit(limit).all()
    names = _site_names(s, user)
    return {"total": len(rows),
            "items": [result_to_dict(r, names.get(r.site_id, "-")) for r in rows]}


@router.get("/events")
def events(state: str | None = None, level: str | None = None,
           site_id: int | None = None, limit: int = Query(200, ge=1, le=2000),
           user: User = Depends(current_user), s=Depends(db_dep)):
    q = scope_query(s.query(Event), Event, user)
    if state:
        q = q.filter(Event.state == state)
    if level:
        q = q.filter(Event.level == level)
    if site_id:
        q = q.filter(Event.site_id == site_id)
    rows = q.order_by(Event.id.desc()).limit(limit).all()
    names = _site_names(s, user)
    return {"total": len(rows),
            "items": [event_to_dict(e, names.get(e.site_id, "-")) for e in rows]}


@router.put("/events/{eid}/ack")
def ack_event(eid: int, request: Request,
              user: User = Depends(current_user), s=Depends(db_dep)):
    ev = _get_event(s, eid, user)
    ev.state = "acked"
    ev.acked_at = utcnow()
    audit(s, user.username, "确认告警", f"#{eid}", client_ip(request),
          tenant_id=ev.tenant_id)
    return {"ok": True}


@router.put("/events/{eid}/resolve")
def resolve_event(eid: int, request: Request,
                  user: User = Depends(current_user), s=Depends(db_dep)):
    ev = _get_event(s, eid, user)
    ev.state = "resolved"
    ev.resolved_at = utcnow()
    audit(s, user.username, "关闭告警", f"#{eid}", client_ip(request),
          tenant_id=ev.tenant_id)
    return {"ok": True}


def _bulk_events(body: BulkEventIn, user: User, s):
    """取回当前租户内可操作的事件，自动去重并限制单次上限。"""
    ids = list(dict.fromkeys(int(i) for i in body.ids if isinstance(i, int) or str(i).isdigit()))[:200]
    if not ids:
        return []
    return scope_query(s.query(Event).filter(Event.id.in_(ids)), Event, user).all()


@router.post("/events/bulk/ack")
def bulk_ack_events(body: BulkEventIn, request: Request,
                    user: User = Depends(current_user), s=Depends(db_dep)):
    """批量确认告警，仅处理当前租户内的事件。"""
    rows = _bulk_events(body, user, s)
    now = utcnow()
    changed = 0
    for ev in rows:
        if ev.state == "open":
            ev.state = "acked"
            ev.acked_at = now
            changed += 1
            audit(s, user.username, "批量确认告警", f"#{ev.id}",
                  client_ip(request), tenant_id=ev.tenant_id)
    return {"ok": True, "total": len(rows), "changed": changed}


@router.post("/events/bulk/resolve")
def bulk_resolve_events(body: BulkEventIn, request: Request,
                        user: User = Depends(current_user), s=Depends(db_dep)):
    """批量关闭告警，仅处理当前租户内的事件。"""
    rows = _bulk_events(body, user, s)
    now = utcnow()
    changed = 0
    for ev in rows:
        if ev.state != "resolved":
            ev.state = "resolved"
            ev.resolved_at = now
            changed += 1
            audit(s, user.username, "批量关闭告警", f"#{ev.id}",
                  client_ip(request), tenant_id=ev.tenant_id)
    return {"ok": True, "total": len(rows), "changed": changed}


@router.post("/events/bulk/notify")
def bulk_notify_events(body: BulkEventIn, request: Request,
                       user: User = Depends(current_user), s=Depends(db_dep)):
    """批量重发告警通知，仅处理当前租户内的事件。"""
    rows = _bulk_events(body, user, s)
    cfg = get_settings(s, tenant_of(user))
    pushed = 0
    for ev in rows:
        site = s.get(Site, ev.site_id)
        result = notify.dispatch(s, ev, site.name if site else "-",
                                 str(cfg.get("base_url", "")).rstrip("/"))
        pushed += len([v for v in result.values() if v]) if isinstance(result, dict) else 0
        audit(s, user.username, "批量重发告警", f"#{ev.id}",
              client_ip(request), tenant_id=ev.tenant_id)
    return {"ok": True, "total": len(rows), "pushed": pushed}


@router.post("/events/{eid}/notify")
def resend_event(eid: int, request: Request,
                 user: User = Depends(current_user), s=Depends(db_dep)):
    ev = _get_event(s, eid, user)
    cfg = get_settings(s, tenant_of(user))
    site = s.get(Site, ev.site_id)
    result = notify.dispatch(s, ev, site.name if site else "-",
                             str(cfg.get("base_url", "")).rstrip("/"))
    audit(s, user.username, "重发告警", f"#{eid}", client_ip(request),
          tenant_id=ev.tenant_id)
    return {"ok": True, "channels": result}


def _csv(headers: list[str], rows: list[list]) -> Response:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(headers)
    w.writerows(rows)
    return Response(
        content="\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="websentry_export.csv"'},
    )


@router.get("/events/export.csv")
def export_events(state: str | None = None, level: str | None = None,
                  site_id: int | None = None,
                  user: User = Depends(current_user), s=Depends(db_dep)):
    q = scope_query(s.query(Event), Event, user)
    if state:
        q = q.filter(Event.state == state)
    if level:
        q = q.filter(Event.level == level)
    if site_id:
        q = q.filter(Event.site_id == site_id)
    names = _site_names(s, user)
    rows = [[e.id, names.get(e.site_id, "-"), e.level, e.type, e.title,
             (e.message or "").replace("\n", " "), e.state,
             e.created_at.isoformat() if e.created_at else ""]
            for e in q.order_by(Event.id.desc()).limit(5000).all()]
    return _csv(["ID", "站点", "级别", "类型", "标题", "详情", "状态", "时间"], rows)


@router.get("/reports/daily")
def daily_report(date: str | None = None,
                 user: User = Depends(current_user), s=Depends(db_dep)):
    day = date or utcnow().strftime("%Y-%m-%d")
    try:
        datetime.strptime(day, "%Y-%m-%d")
    except ValueError:
        raise HTTPException(status_code=400, detail="日期格式应为 YYYY-MM-DD")
    names = _site_names(s, user)
    tid = tenant_of(user)
    q = s.query(DailyStat).filter(DailyStat.date == day)
    stats = scope_query(q, DailyStat, user).all()
    start = datetime.strptime(day, "%Y-%m-%d")
    end = start + timedelta(days=1)
    qe = s.query(Event).filter(Event.created_at >= start, Event.created_at < end)
    evs = scope_query(qe, Event, user).all()
    return {
        "date": day,
        "sites": [{"site_name": names.get(x.site_id, "-"), "total": x.total,
                   "ok": x.ok, "uptime": x.uptime, "avg_latency": x.avg_latency}
                  for x in stats],
        "events": [event_to_dict(e, names.get(e.site_id, "-")) for e in evs],
        "totals": {"checks": sum(x.total for x in stats),
                   "alerts": len(evs),
                   "uptime": round(sum(x.ok for x in stats) /
                                   sum(x.total for x in stats) * 100, 2)
                   if sum(x.total for x in stats) else 100.0},
    }


@router.get("/reports/export.csv")
def export_report(date: str | None = None,
                  user: User = Depends(current_user), s=Depends(db_dep)):
    rep = daily_report(date, user, s)
    rows = [[x["site_name"], x["total"], x["ok"], x["uptime"], x["avg_latency"]]
            for x in rep["sites"]]
    return _csv(["站点", "检测次数", "正常次数", "可用率(%)", "平均响应(ms)"], rows)
