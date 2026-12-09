"""监测调度引擎：定时执行检查、告警判定/去重/恢复、统计聚合、数据清理。

api 与 worker 共用本模块；定时任务由 worker 进程持有，界面「立即检测」
由 api 进程起一个短生命周期线程直接调用 run_site()。
"""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta

from apscheduler.executors.pool import ThreadPoolExecutor as APThreadPoolExecutor
from apscheduler.schedulers.background import BackgroundScheduler
from sqlalchemy import case, func

from ..config import TZ
from ..db import (
    CheckResult, DailyStat, Event, Site, get_db, get_settings, init_db,
    jdumps, set_setting, utcnow,
)
from .checks import execute_checks
from . import notify

log = logging.getLogger("websentry.engine")

_scheduler: BackgroundScheduler | None = None
_lock = threading.Lock()
# 逐页可用性连续失败计数（爬虫模式下不同页面互不影响；进程重启后重新计数）
_fail_streaks: dict[tuple[int, str], int] = {}
_fail_lock = threading.Lock()


def _event_key(site_id: int, o) -> str:
    """告警去重键：爬虫模式下带上页面路径，避免不同页面的同类事件互相合并。"""
    path = str((o.detail or {}).get("path") or "")
    base = f"{site_id}:{o.event_type}"
    return base + (f":{path}" if path else "")


def _open_event_exists(s, site_id: int, dedup_key: str, minutes: int) -> bool:
    since = utcnow() - timedelta(minutes=max(1, minutes))
    return s.query(Event.id).filter(
        Event.site_id == site_id,
        Event.dedup_key == dedup_key,
        Event.state.in_(("open", "acked")),
        Event.created_at >= since,
    ).first() is not None


def run_site(site_id: int) -> dict:
    """执行一次站点全量检查，写结果、判定告警。可在任意进程/线程调用。"""
    pending_notify: list[tuple[int, str]] = []
    summary = {"site_id": site_id, "checks": 0, "failed": 0, "events": 0,
               "skipped": False, "error": ""}
    try:
        with get_db() as s:
            site = s.get(Site, site_id)
            if not site or not site.enabled:
                summary["skipped"] = True
                return summary
            cfg = get_settings(s, site.tenant_id)
            threshold = int(cfg.get("failure_threshold", 2))
            dedup_minutes = int(cfg.get("dedup_minutes", 30))
            base_url = str(cfg.get("base_url", "")).rstrip("/")
            outcomes = execute_checks(s, site, cfg)
            summary["checks"] = len(outcomes)

            availability_ok = True
            for o in outcomes:
                # 结果落库（detail 里不保存页面全文）
                detail = dict(o.detail or {})
                detail.pop("html", None)
                detail.pop("baseline_text", None)
                page_path = str(detail.get("path") or "/")
                s.add(CheckResult(
                    tenant_id=site.tenant_id, site_id=site.id,
                    check_type=o.check_type,
                    path=page_path[:512], depth=int(detail.get("depth") or 0),
                    status="ok" if o.ok else ("error" if o.level == "critical" else "warning"),
                    level=o.level, title=o.title, message=o.message,
                    latency_ms=o.latency_ms, status_code=o.status_code,
                    detail=jdumps(detail),
                ))
                if not o.ok:
                    summary["failed"] += 1
                if o.check_type == "availability":
                    availability_ok = o.ok

                key = _event_key(site.id, o)
                streak = threshold  # 非可用性检查不受连续失败阈值影响
                # 连续失败阈值：爬虫模式下按页面独立计数，避免其他页面的失败提前触发告警
                if o.check_type == "availability":
                    pkey = (site.id, page_path)
                    with _fail_lock:
                        streak = 0 if o.ok else _fail_streaks.get(pkey, 0) + 1
                        _fail_streaks[pkey] = streak
                    site.fail_streak = 0 if o.ok else (site.fail_streak or 0) + 1
                should_alert = (not o.ok and o.event_type and (
                    o.check_type != "availability" or streak >= threshold
                ))

                # 恢复：仅关闭与本页/本检查项对应的事件
                if o.ok and o.event_type:
                    open_old = s.query(Event).filter(
                        Event.site_id == site.id,
                        Event.dedup_key == key,
                        Event.state.in_(("open", "acked")),
                    ).all()
                    for ev in open_old:
                        ev.state = "resolved"
                        ev.resolved_at = utcnow()
                    # 同类历史告警可能有多个（如去重窗口内重复产生），
                    # 只生成一条恢复记录，避免恢复事件本身刷屏。
                    if open_old and cfg.get("recovery_notify", True):
                        newest = max(open_old, key=lambda e: e.id)
                        rec = Event(
                            tenant_id=site.tenant_id, site_id=site.id,
                            level="recovery",
                            type="recovery", title=f"恢复：{newest.title}",
                            message=f"站点 {site.name} 的「{newest.title}」已恢复正常"
                                    + (f"（含 {len(open_old)} 条同类告警）" if len(open_old) > 1 else ""),
                            detail=jdumps({"recovered_event_id": newest.id,
                                           "recovered_count": len(open_old)}),
                            state="resolved", dedup_key=f"recovery:{newest.id}",
                        )
                        s.add(rec)
                        s.flush()
                        pending_notify.append((rec.id, site.name))

                if should_alert:
                    # 基线类问题会长期存在，用 24h 窗口抑制重复推送；
                    # 可用性/内容类风险使用管理员配置的短窗口。
                    window = 1440 if o.event_type in ("header_weakness", "tls_risk") \
                        else dedup_minutes
                    if not _open_event_exists(s, site.id, key, window):
                        prefix = f"[{page_path}] " if detail.get("path") and page_path != "/" else ""
                        ev = Event(
                            tenant_id=site.tenant_id, site_id=site.id,
                            level=o.level, type=o.event_type,
                            title=prefix + o.title, message=prefix + o.message,
                            detail=jdumps(detail), state="open", dedup_key=key,
                        )
                        s.add(ev)
                        s.flush()
                        pending_notify.append((ev.id, site.name))
                        summary["events"] += 1

            site.last_check_at = utcnow()
            site.last_status = "ok" if summary["failed"] == 0 else "alert"
            if not availability_ok:
                site.last_status = "down"

            # 当日可用性统计
            today = utcnow().strftime("%Y-%m-%d")
            start = datetime.strptime(today, "%Y-%m-%d")
            total, ok_cnt, avg = s.query(
                func.count(CheckResult.id),
                func.sum(case((CheckResult.status == "ok", 1), else_=0)),
                func.avg(CheckResult.latency_ms),
            ).filter(
                CheckResult.site_id == site.id,
                CheckResult.check_type == "availability",
                CheckResult.created_at >= start,
            ).one()
            total = int(total or 0)
            ok_cnt = int(ok_cnt or 0)
            stat = s.query(DailyStat).filter(
                DailyStat.site_id == site.id, DailyStat.date == today
            ).first()
            if not stat:
                stat = DailyStat(tenant_id=site.tenant_id,
                                 site_id=site.id, date=today)
                s.add(stat)
            stat.total = total
            stat.ok = ok_cnt
            stat.avg_latency = round(float(avg or 0), 1)
            stat.uptime = round(ok_cnt / total * 100, 2) if total else 100.0
            s.flush()

    except Exception as exc:
        log.exception("run_site(%s) failed", site_id)
        summary["error"] = f"{type(exc).__name__}: {exc}"
        return summary

    # 通知放在事务提交之后，避免网络等待期间持锁
    for event_id, site_name in pending_notify:
        try:
            with get_db() as s2:
                ev = s2.get(Event, event_id)
                if ev and not ev.notified:
                    cfg = get_settings(s2, ev.tenant_id)
                    base_url = str(cfg.get("base_url", "")).rstrip("/")
                    notify.dispatch(s2, ev, site_name, base_url)
                    ev.notified = True
        except Exception:
            log.exception("notify event %s failed", event_id)
    return summary


def cleanup(s, tenant_id: int | None = None) -> None:
    cfg = get_settings(s, tenant_id)
    days = int(cfg.get("retention_days", 90))
    cutoff = utcnow() - timedelta(days=days)
    q = s.query(CheckResult).filter(CheckResult.created_at < cutoff)
    if tenant_id is not None:
        q = q.filter(CheckResult.tenant_id == tenant_id)
    q.delete(synchronize_session=False)
    qe = s.query(Event).filter(
        Event.created_at < cutoff, Event.state == "resolved")
    if tenant_id is not None:
        qe = qe.filter(Event.tenant_id == tenant_id)
    qe.delete(synchronize_session=False)


def vulnlib_job() -> None:
    """定时更新漏洞库（官方 OSV 源），失败不影响监测主流程。"""
    try:
        with get_db() as s:
            cfg = get_settings(s)
        if not cfg.get("vulnlib_auto_update", True):
            return
        from .vulnlib import update_vuln_library
        update_vuln_library()
    except Exception:
        log.exception("vulnlib update job failed")


def heartbeat() -> None:
    with get_db() as s:
        set_setting(s, "worker_heartbeat", utcnow().isoformat(timespec="seconds"))


def _site_jobs() -> dict:
    with get_db() as s:
        rows = s.query(Site.id, Site.interval_sec).filter(Site.enabled.is_(True)).all()
    return {f"site_{r[0]}": int(r[1] or 300) for r in rows}


def reload_jobs() -> None:
    """每 20 秒对齐数据库站点列表与调度任务（无需跨进程通信）。"""
    global _scheduler
    if _scheduler is None:
        return
    with _lock:
        try:
            wanted = _site_jobs()
        except Exception:
            log.exception("reload_jobs: read sites failed")
            return
        existing = {j.id: j for j in _scheduler.get_jobs()
                    if j.id and j.id.startswith("site_")}
        for jid, interval in wanted.items():
            sid = int(jid.split("_")[1])
            effective = max(30, interval)
            old = existing.get(jid)
            cur = getattr(getattr(old, "trigger", None), "interval", None)
            if old is None or cur is None or int(cur.total_seconds()) != effective:
                _scheduler.add_job(
                    _safe_run, "interval", seconds=effective,
                    args=[sid], id=jid, replace_existing=True,
                    max_instances=1, coalesce=True, misfire_grace_time=60,
                    next_run_time=utcnow() + timedelta(seconds=8),
                )
                log.info("scheduled %s every %ss", jid, effective)
        for jid in set(existing) - set(wanted):
            _scheduler.remove_job(jid)
            log.info("unscheduled %s", jid)


def _safe_run(site_id: int) -> None:
    try:
        run_site(site_id)
    except Exception:
        log.exception("scheduled check for site %s crashed", site_id)


def cleanup_job() -> None:
    try:
        from ..db import Tenant
        with get_db() as s:
            tenants = [r[0] for r in s.query(Tenant.id).all()]
        with get_db() as s:
            for tid in tenants:
                cleanup(s, tid)
    except Exception:
        log.exception("cleanup failed")


def start() -> None:
    """worker 进程入口，阻塞运行。"""
    global _scheduler
    logging.basicConfig(
        level="INFO", format="%(asctime)s %(levelname)s [%(name)s] %(message)s"
    )
    init_db()
    workers = 8
    vuln_hours = 24
    try:
        from .vulnlib import seed_builtin
        seed_builtin()
        with get_db() as s:
            gcfg = get_settings(s)
            workers = int(gcfg.get("max_workers", 8))
            vuln_hours = max(1, int(gcfg.get("vulnlib_update_hours", 24) or 24))
    except Exception:
        pass
    _scheduler = BackgroundScheduler(
        timezone=TZ,
        executors={"default": APThreadPoolExecutor(max(2, workers))},
        job_defaults={"max_instances": 1, "coalesce": True},
    )
    _scheduler.add_job(reload_jobs, "interval", seconds=20, id="reload_jobs",
                       max_instances=1, coalesce=True)
    _scheduler.add_job(cleanup_job, "interval", hours=6, id="cleanup",
                       max_instances=1)
    _scheduler.add_job(heartbeat, "interval", seconds=15, id="heartbeat",
                       max_instances=1)
    _scheduler.add_job(vulnlib_job, "interval", hours=vuln_hours, id="vulnlib",
                       max_instances=1, coalesce=True, next_run_time=utcnow() +
                       timedelta(minutes=5))
    _scheduler.start()
    heartbeat()
    reload_jobs()
    log.info("WebSentry worker started, %s concurrent checks", workers)
    try:
        while True:
            time.sleep(5)
    except (KeyboardInterrupt, SystemExit):
        _scheduler.shutdown(wait=False)
        log.info("WebSentry worker stopped")


def trigger_async(site_id: int) -> None:
    """供 API 调用：后台线程立即执行一次检查。"""
    t = threading.Thread(target=_safe_run, args=(site_id,), daemon=True,
                         name=f"manual-check-{site_id}")
    t.start()
