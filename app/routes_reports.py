"""综合分析报告：按时间段聚合各监测模块，给出逐项结论与整体总结。

支持自定义区间，以及月度 / 季度 / 年度等预设周期；可输出独立 HTML 报告。
所有查询均按租户隔离。
"""
from __future__ import annotations

import html
from collections import defaultdict
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse

from .auth import User, current_user, scope_query
from .config import APP_NAME, APP_VERSION
from .db import CheckResult, Event, Site, db_dep, utcnow

router = APIRouter(prefix="/api/reports", tags=["reports"])

MODULES = {
    "availability": "可用性",
    "content": "内容安全",
    "tls": "SSL 证书",
    "dns": "域名解析",
    "ports": "端口状态",
    "headers": "安全基线",
    "sensitive_paths": "敏感路径",
    "crawl": "页面发现",
    "vuln": "漏洞探测",
}

EVENT_MODULE = {
    "availability_down": "availability",
    "content_risk": "content",
    "dns_changed": "dns",
    "dns_error": "dns",
    "port_changed": "ports",
    "header_weakness": "headers",
    "sensitive_file_exposed": "sensitive_paths",
    "tls_risk": "tls",
    "vuln_found": "vuln",
}

PRESETS = {
    "custom": "自定义区间",
    "month": "月度",
    "last_month": "上月",
    "quarter": "季度",
    "last_quarter": "上季度",
    "year": "年度",
    "last_year": "上年",
}


def _date(value: str) -> datetime:
    try:
        return datetime.strptime(value, "%Y-%m-%d")
    except (ValueError, TypeError):
        raise HTTPException(status_code=400, detail="日期格式应为 YYYY-MM-DD")


def resolve_period(preset: str = "month", start: str | None = None,
                   end: str | None = None, year: int | None = None,
                   month: int | None = None, quarter: int | None = None):
    """把前端的时间选择解析为左闭右开的 [begin, until) 区间。"""
    preset = preset or "month"
    if preset not in PRESETS:
        raise HTTPException(status_code=400, detail="不支持的时间段类型")
    now = utcnow()
    if preset == "custom":
        if not start or not end:
            raise HTTPException(status_code=400, detail="自定义区间需提供起止日期")
        begin, until = _date(start), _date(end) + timedelta(days=1)
        if until <= begin:
            raise HTTPException(status_code=400, detail="结束日期不能早于开始日期")
        if (until - begin).days > 3650:
            raise HTTPException(status_code=400, detail="时间区间不能超过 10 年")
        return begin, until, f"{start} 至 {end}"

    y = int(year or now.year)
    if y < 2000 or y > 2100:
        raise HTTPException(status_code=400, detail="年份超出范围")

    if preset in ("month", "last_month"):
        if preset == "last_month":
            y, m = (y - 1, 12) if (now.month == 1) else (y, now.month - 1)
        else:
            m = int(month or now.month)
        if not 1 <= m <= 12:
            raise HTTPException(status_code=400, detail="月份需为 1-12")
        begin = datetime(y, m, 1)
        until = datetime(y + 1, 1, 1) if m == 12 else datetime(y, m + 1, 1)
        return begin, until, f"{y} 年 {m} 月"

    if preset in ("quarter", "last_quarter"):
        if preset == "last_quarter":
            q = ((now.month - 1) // 3 + 1) - 1
            if q == 0:
                q, y = 4, y - 1
        else:
            q = int(quarter or ((now.month - 1) // 3 + 1))
        if not 1 <= q <= 4:
            raise HTTPException(status_code=400, detail="季度需为 1-4")
        first_month = (q - 1) * 3 + 1
        begin = datetime(y, first_month, 1)
        until = datetime(y + 1, 1, 1) if q == 4 else datetime(y, first_month + 3, 1)
        return begin, until, f"{y} 年第 {q} 季度"

    if preset == "last_year":
        y -= 1
    begin, until = datetime(y, 1, 1), datetime(y + 1, 1, 1)
    return begin, until, f"{y} 年"


def _module_text(name: str, total: int, ok: int, rate: float,
                 alerts: int, latency: float) -> str:
    if not total:
        return f"{name}：本期未执行相关检查。"
    text = f"{name}共检查 {total} 次，正常 {ok} 次，通过率 {rate:.1f}%"
    if latency:
        text += f"，平均响应 {latency:.0f} ms"
    text += f"；关联告警 {alerts} 起"
    if rate >= 99:
        text += "，运行状态稳定。"
    elif rate >= 95:
        text += "，整体平稳，建议关注异常项。"
    elif rate >= 80:
        text += "，存在一定波动，建议排查异常原因。"
    else:
        text += "，异常较多，建议优先处置。"
    return text


def build_report(s, user: User, preset: str, start: str | None, end: str | None,
                 year: int | None, month: int | None, quarter: int | None) -> dict:
    begin, until, label = resolve_period(preset, start, end, year, month, quarter)
    names = {r.id: r.name for r in scope_query(
        s.query(Site.id, Site.name), Site, user).all()}

    results = scope_query(
        s.query(CheckResult).filter(
            CheckResult.created_at >= begin, CheckResult.created_at < until),
        CheckResult, user).limit(50000).all()
    events = scope_query(
        s.query(Event).filter(
            Event.created_at >= begin, Event.created_at < until),
        Event, user).limit(20000).all()

    by_module = defaultdict(list)
    for r in results:
        by_module[r.check_type].append(r)
    alerts_by_module = defaultdict(list)
    for ev in events:
        module = EVENT_MODULE.get(ev.type)
        if module:
            alerts_by_module[module].append(ev)

    modules = []
    for key, cn in MODULES.items():
        rows = by_module.get(key, [])
        total = len(rows)
        ok = sum(1 for r in rows if r.status == "ok")
        warning = sum(1 for r in rows if r.status == "warning")
        error = sum(1 for r in rows if r.status == "error")
        rate = round(ok / total * 100, 2) if total else 0.0
        latency = (sum(r.latency_ms for r in rows) / total) if total else 0.0
        evs = alerts_by_module.get(key, [])
        issues = defaultdict(int)
        for r in rows:
            if r.status != "ok":
                issues[(r.message or r.title or "异常")[:120]] += 1
        modules.append({
            "key": key, "name": cn, "total": total, "ok": ok,
            "warning": warning, "error": error, "pass_rate": rate,
            "avg_latency": round(latency, 1),
            "alerts": len(evs),
            "critical_alerts": sum(1 for e in evs if e.level == "critical"),
            "top_issues": [{"text": k, "count": v} for k, v in
                           sorted(issues.items(), key=lambda x: -x[1])[:3]],
            "summary": _module_text(cn, total, ok, rate, len(evs), latency),
        })

    active = [m for m in modules if m["total"]]
    worst = sorted(active, key=lambda m: m["pass_rate"])[:3]

    site_stat = defaultdict(lambda: {"checks": 0, "ok": 0, "alerts": 0})
    for r in results:
        site_stat[r.site_id]["checks"] += 1
        if r.status == "ok":
            site_stat[r.site_id]["ok"] += 1
    for ev in events:
        site_stat[ev.site_id]["alerts"] += 1
    sites = [{
        "site_name": names.get(sid, "已删除站点"),
        "checks": x["checks"], "ok": x["ok"],
        "pass_rate": round(x["ok"] / x["checks"] * 100, 2) if x["checks"] else 0.0,
        "alerts": x["alerts"],
    } for sid, x in sorted(site_stat.items(), key=lambda kv: -kv[1]["checks"])]

    total_checks = len(results)
    ok_all = sum(1 for r in results if r.status == "ok")
    rate_all = round(ok_all / total_checks * 100, 2) if total_checks else 100.0
    critical = sum(1 for e in events if e.level == "critical")
    warning = sum(1 for e in events if e.level == "warning")

    summary = (f"本期（{label}）共执行 {total_checks} 次检查，整体通过率 {rate_all:.1f}%，"
               f"产生告警 {len(events)} 起（严重 {critical} 起、警告 {warning} 起），"
               f"覆盖 {len(site_stat)} 个站点。")
    if worst:
        summary += ("通过率最低的模块为：" +
                    "、".join(f"{m['name']} {m['pass_rate']:.1f}%" for m in worst) +
                    "，建议优先关注。")
    else:
        summary += "本期暂无检查数据。"
    if critical:
        summary += f"建议先处理 {critical} 起严重告警，再复核异常模块。"

    return {
        "period": {"preset": preset, "label": label,
                   "start": begin.strftime("%Y-%m-%d"),
                   "end": (until - timedelta(days=1)).strftime("%Y-%m-%d")},
        "generated_at": utcnow().isoformat(timespec="seconds"),
        "modules": modules,
        "sites": sites,
        "event_summary": {"total": len(events), "critical": critical,
                          "warning": warning},
        "overall": {"checks": total_checks, "ok": ok_all, "pass_rate": rate_all,
                    "sites": len(site_stat), "summary": summary},
        "recent_events": [{
            "time": e.created_at.isoformat(timespec="seconds"),
            "site": names.get(e.site_id, "-"),
            "level": e.level, "title": e.title, "state": e.state,
        } for e in events[:20]],
    }


def _esc(v) -> str:
    return html.escape(str(v if v is not None else ""))


def render_html_report(rep: dict) -> str:
    p, o = rep["period"], rep["overall"]
    ev = rep["event_summary"]
    module_rows = "".join(
        "<tr><td>" + _esc(m["name"]) + "</td><td class='n'>" + str(m["total"]) +
        "</td><td class='n'>" + str(m["ok"]) + "</td><td class='n'>" +
        str(m["warning"] + m["error"]) + "</td><td class='n'>" +
        f"{m['pass_rate']:.1f}%" + "</td><td class='n'>" + str(m["alerts"]) +
        "</td><td>" + _esc(m["summary"]) + "</td></tr>" for m in rep["modules"])
    site_rows = "".join(
        "<tr><td>" + _esc(x["site_name"]) + "</td><td class='n'>" +
        str(x["checks"]) + "</td><td class='n'>" + str(x["ok"]) +
        "</td><td class='n'>" + f"{x['pass_rate']:.1f}%" + "</td><td class='n'>" +
        str(x["alerts"]) + "</td></tr>" for x in rep["sites"])
    event_rows = "".join(
        "<tr><td>" + _esc(e["time"]) + "</td><td>" + _esc(e["site"]) +
        "</td><td>" + _esc(e["level"]) + "</td><td>" + _esc(e["title"]) +
        "</td><td>" + _esc(e["state"]) + "</td></tr>"
        for e in rep["recent_events"]) or \
        "<tr><td colspan='5' class='n'>本期无告警事件</td></tr>"
    return f"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<title>{_esc(APP_NAME)} · 监测分析报告 {_esc(p['label'])}</title>
<style>
body{{font:14px/1.7 -apple-system,"Segoe UI","Microsoft YaHei",sans-serif;color:#1f2937;margin:0;padding:36px;background:#fff;max-width:1100px;margin:auto}}
h1{{font-size:26px;margin:0 0 6px}}h2{{font-size:18px;margin:32px 0 10px;padding-bottom:6px;border-bottom:2px solid #2563eb}}
.meta{{color:#6b7280;font-size:13px;margin-bottom:20px}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin:18px 0}}
.card{{flex:1;min-width:150px;border:1px solid #e5e7eb;border-radius:8px;padding:12px 16px}}
.card b{{display:block;font-size:24px;color:#2563eb}}.card span{{color:#6b7280;font-size:12px}}
.summary{{background:#eff6ff;border-left:4px solid #2563eb;padding:12px 16px;border-radius:0 8px 8px 0;margin:14px 0}}
table{{width:100%;border-collapse:collapse;font-size:13px;margin:10px 0}}
th,td{{border:1px solid #e5e7eb;padding:7px 10px;text-align:left;vertical-align:top}}
th{{background:#f8fafc}}.n{{text-align:right;white-space:nowrap}}
footer{{margin-top:40px;padding-top:12px;border-top:1px solid #e5e7eb;color:#9ca3af;font-size:12px}}
@media print{{body{{padding:0}}h2{{page-break-after:avoid}}table{{page-break-inside:avoid}}}}
</style></head><body>
<h1>{_esc(APP_NAME)} · 监测分析报告</h1>
<div class="meta">统计周期：{_esc(p['label'])}（{_esc(p['start'])} ~ {_esc(p['end'])}） · 生成时间：{_esc(rep['generated_at'])} · 版本 {_esc(APP_VERSION)}</div>
<h2>一、整体总结</h2>
<div class="cards">
<div class="card"><b>{o['checks']}</b><span>检查总次数</span></div>
<div class="card"><b>{o['pass_rate']:.1f}%</b><span>整体通过率</span></div>
<div class="card"><b>{ev['total']}</b><span>告警事件</span></div>
<div class="card"><b>{ev['critical']}</b><span>严重告警</span></div>
<div class="card"><b>{o['sites']}</b><span>覆盖站点</span></div>
</div>
<div class="summary">{_esc(o['summary'])}</div>
<h2>二、各监测模块分析</h2>
<table><thead><tr><th>监测模块</th><th>检查次数</th><th>正常</th><th>异常</th><th>通过率</th><th>告警</th><th>分析结论</th></tr></thead>
<tbody>{module_rows}</tbody></table>
<h2>三、站点运行情况</h2>
<table><thead><tr><th>站点</th><th>检查次数</th><th>正常</th><th>通过率</th><th>告警</th></tr></thead>
<tbody>{site_rows or "<tr><td colspan='5' class='n'>本期无站点数据</td></tr>"}</tbody></table>
<h2>四、重点告警</h2>
<table><thead><tr><th>时间</th><th>站点</th><th>级别</th><th>事件</th><th>状态</th></tr></thead>
<tbody>{event_rows}</tbody></table>
<footer>本报告由 {_esc(APP_NAME)} 自动生成，数据与平台当前租户范围一致。可在浏览器中直接打印为 PDF。</footer>
</body></html>"""


@router.get("/analysis")
def analysis_report(preset: str = "month", start: str | None = None,
                    end: str | None = None, year: int | None = None,
                    month: int | None = None, quarter: int | None = None,
                    user: User = Depends(current_user), s=Depends(db_dep)):
    return build_report(s, user, preset, start, end, year, month, quarter)


@router.get("/analysis.html", response_class=HTMLResponse)
def analysis_html(preset: str = "month", start: str | None = None,
                  end: str | None = None, year: int | None = None,
                  month: int | None = None, quarter: int | None = None,
                  user: User = Depends(current_user), s=Depends(db_dep)):
    rep = build_report(s, user, preset, start, end, year, month, quarter)
    return HTMLResponse(
        content=render_html_report(rep),
        headers={"Content-Disposition":
                 f'attachment; filename="websentry-report-{rep["period"]["start"]}.html"'},
    )
