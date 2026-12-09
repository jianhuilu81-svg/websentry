"""WebSentry API 服务入口。"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from .auth import seed_admin
from .config import APP_NAME, APP_VERSION, DEFAULT_SETTINGS, LOG_LEVEL
from .db import Setting, get_db, init_db, jdumps, utcnow

logging.basicConfig(
    level=LOG_LEVEL,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
log = logging.getLogger("websentry.api")

WEB_DIR = Path(__file__).parent / "web"


def seed_settings() -> None:
    with get_db() as s:
        for key, value in DEFAULT_SETTINGS.items():
            if not s.query(Setting).filter(Setting.key == key).first():
                s.add(Setting(key=key, value=jdumps(value)))


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    seed_settings()
    pwd = seed_admin()
    try:
        from .monitor.vulnlib import seed_builtin
        seed_builtin()
    except Exception:
        import logging
        logging.getLogger("websentry.api").exception("seed vuln rules failed")
    if pwd:
        log.warning("已创建初始管理员账号，请在登录后立即修改密码")
    log.info("%s v%s 启动完成", APP_NAME, APP_VERSION)
    yield


app = FastAPI(title=APP_NAME, version=APP_VERSION, lifespan=lifespan,
              docs_url="/api/docs", openapi_url="/api/openapi.json")


@app.exception_handler(Exception)
async def unhandled(_request, exc: Exception):
    log.exception("unhandled error: %s", exc)
    return JSONResponse(status_code=500, content={"detail": "服务内部错误，请查看容器日志"})


@app.get("/api/health")
def health():
    ok = True
    try:
        with get_db() as s:
            s.execute(text("SELECT 1"))
            hb = s.query(Setting).filter(Setting.key == "worker_heartbeat").first()
            heartbeat = hb.value.strip('"') if hb else None
    except Exception as exc:
        ok = False
        heartbeat = f"db error: {exc}"
    return {
        "status": "ok" if ok else "degraded",
        "app": APP_NAME, "version": APP_VERSION,
        "server_time": utcnow().isoformat(timespec="seconds"),
        "worker_heartbeat": heartbeat,
    }


from .routes_auth import router as auth_router           # noqa: E402
from .routes_sites import router as sites_router         # noqa: E402
from .routes_monitor import router as monitor_router     # noqa: E402
from .routes_admin import router as admin_router         # noqa: E402
from .routes_tenants import router as tenants_router     # noqa: E402
from .routes_vulns import router as vulns_router         # noqa: E402
from .routes_reports import router as reports_router     # noqa: E402

for _r in (auth_router, sites_router, monitor_router,
           admin_router, tenants_router, vulns_router, reports_router):
    app.include_router(_r)


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(WEB_DIR / "index.html")


app.mount("/", StaticFiles(directory=WEB_DIR, html=True), name="web")
