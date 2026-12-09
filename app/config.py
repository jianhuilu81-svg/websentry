"""WebSentry 全局配置。

所有运行期可变参数存于数据库 settings 表（可在 Web 界面修改），
本文件只放启动时需要的环境变量与初始值。
"""
from __future__ import annotations

import os
from pathlib import Path

APP_NAME = "WebSentry 网站安全监测平台"
APP_VERSION = "1.0.0"

DATA_DIR = Path(os.getenv("DATA_DIR", "/data"))
DATABASE_URL = os.getenv(
    "DATABASE_URL", f"sqlite:///{DATA_DIR.as_posix()}/webmonitor.db"
)
SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-insecure-key")
ADMIN_USER = os.getenv("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
TZ = os.getenv("TZ", "Asia/Shanghai")
JWT_EXPIRE_HOURS = int(os.getenv("JWT_EXPIRE_HOURS", "12"))
WEB_PORT = int(os.getenv("WEB_PORT", "8080"))
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

# 二级公共后缀：不能当作可注册域的最后两段，否则 www.a.com.cn 与
# www.b.com.cn 会被误判为同一主域，导致爬虫越域抓取。
PUBLIC_SUFFIX_2 = {
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "co.cn",
    "com.hk", "net.hk", "org.hk", "gov.hk", "edu.hk",
    "com.tw", "net.tw", "org.tw", "gov.tw", "edu.tw", "idv.tw",
    "com.mo", "net.mo", "org.mo", "gov.mo", "edu.mo",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.kr", "or.kr", "ne.kr", "go.kr", "re.kr",
    "com.sg", "net.sg", "org.sg", "edu.sg", "gov.sg",
    "com.br", "net.br", "org.br", "gov.br",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr",
    "co.in", "net.in", "org.in", "gov.in", "ac.in",
}


def registrable_domain(host: str) -> str:
    """粗粒度可注册域提取，不依赖 publicsuffix 第三方库。

    >>> registrable_domain("www.skylevel.com.cn")
    'skylevel.com.cn'
    >>> registrable_domain("www.sangfor.com.cn")
    'sangfor.com.cn'
    """
    h = (host or "").lower().strip().rstrip(".")
    if not h:
        return ""
    parts = h.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in PUBLIC_SUFFIX_2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) > 2 else h

# 默认监测策略，首次启动写入 settings 表，之后以界面设置为准
DEFAULT_SETTINGS = {
    "global_interval_sec": 300,
    "default_timeout_sec": 10,
    "failure_threshold": 2,
    "recovery_notify": True,
    "dedup_minutes": 30,
    "retention_days": 90,
    "base_url": "http://127.0.0.1:8080",
    "content_similarity_threshold": 0.82,
    "tls_expire_warn_days": 30,
    "max_workers": 8,
    # 受限站内爬虫默认值（新建站点时预填；单站点可单独覆盖）
    "default_crawl_enabled": False,
    "default_crawl_depth": 1,
    "default_crawl_max_pages": 20,
    "default_crawl_delay_ms": 300,
    "crawl_max_pages": 50,          # 全站硬上限，站点配置不得超过该值
    # Web 漏洞探测（只读指纹识别 + 漏洞库匹配，不做利用/注入/爆破）
    "vuln_scan_enabled": False,     # 全局总开关，站点仍需单独勾选
    "vulnlib_auto_update": True,
    "vulnlib_update_hours": 24,
    "vulnlib_sources": ["osv"],     # osv / builtin
    "vulnlib_packages": [           # 从官方源跟踪的公开组件
        "nginx", "apache", "php", "openssh", "tomcat", "jquery",
        "wordpress", "openssl", "django", "spring-framework",
    ],
    "user_agent": "WebSentry-Monitor/1.0 (authorized-asset-monitoring)",
    "verify_tls": True,
    "check_sensitive_paths": False,
    "dns_servers": [],
    "sensitive_words": [
        "博彩", "赌博", "私彩", "六合彩", "办证", "代开发票", "枪支", "迷药",
        "代孕", "刷单", "裸贷", "色情", "成人用品", "黑客接单", "诈骗",
    ],
    "blacklink_words": [
        "博彩", "彩票", "开户", "注册送", "百家乐", "送彩金", "办证", "代开发票",
        "刷单", "兼职日结", "棋牌", "现金网", "成人", "代孕", "VPN", "私服",
    ],
    "sensitive_paths": [
        "/.git/config", "/.env", "/.svn/entries", "/backup.zip",
        "/www.zip", "/phpinfo.php", "/WEB-INF/web.xml", "/server-status",
    ],
    "security_headers": [
        "Strict-Transport-Security", "Content-Security-Policy",
        "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy",
        "Permissions-Policy",
    ],
}

LEVEL_ORDER = {"info": 0, "warning": 1, "recovery": 1, "critical": 2}
