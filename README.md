# WebSentry 网站安全监测平台

一套 Docker 化的网站安全监测平台，可一键部署到任意 Linux 主机或虚拟机。参考知道创宇 SCANV 的能力设计，面向**已授权的自有站点**提供持续监测。

> 本仓库仅包含程序代码与部署脚本，**不含任何数据库、业务数据或账号凭据**。

## 功能特性

- **可用性监测**：HTTP 状态码、响应时间、跳转链、关键字匹配、连续失败阈值
- **内容安全**：基线比对（篡改检测）、暗链/黑链、挂马脚本特征、敏感词
- **受限站内爬虫**：最大深度 0–5、页面数上限、robots.txt、域名白名单、逐页基线与逐页告警
- **SSL/TLS**：证书到期、域名匹配、过时协议
- **DNS**：解析基线、CDN 场景降级、变更恢复判定
- **端口 / 安全响应头 / 敏感路径**检查
- **Web 漏洞探测**：被动指纹识别 + 已知漏洞库匹配（OSV 官方源自动更新），不含利用/注入/爆破
- **多租户 SaaS**：租户隔离、角色权限（平台管理员 / 租户管理员 / 普通成员）、通知隔离
- **告警中心**：分级、筛选、CSV 导出、批量确认/关闭/重发、恢复自动收敛
- **综合分析报告**：按模块分析与整体总结，支持自定义 / 月度 / 季度 / 年度

## 快速部署

在目标 Linux 主机（需 sudo 权限）执行：

```bash
tar xzf websentry-deploy.tgz
cd websentry
bash deploy.sh
```

脚本会自动安装 Docker、配置镜像加速、构建镜像、启动 `api` + `worker` 两个容器并做健康检查。
部署完成后终端会打印控制台地址与**随机生成的管理员初始密码**（同时写入 `~/websentry/.env`，权限 600）。

访问 `http://<主机IP>:8080` 登录使用。

详见仓库内的 `快速部署.md` 与 `docs/WebSentry用户手册.html`。

## 常用运维命令

```bash
bash deploy.sh status     # 容器状态
bash deploy.sh logs       # 实时日志
bash deploy.sh restart    # 重启
bash deploy.sh stop       # 停止（数据保留）
bash deploy.sh rebuild    # 更新代码后重新构建
```

## 架构

- `api`：FastAPI 后端 + REST API + 控制台静态资源
- `worker`：APScheduler 定时监测引擎
- 两者共享 Docker 卷 `websentry-data`，业务数据存于 SQLite（`/data/webmonitor.db`）
- 容器运行日志由 json-file 驱动轮转，默认单文件 1GB × 10 份（可用 `.env` 中 `LOG_MAX_SIZE` / `LOG_MAX_FILE` 调整）

## 合规声明

仅可监测你拥有所有权或已获得书面授权的自有站点。平台不提供漏洞利用、口令爆破等攻击能力，漏洞探测为只读指纹识别与已知风险匹配，结果需人工复核。生产环境建议启用 HTTPS 并限制访问来源。

## License

见仓库 LICENSE（如有）。未标注则默认保留所有权利。
