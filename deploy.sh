#!/usr/bin/env bash
# WebSentry 一键部署脚本 —— 在目标主机（192.168.0.110）上执行
# 用法: bash deploy.sh [status|logs|restart|stop|start|rebuild]
set -euo pipefail

cd "$(dirname "$0")"
ROOT="$(pwd)"
ENV_FILE="$ROOT/.env"

say()  { printf '\033[1;36m[WebSentry]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[警告]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[错误]\033[0m %s\n' "$*" >&2; exit 1; }

# ---------- 解析 docker 访问方式 ----------
# 交互执行时 sudo 自行提示输入密码；自动化部署可把密码放在权限 600 的临时文件中，
# 通过 DEPLOY_SUDO_PASSWORD_FILE 指定，避免密码出现在命令行或进程列表里。
SUDO_PASS="${DEPLOY_SUDO_PASSWORD:-}"
if [ -z "$SUDO_PASS" ] && [ -n "${DEPLOY_SUDO_PASSWORD_FILE:-}" ] && [ -r "$DEPLOY_SUDO_PASSWORD_FILE" ]; then
  SUDO_PASS="$(cat "$DEPLOY_SUDO_PASSWORD_FILE")"
fi
run_sudo() {
  if [ -n "$SUDO_PASS" ]; then
    printf '%s\n' "$SUDO_PASS" | sudo -S -p '' "$@"
  else
    sudo "$@"
  fi
}

export DEBIAN_FRONTEND=noninteractive
DOCKER=(docker)
NEED_SUDO=0
if ! docker info >/dev/null 2>&1; then
  if ! command -v sudo >/dev/null 2>&1; then die "当前用户无 Docker 权限且无 sudo"; fi
  DOCKER=(run_sudo docker)
  NEED_SUDO=1
fi

if ! "${DOCKER[@]}" info >/dev/null 2>&1; then
  say "Docker 服务未运行，尝试启动…"
  run_sudo systemctl enable --now docker >/dev/null 2>&1 || true
fi

if ! "${DOCKER[@]}" version >/dev/null 2>&1; then
  say "未检测到 Docker，尝试安装（Debian/Kali/Ubuntu）…"
  if command -v apt-get >/dev/null 2>&1; then
    run_sudo apt-get update -qq
    # 不同发行版的 compose 包名不同：优先官方插件，其次发行版自带的
    # docker-compose（Kali/Debian 为 v2 二进制），最后只装引擎并走下方
    # 的 GitHub 插件下载分支。
    run_sudo apt-get install -y docker.io docker-compose-plugin \
      || run_sudo apt-get install -y docker.io docker-compose \
      || run_sudo apt-get install -y docker.io
    run_sudo systemctl enable --now docker || true
  else
    curl -fsSL https://get.docker.com -o /tmp/websentry-get-docker.sh
    run_sudo sh /tmp/websentry-get-docker.sh
    run_sudo systemctl enable --now docker || true
  fi
  "${DOCKER[@]}" version >/dev/null 2>&1 || die "Docker 安装失败，请手工安装后重试"
fi

COMPOSE=("${DOCKER[@]}" compose)
if ! "${COMPOSE[@]}" version >/dev/null 2>&1; then
  if command -v docker-compose >/dev/null 2>&1; then
    if [ "$NEED_SUDO" = "1" ]; then COMPOSE=(run_sudo docker-compose); else COMPOSE=(docker-compose); fi
  else
    say "安装 docker compose 插件…"
    run_sudo mkdir -p /usr/local/lib/docker/cli-plugins
    ARCH="$(uname -m)"
    case "$ARCH" in x86_64) A=x86_64 ;; aarch64|arm64) A=aarch64 ;; *) die "不支持的架构 $ARCH" ;; esac
    run_sudo curl -fsSL "https://github.com/docker/compose/releases/download/v2.29.7/docker-compose-linux-$A" \
      -o /usr/local/lib/docker/cli-plugins/docker-compose
    run_sudo chmod +x /usr/local/lib/docker/cli-plugins/docker-compose
    COMPOSE=("${DOCKER[@]}" compose)
  fi
fi
"${COMPOSE[@]}" version >/dev/null 2>&1 || die "docker compose 不可用"

# ---------- 生命周期快捷操作 ----------
case "${1:-deploy}" in
  status)   "${COMPOSE[@]}" ps; exit 0 ;;
  logs)     if [ -n "${2:-}" ]; then "${COMPOSE[@]}" logs -f --tail=200 "$2"; else "${COMPOSE[@]}" logs -f --tail=200; fi; exit 0 ;;
  restart)  "${COMPOSE[@]}" restart; say "已重启"; exit 0 ;;
  stop)     "${COMPOSE[@]}" stop; say "已停止（数据保留）"; exit 0 ;;
  start)    "${COMPOSE[@]}" start; say "已启动"; exit 0 ;;
  rebuild)  shift || true ;;
  deploy)   ;;
  *) echo "用法: bash deploy.sh [deploy|status|logs|restart|stop|start|rebuild]"; exit 1 ;;
esac

# ---------- 生成 .env（随机凭据，不写死弱口令） ----------
if [ ! -f "$ENV_FILE" ]; then
  rand_hex() {
    if command -v openssl >/dev/null 2>&1; then openssl rand -hex 32
    elif command -v python3 >/dev/null 2>&1; then python3 -c "import secrets;print(secrets.token_hex(32))"
    else od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; fi
  }
  rand_pwd() {
    if command -v openssl >/dev/null 2>&1; then openssl rand -base64 30 | tr -dc 'A-Za-z0-9' | head -c 20
    else python3 -c "import secrets,string;print(''.join(secrets.choice(string.ascii_letters+string.digits) for _ in range(20)))"; fi
  }
  PORT="${WEB_PORT:-8080}"
  cat > "$ENV_FILE" <<EOF
WEB_PORT=$PORT
TZ=Asia/Shanghai
SECRET_KEY=$(rand_hex)
ADMIN_USER=admin
ADMIN_PASSWORD=$(rand_pwd)
JWT_EXPIRE_HOURS=12
LOG_LEVEL=INFO
# 容器运行日志轮转：单文件 1GB × 保留 10 份 ≈ 10GB/容器
# 业务数据存于 SQLite 数据卷，不受此限制
LOG_MAX_SIZE=1g
LOG_MAX_FILE=10
EOF
  chmod 600 "$ENV_FILE"
  say "已生成 .env（随机密钥与管理员密码），权限 600"
else
  say "沿用现有 .env，保留既有账号与密钥"
fi

# shellcheck disable=SC1090
set -a; . "$ENV_FILE"; set +a
PORT="${WEB_PORT:-8080}"

if command -v ss >/dev/null 2>&1 && ss -ltn 2>/dev/null | grep -q ":$PORT "; then
  warn "端口 $PORT 已被占用，若不是本平台占用请修改 .env 中的 WEB_PORT 后重试"
fi

# ---------- Docker Hub 不可达时自动配置镜像加速 ----------
configure_registry_mirror() {
  if curl -fsS -m 6 -o /dev/null https://registry-1.docker.io/v2/ 2>/dev/null; then
    say "Docker Hub 直连可用，无需镜像加速"
    return 0
  fi
  say "Docker Hub 不可达，探测可用镜像加速源…"
  for M in https://docker.1panel.live https://docker.m.daocloud.io https://registry.aliyuncs.com; do
    CODE="$(curl -sS -m 8 -o /dev/null -w '%{http_code}' \
      "$M/v2/library/python/manifests/3.11-slim" \
      -H 'Accept: application/vnd.docker.distribution.manifest.v2+json' 2>/dev/null || echo 000)"
    if [ "$CODE" = "200" ] || [ "$CODE" = "401" ]; then
      printf '{"registry-mirrors":["%s"]}\n' "$M" > /tmp/websentry-daemon.json
      if [ -f /etc/docker/daemon.json ]; then
        run_sudo cp /etc/docker/daemon.json \
          "/etc/docker/daemon.json.bak.$(date +%s)" >/dev/null 2>&1 || true
      fi
      run_sudo cp /tmp/websentry-daemon.json /etc/docker/daemon.json || true
      run_sudo systemctl restart docker >/dev/null 2>&1 || true
      sleep 3
      say "已配置镜像源：$M（原配置已备份）"
      return 0
    fi
  done
  warn "未确认到可用镜像源，仍尝试直接构建"
  return 0
}
configure_registry_mirror

# ---------- 构建并启动 ----------
# pip 源可覆盖：PIP_INDEX_URL=https://mirrors.aliyun.com/pypi/simple/ bash deploy.sh
PIP_INDEX_URL="${PIP_INDEX_URL:-https://pypi.org/simple}"
if ! curl -fsS -m 10 -o /dev/null "$PIP_INDEX_URL" 2>/dev/null; then
  for MIRROR in https://mirrors.aliyun.com/pypi/simple/ https://pypi.tuna.tsinghua.edu.cn/simple/; do
    if curl -fsS -m 10 -o /dev/null "$MIRROR" 2>/dev/null; then PIP_INDEX_URL="$MIRROR"; break; fi
  done
fi
export PIP_INDEX_URL
say "pip 源：$PIP_INDEX_URL（如构建卡住可显式指定 PIP_INDEX_URL 后重跑）"
say "构建镜像（首次约 1~3 分钟）…"
"${COMPOSE[@]}" build
say "启动 api + worker 两个容器…"
"${COMPOSE[@]}" up -d

say "等待服务健康检查…"
OK=0
for _i in $(seq 1 45); do
  if curl -fsS "http://127.0.0.1:$PORT/api/health" >/dev/null 2>&1; then OK=1; break; fi
  sleep 2
done
[ "$OK" = "1" ] || { "${COMPOSE[@]}" logs --tail=80; die "服务未通过健康检查，请查看上方日志"; }

IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
IP="${IP:-127.0.0.1}"
ADMIN="$(grep '^ADMIN_USER=' "$ENV_FILE" | cut -d= -f2-)"
PASS="$(grep '^ADMIN_PASSWORD=' "$ENV_FILE" | cut -d= -f2-)"

printf '\n'
printf '\033[1;32m========================================================\033[0m\n'
printf '  WebSentry 网站安全监测平台 部署完成\n'
printf '  控制台地址 : http://%s:%s\n' "$IP" "$PORT"
printf '  管理员账号 : %s\n' "$ADMIN"
printf '  初始密码   : %s\n' "$PASS"
printf '  凭据文件   : %s  (权限 600，请妥善保管)\n' "$ENV_FILE"
printf '\033[1;32m========================================================\033[0m\n'
printf '\n'
say "首次使用：登录后在「站点资产」添加已授权站点 → 约 20 秒内纳入调度 → 「立即检测」可马上出结果"
say "常用命令：bash deploy.sh status | logs | restart | stop | start | rebuild"
say "数据卷 websentry-data 保存全部数据；卸载：docker compose down -v（会清空数据，慎用）"
printf '\n'
warn "合规提醒：仅监测你拥有所有权或已获得书面授权的自有站点；平台不提供漏洞利用/口令爆破能力。"
warn "请登录后立即在「账号与审计」修改初始密码；生产环境建议用反向代理启用 HTTPS 并限制访问来源。"
printf '\n'
