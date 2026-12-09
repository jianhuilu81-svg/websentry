"""监测调度进程入口（docker compose 的 worker 服务）。"""
from app.monitor.engine import start

if __name__ == "__main__":
    start()
