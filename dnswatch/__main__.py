"""CLI entry point: python -m dnswatch [serve|worker|scan|backup]."""

import argparse
import asyncio
import ipaddress
import logging
import sys
from pathlib import Path

from .config import Settings
from .db import Database


def main():
    parser = argparse.ArgumentParser(description="DNS Monitor · 企业 DNS 安全监控")
    sub = parser.add_subparsers(dest="command", required=True)
    web = sub.add_parser("serve", help="启动 Web 管理页面")
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=8765)
    sub.add_parser("worker", help="启动独立定时采集进程")
    scan = sub.add_parser("scan", help="扫描全部启用目标，或指定目标")
    scan.add_argument("--target", type=int)
    backup = sub.add_parser("backup", help="在线一致性备份 SQLite（包含 WAL 中已提交数据）")
    backup.add_argument("destination", type=Path)
    args = parser.parse_args()
    settings = Settings.from_env()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    database = Database(settings.db_path)
    database.initialize()
    if args.command == "serve":
        import uvicorn
        from .web import create_app
        try:
            local = args.host == "localhost" or ipaddress.ip_address(args.host).is_loopback
        except ValueError:
            local = False
        if not local and not settings.cookie_secure:
            parser.error("对外监听必须通过 HTTPS 反向代理并设置 DNSWATCH_COOKIE_SECURE=1，同时配置 DNSWATCH_ALLOWED_HOSTS；或改为只绑定 127.0.0.1")
        uvicorn.run(create_app(settings), host=args.host, port=args.port, proxy_headers=False)
    elif args.command in {"worker", "scan"}:
        if sys.platform == "win32":
            asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
        from .service import run_worker
        if args.command == "scan":
            targets = database.list_config("targets")
            selected = [target for target in targets if target["id"] == args.target] if args.target else [target for target in targets if target["enabled"]]
            if not selected:
                parser.error("没有可扫描的目标，请先在管理页面添加目标")
            for target in selected:
                database.enqueue(target["id"], "manual")
            if database.worker_status()["online"]:
                print("扫描已入队，由正在运行的 Worker 执行。")
                return
        try:
            asyncio.run(run_worker(database, settings, once=args.command == "scan", schedule=args.command != "scan"))
        except KeyboardInterrupt:
            pass
        except RuntimeError as exc:
            parser.exit(1, f"{exc}\n")
    elif args.command == "backup":
        if args.destination.exists():
            parser.error("备份文件已存在，请使用新文件名")
        database.backup(args.destination)
        print(f"数据库已备份：{args.destination.resolve()}")


if __name__ == "__main__":
    main()
