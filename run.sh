#!/bin/sh
# Manage the collector (worker) and web (serve) processes.
# Usage: sh run.sh [start|stop|restart|status|foreground] [serve args...]
set -eu
cd "$(dirname "$0")"

if [ ! -x .venv/bin/python ]; then
    echo '请先安装：python3 -m venv .venv && .venv/bin/python -m pip install -r requirements.txt' >&2
    exit 1
fi

PID_DIR="data"
WEB_PID="$PID_DIR/web.pid"
WORKER_PID="$PID_DIR/worker.pid"
WEB_LOG="$PID_DIR/web.log"
WORKER_LOG="$PID_DIR/worker.log"

is_running() {
    [ -f "$1" ] || return 1
    pid=$(cat "$1" 2>/dev/null || true)
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

init_db() {
    mkdir -p "$PID_DIR"
    .venv/bin/python -c 'from dnswatch.config import Settings; from dnswatch.db import Database; Database(Settings.from_env().db_path).initialize()'
}

stop_one() {
    name=$1
    pidfile=$2
    if is_running "$pidfile"; then
        pid=$(cat "$pidfile")
        kill "$pid" 2>/dev/null || true
        i=0
        while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 20 ]; do
            sleep 0.2
            i=$((i + 1))
        done
        if kill -0 "$pid" 2>/dev/null; then
            kill -9 "$pid" 2>/dev/null || true
        fi
        echo "$name 已停止 (PID $pid)"
    fi
    rm -f "$pidfile"
}

cmd_stop() {
    stop_one "Web" "$WEB_PID"
    stop_one "Worker" "$WORKER_PID"
}

cmd_status() {
    if is_running "$WEB_PID"; then
        echo "Web:    运行中 (PID $(cat "$WEB_PID"))"
    else
        echo "Web:    未运行"
    fi
    if is_running "$WORKER_PID"; then
        echo "Worker: 运行中 (PID $(cat "$WORKER_PID"))"
    else
        echo "Worker: 未运行"
    fi
}

cmd_start() {
    init_db
    if is_running "$WORKER_PID"; then
        echo "Worker 已在运行 (PID $(cat "$WORKER_PID"))"
    else
        nohup .venv/bin/python -m dnswatch worker </dev/null >>"$WORKER_LOG" 2>&1 &
        echo $! >"$WORKER_PID"
    fi
    if is_running "$WEB_PID"; then
        echo "Web 已在运行 (PID $(cat "$WEB_PID"))"
    else
        nohup .venv/bin/python -m dnswatch serve "$@" </dev/null >>"$WEB_LOG" 2>&1 &
        echo $! >"$WEB_PID"
    fi
    sleep 1
    if ! is_running "$WEB_PID" || ! is_running "$WORKER_PID"; then
        echo "启动失败，请查看日志：$WEB_LOG / $WORKER_LOG" >&2
        cmd_status >&2
        exit 1
    fi
    echo "DNS Monitor 已在后台启动"
    cmd_status
    echo "日志：$WEB_LOG | $WORKER_LOG"
}

cmd_foreground() {
    init_db
    .venv/bin/python -m dnswatch worker &
    dnswatch_worker_pid=$!
    cleanup() {
        kill "$dnswatch_worker_pid" 2>/dev/null || true
        wait "$dnswatch_worker_pid" 2>/dev/null || true
    }
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    .venv/bin/python -m dnswatch serve "$@"
}

action="${1:-start}"
case "$action" in
    start)
        [ $# -gt 0 ] && shift
        cmd_start "$@"
        ;;
    stop)
        cmd_stop
        ;;
    restart)
        [ $# -gt 0 ] && shift
        cmd_stop
        cmd_start "$@"
        ;;
    status)
        cmd_status
        ;;
    foreground)
        [ $# -gt 0 ] && shift
        cmd_foreground "$@"
        ;;
    *)
        # Backward compatibility: `sh run.sh --port 8765` starts in background with args.
        cmd_start "$@"
        ;;
esac
