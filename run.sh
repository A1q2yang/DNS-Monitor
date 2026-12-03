#!/bin/sh
# Launch the separately owned collector and web processes together for local use.
set -eu
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
    echo '请先安装：python3 -m venv .venv && .venv/bin/python -m pip install -r requirements.txt' >&2
    exit 1
fi
# Initialize SQLite WAL schema before starting concurrent worker and web processes.
.venv/bin/python -c 'from dnswatch.config import Settings; from dnswatch.db import Database; Database(Settings.from_env().db_path).initialize()'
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
