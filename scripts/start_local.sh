#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# start_local.sh  –  Starts all 5 storage nodes + the API server locally
#                    (no Docker required – pure Python processes)
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT="$(cd "$SCRIPT_DIR/.." && pwd)"
PID_DIR="$PROJECT/.pids"
LOG_DIR="$PROJECT/logs"

mkdir -p "$PID_DIR" "$LOG_DIR"

# ── Colours ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'
BOLD='\033[1m'; RESET='\033[0m'

echo -e "${BOLD}${CYAN}"
echo " ╔══════════════════════════════════════════════╗"
echo " ║   Secure DFS – Local Startup                 ║"
echo " ╚══════════════════════════════════════════════╝"
echo -e "${RESET}"

cd "$PROJECT"

# ── Check virtual env / deps ──────────────────────────────────────────────────
if ! python -c "import flask" 2>/dev/null; then
    echo -e "${CYAN}Installing dependencies…${RESET}"
    pip install -r requirements.txt -q
fi

# ── Kill existing processes ───────────────────────────────────────────────────
if ls "$PID_DIR"/*.pid 2>/dev/null | head -1 | grep -q .; then
    echo -e "${CYAN}Stopping existing processes…${RESET}"
    for f in "$PID_DIR"/*.pid; do
        pid=$(cat "$f")
        kill "$pid" 2>/dev/null || true
    done
    rm -f "$PID_DIR"/*.pid
    sleep 1
fi

# ── Start 5 storage nodes ─────────────────────────────────────────────────────
for i in 1 2 3 4 5; do
    PORT=$((5000 + i))
    STORAGE="$PROJECT/data/shards/node$i"
    mkdir -p "$STORAGE"
    LOG="$LOG_DIR/node$i.log"

    python servers/node_server.py \
        --node-id "$i" \
        --port "$PORT" \
        --storage-dir "$STORAGE" \
        > "$LOG" 2>&1 &

    echo $! > "$PID_DIR/node$i.pid"
    echo -e "  ${GREEN}✓${RESET} Node $i  →  port $PORT  (log: logs/node$i.log)"
done

sleep 2

# ── Start API server ──────────────────────────────────────────────────────────
mkdir -p "$PROJECT/metadata"
python servers/api_server.py > "$LOG_DIR/api.log" 2>&1 &
echo $! > "$PID_DIR/api.pid"
echo -e "  ${GREEN}✓${RESET} API Server  →  port 5000  (log: logs/api.log)"

sleep 2

# ── Health check ──────────────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}Health checks:${RESET}"
for i in 1 2 3 4 5; do
    PORT=$((5000 + i))
    if curl -sf "http://localhost:$PORT/health" > /dev/null 2>&1; then
        echo -e "  ${GREEN}✓${RESET} Node $i  (port $PORT) – online"
    else
        echo -e "  ${RED}✗${RESET} Node $i  (port $PORT) – not responding"
    fi
done

if curl -sf "http://localhost:5000/" > /dev/null 2>&1; then
    echo -e "  ${GREEN}✓${RESET} API Server (port 5000) – online"
else
    echo -e "  ${RED}✗${RESET} API Server (port 5000) – not responding"
fi

echo ""
echo -e "${BOLD}${GREEN}System is ready!${RESET}"
echo ""
echo "  Upload a file : python cli/dfs_cli.py upload <path>"
echo "  List files    : python cli/dfs_cli.py list"
echo "  Node status   : python cli/dfs_cli.py nodes"
echo "  Stop all      : bash scripts/stop_local.sh"
echo ""
