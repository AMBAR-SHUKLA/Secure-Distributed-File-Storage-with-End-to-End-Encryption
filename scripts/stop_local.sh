#!/usr/bin/env bash
# stop_local.sh – Kill all DFS processes started by start_local.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_DIR="$(cd "$SCRIPT_DIR/.." && pwd)/.pids"

GREEN='\033[0;32m'; YELLOW='\033[0;33m'; RESET='\033[0m'

if [ ! -d "$PID_DIR" ] || [ -z "$(ls -A "$PID_DIR" 2>/dev/null)" ]; then
    echo -e "${YELLOW}No running processes found.${RESET}"
    exit 0
fi

echo "Stopping Secure DFS processes…"
for f in "$PID_DIR"/*.pid; do
    name=$(basename "$f" .pid)
    pid=$(cat "$f")
    if kill "$pid" 2>/dev/null; then
        echo -e "  ${GREEN}✓${RESET} Stopped $name (PID $pid)"
    else
        echo "  ⚠  $name (PID $pid) was not running"
    fi
    rm -f "$f"
done

echo -e "${GREEN}All processes stopped.${RESET}"
