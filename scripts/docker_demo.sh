#!/usr/bin/env bash
# docker_demo.sh – Build, start, exercise, and teardown the Docker stack.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/.."

GREEN='\033[0;32m'; CYAN='\033[0;36m'; YELLOW='\033[0;33m'
RED='\033[0;31m'; BOLD='\033[1m'; RESET='\033[0m'

info()  { echo -e "${CYAN}  ▶ $*${RESET}"; }
ok()    { echo -e "${GREEN}  ✓ $*${RESET}"; }
warn()  { echo -e "${YELLOW}  ⚠ $*${RESET}"; }
err()   { echo -e "${RED}  ✗ $*${RESET}"; exit 1; }
title() { echo -e "\n${BOLD}${CYAN}━━━ $* ━━━${RESET}\n"; }

title "Secure DFS – Docker Demo"

# ── Build ─────────────────────────────────────────────────────────────────────
info "Building Docker images…"
docker-compose build --quiet
ok "Images built"

# ── Start ─────────────────────────────────────────────────────────────────────
info "Starting all containers…"
docker-compose up -d
ok "Containers started"

# ── Wait for health ───────────────────────────────────────────────────────────
title "Waiting for services to be healthy"
MAX_WAIT=60
WAITED=0
while true; do
  HEALTHY=$(docker-compose ps --format json 2>/dev/null | \
            python3 -c "import sys,json; data=sys.stdin.read().strip()
items = []
for line in data.splitlines():
    try: items.append(json.loads(line))
    except: pass
print(sum(1 for i in items if i.get('Health','')=='healthy' or i.get('State','')=='running'))" 2>/dev/null || echo 0)
  if [ "$HEALTHY" -ge 6 ]; then
    ok "All 6 services healthy"
    break
  fi
  if [ "$WAITED" -ge "$MAX_WAIT" ]; then
    warn "Timeout waiting – continuing anyway"
    break
  fi
  echo -n "."
  sleep 2
  WAITED=$((WAITED+2))
done

sleep 3

# ── Smoke tests ───────────────────────────────────────────────────────────────
title "Smoke Tests"

# Health checks
for PORT in 5001 5002 5003 5004 5005; do
  if curl -sf "http://localhost:$PORT/health" >/dev/null; then
    ok "Node port $PORT – healthy"
  else
    warn "Node port $PORT – not responding"
  fi
done

if curl -sf "http://localhost:5000/" >/dev/null; then
  ok "API server – healthy"
else
  err "API server not responding"
fi

# ── Upload / Download / Verify ────────────────────────────────────────────────
title "End-to-End File Test"

# Create a test file
TEST_FILE=$(mktemp /tmp/dfs_test_XXXXXX.txt)
echo "Secure DFS Docker test — $(date)" > "$TEST_FILE"
echo "AES-256-GCM + Shamir SSS + Reed-Solomon + Merkle Tree" >> "$TEST_FILE"
info "Test file: $TEST_FILE"

# Upload
info "Uploading…"
UPLOAD_RESP=$(curl -sf -X POST \
  -F "file=@${TEST_FILE};filename=test.txt" \
  "http://localhost:5000/api/upload")
FILE_ID=$(echo "$UPLOAD_RESP" | python3 -c "import sys,json; print(json.load(sys.stdin)['file_id'])")
ok "Uploaded → file_id: $FILE_ID"

# Verify
info "Verifying shards…"
VERIFY=$(curl -sf "http://localhost:5000/api/verify/$FILE_ID")
IS_OK=$(echo "$VERIFY" | python3 -c "import sys,json; print(json.load(sys.stdin).get('ok',False))")
if [ "$IS_OK" = "True" ]; then
  ok "Merkle verification passed"
else
  warn "Merkle verification returned unexpected result"
fi

# Download
info "Downloading…"
DOWNLOAD_PATH=$(mktemp /tmp/dfs_download_XXXXXX.txt)
curl -sf "http://localhost:5000/api/download/$FILE_ID" -o "$DOWNLOAD_PATH"
if diff -q "$TEST_FILE" "$DOWNLOAD_PATH" >/dev/null 2>&1; then
  ok "Downloaded file matches original ✓"
else
  err "Downloaded file does NOT match original!"
fi

# List files
info "File listing…"
COUNT=$(curl -sf "http://localhost:5000/api/files" | \
        python3 -c "import sys,json; print(json.load(sys.stdin)['count'])")
ok "$COUNT file(s) in store"

# Stats
info "System stats…"
curl -sf "http://localhost:5000/api/stats" | \
  python3 -c "import sys,json; d=json.load(sys.stdin);
print(f'  Files: {d[\"files_stored\"]}  Nodes online: {d[\"nodes_online\"]}/{d[\"nodes_total\"]}')"

# Cleanup test files
rm -f "$TEST_FILE" "$DOWNLOAD_PATH"

# ── Teardown option ───────────────────────────────────────────────────────────
title "Done"
ok "Docker demo completed successfully!"
echo ""
echo "  Dashboard : http://localhost:5000"
echo "  API docs  : http://localhost:5000/"
echo ""
echo "  Stop stack: docker-compose down -v"
echo ""
