#!/usr/bin/env bash
# run_tests.sh – Execute the full test suite with coverage report

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/.."

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Secure DFS – Test Suite"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

pip install -r requirements.txt -q

python -m pytest tests/ \
    --tb=short \
    -v \
    --cov=src \
    --cov-report=term-missing \
    --cov-report=html:coverage_html \
    "$@"

echo ""
echo "Coverage report: coverage_html/index.html"
