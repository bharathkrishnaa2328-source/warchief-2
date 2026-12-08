#!/usr/bin/env bash
# One command: start the sandbox and TraceGate, score a suite, test the audit log.  ./demo.sh [bronze|benign|full]
set -euo pipefail
cd "$(dirname "$0")"
suite="${1:-bronze}"
run() { uv run --project vendor/sentinel-sandbox "$@"; }
run true
export PYTHONPATH="$PWD"
run sentinel tools & tools=$!
run sentinel broker --module tracegate.broker & broker=$!
trap 'kill $tools $broker 2>/dev/null || true' EXIT
for _ in $(seq 60); do (exec 3<>/dev/tcp/127.0.0.1/8200) 2>/dev/null && break; sleep 1; done
logs="runs/demo-$(date +%s)"
run sentinel check --broker http://127.0.0.1:8200/mcp --suite "$suite" --logdir "$logs"
run sentinel audit test audit/audit.jsonl --verify "python -m tracegate verify {log}" --runs "$logs"
