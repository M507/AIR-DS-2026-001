#!/usr/bin/env bash
# Extract the incident-window slice of every NDJSON stream into derived/window/.
# Read-only against sources. Window: 2026-12-06T18:00:00Z .. 2026-12-07T04:00:00Z
set -u
EV="/root/mcp-server-elasticsearch/air-ds-2026-001-artex-mizan-chain/ELK Logs/ELASTIC-LIVE-20261207/events"
OUT="/root/mcp-server-elasticsearch/air-ds-2026-001-artex-mizan-chain/ELK Logs/investigation/derived/window"
SCRIPT="/root/mcp-server-elasticsearch/air-ds-2026-001-artex-mizan-chain/ELK Logs/investigation/scripts/rg_extract.py"
mkdir -p "$OUT"
REG='"@timestamp":"2026-12-06T(1[89]|2[0-3]):|"@timestamp":"2026-12-07T0[0-3]:'
run() {
  local f="$1"
  local base; base=$(basename "$f" .ndjson)
  python3 "$SCRIPT" "$f" "$REG" "$OUT/$base.window.jsonl" - - \
    > "$OUT/$base.window.log" 2>&1
}
export -f run
export EV OUT SCRIPT REG
ls "$EV"/*.ndjson | xargs -P 4 -I{} bash -c 'run "$@"' _ {}
echo "DONE"
