#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-./target/debug/teams}"
MAX_RSS_MB="${MAX_RSS_MB:-250}"
WAIT_SECONDS="${WAIT_SECONDS:-5}"

if [ ! -x "$BIN" ]; then
  echo "Missing executable: $BIN" >&2
  exit 1
fi

"$BIN" --demo >/dev/null 2>&1 &
PID=$!
cleanup() {
  if kill -0 "$PID" 2>/dev/null; then
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

sleep "$WAIT_SECONDS"

if ! kill -0 "$PID" 2>/dev/null; then
  echo "Smoke test failed: $BIN exited within ${WAIT_SECONDS}s" >&2
  exit 1
fi

RSS_KB=0
if [ -r "/proc/$PID/smaps_rollup" ]; then
  RSS_KB=$(awk '/^Rss:/ {print $2; exit}' "/proc/$PID/smaps_rollup")
elif [ -r "/proc/$PID/status" ]; then
  RSS_KB=$(awk '/^VmRSS:/ {print $2; exit}' "/proc/$PID/status")
fi

RSS_MB=$((RSS_KB / 1024))
echo "SMOKE_OK pid=$PID rss_mb=$RSS_MB budget_mb=$MAX_RSS_MB"

if [ "$RSS_MB" -gt "$MAX_RSS_MB" ]; then
  echo "RSS budget exceeded: ${RSS_MB} MB > ${MAX_RSS_MB} MB" >&2
  exit 1
fi
