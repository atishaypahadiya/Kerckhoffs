#!/usr/bin/env bash
# The local-deployment halves (fixtures/PLAN.md; docs/decisions.md D1): starts
# each twin of fixtures/live-shop on 127.0.0.1, on a port the system picks,
# scans it with --live, and stops it. The fixture servers bind 127.0.0.1
# only and are killed on exit, whatever happens. Nothing else is contacted.
# Development and CI (.github/workflows/live.yml).
#
# Usage: bash scripts/live-check.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$ROOT/dist/live"
PIDS=()

cleanup() {
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && wait "$pid" 2>/dev/null || true
  done
}
trap cleanup EXIT

node "$ROOT/scripts/live-check.js" prepare

# The timing lock judges a burst only on a quiet machine (one-minute load
# below half the CPUs). LIVE_QUIET_WAIT seconds (CI sets it) are spent
# waiting for that before the servers start; the lock itself is unchanged.
quiet() { node -e 'const os = require("os"); process.exit(os.loadavg()[0] < os.cpus().length / 2 ? 0 : 1)'; }
waited=0
while [ "$waited" -lt "${LIVE_QUIET_WAIT:-0}" ] && ! quiet; do
  sleep 5
  waited=$((waited + 5))
done
echo "live-check: load $(node -e 'const os = require("os"); console.log(os.loadavg()[0].toFixed(2) + " on " + os.cpus().length + " CPUs")') after waiting ${waited}s"

# Starts one twin in the background and sets PORT to the port it listens on.
# Not called in a subshell, so its pid reaches PIDS and the trap.
start() {
  local twin="$1" log="$WORK/$1.log" pid
  (cd "$WORK/$twin" && exec node server.js) >"$log" 2>&1 &
  pid="$!"
  PIDS+=("$pid")
  PORT=""
  for _ in $(seq 1 100); do
    PORT="$(sed -n 's/^listening \([0-9][0-9]*\)$/\1/p' "$log" | head -n 1)"
    [ -n "$PORT" ] && return 0
    if ! kill -0 "$pid" 2>/dev/null; then echo "live-check: the $twin server exited" >&2; cat "$log" >&2; exit 1; fi
    sleep 0.1
  done
  echo "live-check: the $twin server did not start" >&2
  cat "$log" >&2
  exit 1
}

start vulnerable
VULNERABLE_PORT="$PORT"
start clean
CLEAN_PORT="$PORT"
node "$ROOT/scripts/live-check.js" score "$VULNERABLE_PORT" "$CLEAN_PORT"
