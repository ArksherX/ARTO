#!/bin/bash
set -euo pipefail

ROOT_DIR="${ROOT_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
RUN_DIR="${ROOT_DIR}/run"

# Ports used by suite (defaults)
PORTS="${TESSERA_PORT:-8001},${VESTIGIA_PORT:-8002},${VERITYFLUX_PORT:-8003},8501,8502,8503,${CONSOLE_PORT:-5173}"

# Only stop programs that run from this folder. A leftover pid file, or something else of yours on
# the same port, must never cost you another program.
is_ours() {
  local dir
  dir=$(readlink "/proc/$1/cwd" 2>/dev/null || lsof -a -p "$1" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p')
  [[ "$dir" == "$ROOT_DIR" || "$dir" == "$ROOT_DIR"/* ]]
}

if [[ -d "${RUN_DIR}" ]]; then
  for pidfile in "${RUN_DIR}"/*.pid; do
    [[ -e "$pidfile" ]] || continue
    pid=$(cat "$pidfile" 2>/dev/null || true)
    if [[ -n "${pid:-}" ]] && kill -0 "$pid" 2>/dev/null && is_ours "$pid"; then
      echo "Stopping $(basename "$pidfile" .pid)..."
      kill "$pid" 2>/dev/null || true
    fi
    rm -f "$pidfile"
  done
fi

sleep 1

# Then anything of ours still listening on the suite's ports.
if command -v lsof >/dev/null 2>&1; then
  for pid in $(lsof -t -a -iTCP:"${PORTS}" -sTCP:LISTEN 2>/dev/null | sort -u); do
    if is_ours "$pid"; then
      echo "Stopping leftover process $pid..."
      kill "$pid" 2>/dev/null || true
    else
      echo "Left alone: process $pid uses a suite port but does not run from this folder"
    fi
  done
fi

# If any still running, show status
if command -v lsof >/dev/null 2>&1; then
  echo "Remaining listeners (if any):"
  sleep 1
  lsof -n -P -a -iTCP:"${PORTS}" -sTCP:LISTEN || true
fi
