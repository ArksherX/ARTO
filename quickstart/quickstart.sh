#!/usr/bin/env bash
# One-command VerityFlux quickstart. Builds VerityFlux, runs the crescendo
# attack against the sample agent, and exits with the demo's result.
set -euo pipefail
cd "$(dirname "$0")"
# VerityFlux rejects unauthenticated calls. Use the caller's key if set, else a throwaway one for
# this run only (it lives in this process's environment and is never written to disk).
export VERITYFLUX_API_KEY="${VERITYFLUX_API_KEY:-qs-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')}"
exec docker compose up --build --abort-on-container-exit --exit-code-from demo
