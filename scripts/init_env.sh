#!/usr/bin/env bash
# Creates the keys this installation needs, once. Safe to run again: it only adds what is missing.
# They go into .env in the repo root, readable by you alone. Names are printed, values never are.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
umask 077
touch .env
chmod 600 .env
random() { od -An -v -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
added=()
add() {
    local name="$1" bytes="$2"
    # A value already in your shell or in .env is yours: leave it alone.
    [[ -n "${!name:-}" ]] && return 0
    grep -qE "^(export )?${name}=.+" .env && return 0
    [[ -s .env && -n "$(tail -c1 .env)" ]] && echo >> .env
    printf '%s=%s\n' "${name}" "$(random "${bytes}")" >> .env
    added+=("${name}")
}
add TESSERA_SECRET_KEY 64
add TESSERA_ADMIN_KEY 32
add VESTIGIA_API_KEY 32
add VESTIGIA_SECRET_SALT 32
add VERITYFLUX_API_KEY 32
add VERITYFLUX_MCP_TOOL_SECRET 32
add VERITYFLUX_MANIFEST_KEY 32
add ARTO_DB_PASSWORD 24
if ((${#added[@]})); then echo "Created in .env: ${added[*]}"; else echo "Keys: already set"; fi
