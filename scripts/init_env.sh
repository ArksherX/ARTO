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
# Is there a Docker database here from before the data had a named volume?
old_database() {
    [[ -n "${ARTO_HAS_RECORD:-}" ]] && return 1  # restore.sh is moving it now
    command -v docker >/dev/null && docker info >/dev/null 2>&1 || return 1
    local db
    db="$(docker ps -aq --filter "label=com.docker.compose.service=postgres" --filter "label=com.docker.compose.project.working_dir=$PWD" | head -1)"
    [[ -n "$db" ]] && ! docker inspect -f '{{range .Mounts}}{{.Name}} {{end}}' "$db" | grep -q "_arto-db "
}
# A record that was started without a key can only be checked without one: adding a key now would make every old
# entry look changed. Keep such a record as it is, and say so in .env.
has_record() {
    [[ "${ARTO_HAS_RECORD:-}" == true ]] && return 0
    grep -q "^ARTO_RECORD_WITHOUT_KEY=true" .env && return 0  # decided on an earlier run
    [[ -s vestigia/data/vestigia_ledger.json ]] || old_database
}
if [[ -z "${VESTIGIA_SECRET_SALT:-}" ]] && ! grep -qE "^(export )?VESTIGIA_SECRET_SALT=.+" .env && has_record; then
    if ! grep -qE "^(export )?VESTIGIA_SECRET_SALT=" .env; then
        [[ -s .env && -n "$(tail -c1 .env)" ]] && echo >> .env
        echo "VESTIGIA_SECRET_SALT=" >> .env
    fi
    grep -q "^ARTO_RECORD_WITHOUT_KEY=" .env || echo "ARTO_RECORD_WITHOUT_KEY=true" >> .env
    echo "Your record was started without a key, so it stays without one. See docs/upgrade-and-backup.md."
else
    add VESTIGIA_SECRET_SALT 32
fi
add TESSERA_SECRET_KEY 64
add TESSERA_ADMIN_KEY 32
add VESTIGIA_API_KEY 32
add VERITYFLUX_API_KEY 32
add VERITYFLUX_MCP_TOOL_SECRET 32
add VERITYFLUX_MANIFEST_KEY 32
add VERITYFLUX_JWT_SECRET 32  # signs console sign-ins
add ARTO_DB_PASSWORD 24
# Which layout the Docker data is in. An older database must be moved first, so it is not marked as moved here.
if [[ -z "${ARTO_DATA_LAYOUT:-}" ]] && ! grep -q "^ARTO_DATA_LAYOUT=" .env; then
    if old_database; then
        echo "The Docker database here is from an older version. Run ./scripts/upgrade.sh before starting the Docker suite."
    else
        echo "ARTO_DATA_LAYOUT=2" >> .env
    fi
fi
if ((${#added[@]})); then echo "Created in .env: ${added[*]}"; else echo "Keys: already set"; fi
