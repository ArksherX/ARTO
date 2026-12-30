#!/usr/bin/env bash
# Puts a backup made by scripts/backup.sh into this ARTO folder.
#
#   ./scripts/restore.sh FILE.tar.gz              into an empty installation
#   ./scripts/restore.sh --replace FILE.tar.gz    over an installation that already holds data
#   ./scripts/restore.sh --check FILE.tar.gz      only checks that the file is whole
#
# Stop ARTO first. What was here before is moved to before-restore-DATE, not deleted.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE=fresh
case "${1:-}" in --replace) MODE=replace; shift ;; --check) MODE=check; shift ;; esac
FILE="${1:-}"
[[ -f "$FILE" ]] || { sed -n '2,8p' "$0"; exit 1; }
FILE="$(realpath "$FILE")"
cd "$ROOT"
umask 077
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
python3 "$ROOT/scripts/_record.py" unpack "$FILE" "$WORK"
B="$WORK/arto"
[[ -f "$B/SHA256SUMS" ]] || { echo "This is not an ARTO backup." >&2; exit 1; }
(cd "$B" && sha256sum --quiet -c SHA256SUMS) || { echo "This backup is damaged. Nothing was changed." >&2; exit 1; }
ROUTE="$(cat "$B/route")"
echo "Backup is whole: $(cat "$B/events") record entries, made by ${ROUTE} installation at version $(cut -c1-7 "$B/version")"
[[ "$MODE" == check ]] && exit 0

for port in "${TESSERA_PORT:-8001}" "${VESTIGIA_PORT:-8002}" "${VERITYFLUX_PORT:-8003}"; do
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then echo "ARTO is running (port $port). Stop it first, then run this again." >&2; exit 1; fi
done
PROJECT="${COMPOSE_PROJECT_NAME:-$(basename "$ROOT" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')}"
compose() { docker compose -f docker-compose.suite.yml "$@"; }
HOLDS=()
for f in .env tessera/data vestigia/data verityflux-v2/data; do [[ -s "$f" || ( -d "$f" && -n "$(ls -A "$f" 2>/dev/null)" ) ]] && HOLDS+=("$f"); done
if [[ "$ROUTE" == docker ]]; then
    docker info >/dev/null 2>&1 || { echo "This backup came from the Docker suite, and Docker isn't available here." >&2; exit 1; }
    [[ -n "$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT" --filter "label=com.docker.compose.volume=arto-db")" ]] && HOLDS+=("the database")
fi
if [[ "$MODE" == fresh && ${#HOLDS[@]} -gt 0 ]]; then
    echo "This installation already holds: ${HOLDS[*]}. To replace it, use --replace." >&2; exit 1
fi

OLD="before-restore-$(date +%Y%m%d-%H%M%S)"
mkdir "$OLD"
if [[ "$ROUTE" == docker ]]; then
    # Files the containers wrote belong to root, so a container moves them.
    docker run --rm -v "$ROOT:/arto" --entrypoint sh postgres:16-alpine -c \
        'cd /arto; for d in tessera/data tessera/logs vestigia/data vestigia/logs verityflux-v2/data shared_state; do [ -e "$d" ] && mkdir -p "$1/$(dirname "$d")" && mv "$d" "$1/$d"; done; true' sh "$OLD"
else
    for d in tessera/data tessera/logs vestigia/data vestigia/logs verityflux-v2/data shared_state; do
        if [[ -e "$d" ]]; then mkdir -p "$OLD/$(dirname "$d")"; mv "$d" "$OLD/$d"; fi
    done
fi
[[ -f .env ]] && mv .env "$OLD/.env"
cp -r "$B/files/." "$ROOT/"
[[ -f "$B/env" ]] && cp "$B/env" .env && chmod 600 .env
if [[ -f "$B/policy.json" ]]; then
    [[ -f verityflux-v2/config/policy.json ]] && cp verityflux-v2/config/policy.json "$OLD/policy.json"
    cp "$B/policy.json" verityflux-v2/config/policy.json
fi
# A record made without a key must go on being checked without one. See init_env.sh.
[[ "$(cat "$B/events")" -gt 0 ]] && ARTO_HAS_RECORD=true || ARTO_HAS_RECORD=false
ARTO_HAS_RECORD="$ARTO_HAS_RECORD" ./scripts/init_env.sh

if [[ "$ROUTE" == docker ]]; then
    compose up -d --wait postgres
    db() { compose exec -T postgres psql -q -U arto -v ON_ERROR_STOP=1 "$@"; }
    if [[ "$MODE" == replace ]] && [[ "$(db -d arto -Atc "SELECT to_regclass('public.vestigia_events') IS NOT NULL")" == t ]]; then
        compose exec -T postgres pg_dump -U arto arto > "$OLD/database.sql"
    fi
    # The database keeps the password it was created with; make it the one in .env.
    PASSWORD="$(grep -E '^(export )?ARTO_DB_PASSWORD=' .env | tail -1 | cut -d= -f2- | tr -d "\"'")"
    printf "ALTER USER arto PASSWORD '%s';\n" "${PASSWORD//\'/\'\'}" | db -d arto
    db -d postgres -c 'DROP DATABASE arto' -c 'CREATE DATABASE arto'
    db -d arto < "$B/database.sql" >/dev/null
    NOW="$(db -d arto -Atc 'SELECT count(*) FROM vestigia_events')"
    [[ "$NOW" == "$(cat "$B/events")" || "$NOW" -gt "$(cat "$B/events")" ]] || { echo "Only $NOW record entries came back. What was here before is in $OLD." >&2; exit 1; }
    START="docker compose -f docker-compose.suite.yml up -d"
else
    START="./launch_suite.sh"
fi
echo "Restored. What was here before is in $OLD (it can hold keys)."
echo "Start ARTO with: $START"
echo "Then check it:   python3 scripts/check_setup.py --record"
