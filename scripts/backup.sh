#!/usr/bin/env bash
# Copies everything this ARTO installation knows into one file: agents, stopped agents, approvals, sign-in users,
# the record, and the keys that prove the record. Works while ARTO runs. Put it back with scripts/restore.sh.
#
#   ./scripts/backup.sh [FILE.tar.gz]      default: backups/arto-DATE.tar.gz
#
# The file holds your keys. Keep it where you keep passwords, and not only on this computer.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
umask 077
OUT="${1:-backups/arto-$(date +%Y%m%d-%H%M%S).tar.gz}"
[[ -e "$OUT" ]] && { echo "$OUT already exists. Nothing was written." >&2; exit 1; }
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/arto/files" "$(dirname "$OUT")"
FOLDERS=(tessera/data tessera/logs vestigia/data vestigia/logs verityflux-v2/data shared_state)

# The Docker suite keeps its data in PostgreSQL. Ask Docker which container belongs to this folder.
DB=""
if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
    DB="$(docker ps -aq --filter "label=com.docker.compose.service=postgres" \
        --filter "label=com.docker.compose.project.working_dir=$ROOT" | head -1)"
fi

if [[ -n "$DB" ]]; then
    [[ "$(docker inspect -f '{{.State.Running}}' "$DB")" == "true" ]] || { echo "The database is stopped. Start ARTO, then run this again." >&2; exit 1; }
    echo docker > "$WORK/arto/route"
    docker exec "$DB" pg_dump -U arto --clean --if-exists arto > "$WORK/arto/database.sql"
    tail -5 "$WORK/arto/database.sql" | grep -q "database dump complete" || { echo "The database copy is incomplete. No backup was made." >&2; exit 1; }
    # Files the containers wrote belong to root, so a container reads them.
    IMAGE="$(docker inspect -f '{{.Config.Image}}' "$DB")"
    docker run --rm -v "$ROOT:/arto:ro" --entrypoint sh "$IMAGE" -c \
        'cd /arto; for d in "$@"; do [ -d "$d" ] && echo "$d"; done | tar -cf - -T -' sh "${FOLDERS[@]}" | tar -xf - -C "$WORK/arto/files" --no-same-owner
    EVENTS="$(docker exec "$DB" psql -U arto -d arto -Atc 'SELECT count(*) FROM vestigia_events' 2>/dev/null || echo 0)"
else
    echo local > "$WORK/arto/route"
    python3 "$ROOT/scripts/_record.py" copy "$ROOT" "$WORK/arto/files" "${FOLDERS[@]}"
    EVENTS="$(python3 "$ROOT/scripts/_record.py" count "$WORK/arto/files")"
fi
[[ -f .env ]] && cp .env "$WORK/arto/env" || echo "No .env here: this backup has no keys in it."
[[ -f verityflux-v2/config/policy.json ]] && cp verityflux-v2/config/policy.json "$WORK/arto/policy.json"
{ git rev-parse HEAD 2>/dev/null || echo unknown; } > "$WORK/arto/version"
echo "$EVENTS" > "$WORK/arto/events"
(cd "$WORK/arto" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)

tar -czf "$OUT.part" -C "$WORK" arto
"$ROOT/scripts/restore.sh" --check "$OUT.part" >/dev/null || { rm -f "$OUT.part"; echo "The backup could not be read back. Nothing was kept." >&2; exit 1; }
mv "$OUT.part" "$OUT"
echo "Backed up $EVENTS record entries and this installation's keys to $OUT"
echo "It holds your keys: store it like a password, and keep a copy on another computer."
