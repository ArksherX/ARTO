#!/usr/bin/env bash
# Moves this installation to the version now in this folder, keeping its agents, stops and record.
#
#   git pull && ./scripts/upgrade.sh
#
# It makes a backup first and deletes nothing. If a step fails, it stops there and the backup is whole.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
BACKUP="backups/before-upgrade-$(date +%Y%m%d-%H%M%S).tar.gz"
MINE=(--filter "label=com.docker.compose.project.working_dir=$ROOT")
DB=""
if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
    DB="$(docker ps -aq "${MINE[@]}" --filter "label=com.docker.compose.service=postgres" | head -1)"
fi

if [[ -n "$DB" ]]; then
    ./scripts/backup.sh "$BACKUP"
    VOLUME="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/lib/postgresql/data"}}{{.Name}}{{end}}{{end}}' "$DB")"
    docker ps -q "${MINE[@]}" | xargs -r docker stop >/dev/null
    if [[ "$VOLUME" == *_arto-db ]]; then
        ./scripts/init_env.sh
    else
        # Before this version the database sat in a volume with no name, which Docker forgets after "down".
        # Its data is copied to a named one. The old volume is left alone.
        docker ps -aq "${MINE[@]}" | xargs -r docker rm >/dev/null
        ./scripts/restore.sh --replace "$BACKUP"
        echo "The old database is still in Docker volume $VOLUME."
    fi
    docker compose -f docker-compose.suite.yml up -d --build
    WAIT=120
else
    ./stop_suite.sh >/dev/null 2>&1 || true
    ./scripts/backup.sh "$BACKUP"
    [[ -x venv/bin/pip ]] && venv/bin/pip install -q -r tessera/requirements.txt -r vestigia/requirements.txt -r verityflux-v2/requirements.txt
    ./launch_suite.sh
    WAIT=30
fi
echo "Waiting for ARTO to answer..."
for _ in $(seq 1 "$WAIT"); do
    up=0
    for port in "${TESSERA_PORT:-8001}" "${VESTIGIA_PORT:-8002}" "${VERITYFLUX_PORT:-8003}"; do
        curl -sf -m 3 "http://127.0.0.1:$port/health" >/dev/null && up=$((up + 1))
    done
    [[ "$up" == 3 ]] && break
    sleep 3
done
python3 scripts/check_setup.py --record || { echo "Something is missing. The backup from before is $BACKUP." >&2; exit 1; }
echo "Upgraded. The backup from before is $BACKUP."
./scripts/users.sh hint
