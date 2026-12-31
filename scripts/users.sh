#!/usr/bin/env bash
# Who can sign in to the console.
#
#   ./scripts/users.sh add --role admin --email you@example.com     asks for a password
#   ./scripts/users.sh list
#   ./scripts/users.sh disable --email them@example.com             and "enable" to undo it
#   ./scripts/users.sh mfa-enroll --email you@example.com           adds a code from an authenticator app
#
# An admin can change things. Without --role admin, a person can look but not manage agents.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[[ $# -gt 0 ]] || { sed -n '2,9p' "$0"; exit 1; }
users() {
    local api=""
    if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
        api="$(docker ps -q --filter "label=com.docker.compose.project.working_dir=$PWD" --filter "label=com.docker.compose.service=verityflux-api" | head -1)"
    fi
    if [[ -n "$api" ]]; then
        local tty=(-i); [[ -t 0 && -t 1 ]] && tty=(-it)
        docker exec "${tty[@]}" "$api" python manage_users.py "$@"
        return
    fi
    if [[ -f .env ]]; then set -a; source .env; set +a; fi
    local python=venv/bin/python
    [[ -x "$python" ]] || python=verityflux-v2/venv/bin/python
    [[ -x "$python" ]] || { echo "ARTO isn't installed or running here. Start it first, then run this again." >&2; return 1; }
    python="$PWD/$python"
    (cd verityflux-v2 && "$python" manage_users.py "$@")
}
if [[ "$1" == hint ]]; then  # used by the launcher and the upgrade: says something only when nobody can sign in
    if list="$(users list 2>/dev/null </dev/null)" && [[ -z "$list" ]]; then
        echo "Nobody can sign in to the console yet. Add yourself:"
        echo "  ./scripts/users.sh add --role admin --email you@example.com"
    fi
    exit 0
fi
users "$@"
