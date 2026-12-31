#!/bin/bash
set -euo pipefail

# --- CONFIGURATION ---
RUN_MODE=${MODE:-"prod"}
ROOT_DIR="${ROOT_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
SHARED_LOG="${ROOT_DIR}/shared_state/shared_audit.log"
STRICT_MODE="${SUITE_STRICT_MODE:-false}"
RUN_DIR="${ROOT_DIR}/run"

# First run: create this installation's own keys. In strict mode you must provide them yourself.
case "${STRICT_MODE,,}" in true|1|yes) ;; *) "${ROOT_DIR}/scripts/init_env.sh" ;; esac

ENV_FILE="${ROOT_DIR}/.env"
if [[ -f "${ENV_FILE}" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "${ENV_FILE}"
    set +a
fi

# Only this computer can reach the suite. To serve a network, set ARTO_BIND_HOST and put TLS in front.
export ARTO_BIND_HOST="${ARTO_BIND_HOST:-127.0.0.1}"
export TESSERA_PORT="${TESSERA_PORT:-8001}"
# Registering an agent and choosing its tools needs the admin key, so an agent can't do it for itself.
export TESSERA_REQUIRE_REGISTRATION_AUTH="${TESSERA_REQUIRE_REGISTRATION_AUTH:-true}"
export VESTIGIA_PORT="${VESTIGIA_PORT:-8002}"
export VERITYFLUX_PORT="${VERITYFLUX_PORT:-8003}"
export SUITE_AUDIT_LOG="${SUITE_AUDIT_LOG:-$SHARED_LOG}"
# VerityFlux refuses a tool that is not on the agent's list in Tessera, and agents nobody registered.
export VERITYFLUX_REQUIRE_LISTED_TOOLS="${VERITYFLUX_REQUIRE_LISTED_TOOLS:-true}"
export TESSERA_API_BASE="${TESSERA_API_BASE:-http://localhost:${TESSERA_PORT}}"
export VESTIGIA_API_BASE="${VESTIGIA_API_BASE:-http://localhost:${VESTIGIA_PORT}}"
export MLRT_INTEGRATION_ENABLED="${MLRT_INTEGRATION_ENABLED:-true}"
export MLRT_VESTIGIA_INGEST_URL="${MLRT_VESTIGIA_INGEST_URL:-http://localhost:${VESTIGIA_PORT}/events}"
export MLRT_VESTIGIA_API_KEY="${MLRT_VESTIGIA_API_KEY:-${VESTIGIA_API_KEY:-}}"
export VERITYFLUX_POLICY_PATH="${VERITYFLUX_POLICY_PATH:-${ROOT_DIR}/verityflux-v2/config/policy.json}"
export CONSOLE_PORT="${CONSOLE_PORT:-5173}"
SUITE_OLD_DASHBOARDS="${SUITE_OLD_DASHBOARDS:-false}"
export VERITYFLUX_API_BASE="${VERITYFLUX_API_BASE:-http://localhost:${VERITYFLUX_PORT}}"

if [[ "${STRICT_MODE,,}" == "true" || "${STRICT_MODE}" == "1" || "${STRICT_MODE,,}" == "yes" ]]; then
    export TESSERA_SECRET_KEY="${TESSERA_SECRET_KEY:-}"
    export TESSERA_ADMIN_KEY="${TESSERA_ADMIN_KEY:-}"
    export VERITYFLUX_API_KEY="${VERITYFLUX_API_KEY:-}"
    export VERITYFLUX_MCP_TOOL_SECRET="${VERITYFLUX_MCP_TOOL_SECRET:-}"
    export VERITYFLUX_MANIFEST_KEY="${VERITYFLUX_MANIFEST_KEY:-}"
    export VESTIGIA_SECRET_SALT="${VESTIGIA_SECRET_SALT:-}"
fi

mkdir -p "$(dirname "$SUITE_AUDIT_LOG")"
mkdir -p "${RUN_DIR}"

if [[ -f "${ROOT_DIR}/preflight_check.py" ]]; then
    python3 "${ROOT_DIR}/preflight_check.py"
fi

echo "🚀 Launching Suite in [$RUN_MODE] mode..."

if [ "$RUN_MODE" == "demo" ]; then
    echo "🧹 DEMO MODE: Clearing old audit logs for a fresh start..."
    : > "$SUITE_AUDIT_LOG"
else
    echo "🛡️  PROD MODE: Preserving existing audit trail."
    touch "$SUITE_AUDIT_LOG"
fi

source_venv() {
    if [[ -f "${ROOT_DIR}/venv/bin/activate" ]]; then
        # shellcheck disable=SC1091
        source "${ROOT_DIR}/venv/bin/activate"
    elif [[ -f "$1/venv/bin/activate" ]]; then
        # shellcheck disable=SC1091
        source "$1/venv/bin/activate"
    fi
}

resolve_bin() {
    local dir="$1" bin_name="$2"
    if [[ -x "${ROOT_DIR}/venv/bin/${bin_name}" ]]; then
        echo "${ROOT_DIR}/venv/bin/${bin_name}"
    elif [[ -x "${dir}/venv/bin/${bin_name}" ]]; then
        echo "${dir}/venv/bin/${bin_name}"
    else
        command -v "${bin_name}" || true
    fi
}

require_bin() {
    local label="$1" path="$2"
    if [[ -z "${path}" ]]; then
        echo "❌ Missing runtime for ${label}"
        exit 1
    fi
}

start_detached() {
    local name="$1" dir="$2" log="$3" pidfile="$4"
    shift 4
    (
        cd "$dir"
        setsid "$@" >> "$log" 2>&1 < /dev/null &
        echo $! > "$pidfile"
    )
}

wait_for_port() {
    local port="$1" label="$2"
    for _ in $(seq 1 30); do
        if lsof -i :"${port}" -sTCP:LISTEN >/dev/null 2>&1; then
            echo "✅ ${label}"
            return 0
        fi
        sleep 1
    done
    echo "❌ ${label} failed to start"
    return 1
}

TESSERA_DIR="${ROOT_DIR}/tessera"
VESTIGIA_DIR="${ROOT_DIR}/vestigia"
VERITYFLUX_DIR="${ROOT_DIR}/verityflux-v2"
TESSERA_PYTHON="$(resolve_bin "${TESSERA_DIR}" python)"
VESTIGIA_PYTHON="$(resolve_bin "${VESTIGIA_DIR}" python)"
VERITYFLUX_PYTHON="$(resolve_bin "${VERITYFLUX_DIR}" python)"
TESSERA_STREAMLIT="$(resolve_bin "${TESSERA_DIR}" streamlit)"
VESTIGIA_STREAMLIT="$(resolve_bin "${VESTIGIA_DIR}" streamlit)"
VERITYFLUX_STREAMLIT="$(resolve_bin "${VERITYFLUX_DIR}" streamlit)"

require_bin "Tessera Python" "${TESSERA_PYTHON}"
require_bin "Vestigia Python" "${VESTIGIA_PYTHON}"
require_bin "VerityFlux Python" "${VERITYFLUX_PYTHON}"
[[ "${SUITE_OLD_DASHBOARDS}" != true ]] || require_bin "Streamlit" "${TESSERA_STREAMLIT:-${VESTIGIA_STREAMLIT:-${VERITYFLUX_STREAMLIT:-}}}"

echo "Starting Tessera API..."
start_detached "Tessera API" "${TESSERA_DIR}" "${ROOT_DIR}/logs_tessera_api.log" "${RUN_DIR}/tessera_api.pid" "${TESSERA_PYTHON}" api_server.py
echo "Starting Vestigia API..."
start_detached "Vestigia API" "${VESTIGIA_DIR}" "${ROOT_DIR}/logs_vestigia.log" "${RUN_DIR}/vestigia_api.pid" "${VESTIGIA_PYTHON}" api_server.py
echo "Starting VerityFlux API..."
start_detached "VerityFlux API" "${VERITYFLUX_DIR}" "${ROOT_DIR}/logs_verityflux.log" "${RUN_DIR}/verityflux_api.pid" env "PYTHONPATH=${ROOT_DIR}/verityflux-v2" "${VERITYFLUX_PYTHON}" api/v2/main.py

# The older dashboards have no sign-in: whoever opens one acts with the suite's own keys. Only on request.
if [[ "${SUITE_OLD_DASHBOARDS}" == true ]]; then
    echo "Starting Tessera UI..."
    start_detached "Tessera UI" "${TESSERA_DIR}" "${ROOT_DIR}/logs_tessera_ui.log" "${RUN_DIR}/tessera_ui.pid" "${TESSERA_PYTHON}" -m streamlit run web_ui/tessera_dashboard.py --server.headless true --server.address "${ARTO_BIND_HOST}" --server.port 8501
    echo "Starting Vestigia UI..."
    start_detached "Vestigia UI" "${VESTIGIA_DIR}" "${ROOT_DIR}/logs_vestigia_ui.log" "${RUN_DIR}/vestigia_ui.pid" "${VESTIGIA_PYTHON}" -m streamlit run dashboard.py --server.headless true --server.address "${ARTO_BIND_HOST}" --server.port 8502
    echo "Starting VerityFlux UI..."
    start_detached "VerityFlux UI" "${VERITYFLUX_DIR}" "${ROOT_DIR}/logs_verityflux_ui.log" "${RUN_DIR}/verityflux_ui.pid" "${VERITYFLUX_PYTHON}" -m streamlit run ui/streamlit/app.py --server.headless true --server.address "${ARTO_BIND_HOST}" --server.port 8503
fi

# The console needs Node 20 or newer. Without it the rest of the suite still starts.
CONSOLE_DIR="${ROOT_DIR}/frontend"
CONSOLE_NOTE=""
if [[ "${SUITE_CONSOLE:-true}" != "true" ]]; then
    CONSOLE_NOTE="not started (SUITE_CONSOLE=${SUITE_CONSOLE})"
elif ! command -v node >/dev/null 2>&1 || [[ "$(node -p 'process.versions.node.split(".")[0]')" -lt 20 ]]; then
    CONSOLE_NOTE="not started: install Node 20 or newer, then run this again"
elif [[ ! -f "${CONSOLE_DIR}/node_modules/vite/bin/vite.js" ]]; then
    echo "Installing the console (first run only)..."
    # pnpm 11 stops this install, so use your own only when it is 9 or 10.
    case "$(cd / && pnpm --version 2>/dev/null)" in 9.*|10.*) PNPM=(pnpm) ;; *) PNPM=(npx --yes pnpm@10.33.0) ;; esac
    (cd "${CONSOLE_DIR}" && "${PNPM[@]}" install --frozen-lockfile) > "${ROOT_DIR}/logs_console.log" 2>&1 \
        || CONSOLE_NOTE="not started: installing it failed, see logs_console.log"
fi
if [[ -z "${CONSOLE_NOTE}" ]]; then
    echo "Starting console..."
    start_detached "Console" "${CONSOLE_DIR}" "${ROOT_DIR}/logs_console.log" "${RUN_DIR}/console.pid" node node_modules/vite/bin/vite.js --host 127.0.0.1 --port "${CONSOLE_PORT}" --strictPort
fi

echo "Waiting for services..."
wait_for_port "${TESSERA_PORT}" "Tessera API listening on ${TESSERA_PORT}" || exit 1
wait_for_port "${VESTIGIA_PORT}" "Vestigia API listening on ${VESTIGIA_PORT}" || exit 1
wait_for_port "${VERITYFLUX_PORT}" "VerityFlux API listening on ${VERITYFLUX_PORT}" || exit 1
if [[ "${SUITE_OLD_DASHBOARDS}" == true ]]; then
    wait_for_port 8501 "Tessera UI listening on 8501" || exit 1
    wait_for_port 8502 "Vestigia UI listening on 8502" || exit 1
    wait_for_port 8503 "VerityFlux UI listening on 8503" || exit 1
fi

if [[ -z "${CONSOLE_NOTE}" ]]; then
    wait_for_port "${CONSOLE_PORT}" "Console listening on ${CONSOLE_PORT}" || CONSOLE_NOTE="did not start, see logs_console.log"
fi

echo "------------------------------------------------"
if [[ -z "${CONSOLE_NOTE}" ]]; then
    echo "✅ Console:       http://127.0.0.1:${CONSOLE_PORT}"
else
    echo "⚠️  Console:       ${CONSOLE_NOTE}"
fi
if [[ "${SUITE_OLD_DASHBOARDS}" == true ]]; then
    echo "⚠️  Older dashboards, without sign-in: http://localhost:8501, :8502 and :8503"
fi
echo "✅ Tessera API:   http://localhost:${TESSERA_PORT}"
echo "✅ Vestigia API:  http://localhost:${VESTIGIA_PORT}"
echo "✅ VerityFlux API:http://localhost:${VERITYFLUX_PORT}"
echo "✅ Integration:   ${MLRT_INTEGRATION_ENABLED} -> ${MLRT_VESTIGIA_INGEST_URL}"
echo "✅ Shared Audit:  ${SUITE_AUDIT_LOG}"
echo "------------------------------------------------"
"${ROOT_DIR}/scripts/users.sh" hint
