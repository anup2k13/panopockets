#!/usr/bin/env bash
# PanoPockets one-command local development launcher.
# Starts:
#   1. Executable Contract & Failure-Simulation Sandbox
#   2. Local TUF-Lite Control Plane Server
#   3. Always-On Local Daemon (per-boot 256-bit IPC token via env, never CLI args)
#   4. Locked React + A2UI Vite Dev Server
#   5. (Optional, --with-tray) Desktop Menu Bar / System Tray companion
#
# Shuts down all child processes cleanly on SIGINT, SIGTERM, or EXIT.

set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PANOPOCKETS_PYTHON:-$REPO_ROOT/.venv/bin/python}"

SANDBOX_HOST="${PANOPOCKETS_SANDBOX_HOST:-127.0.0.1}"
AUTH_PORT="${PANOPOCKETS_AUTH_PORT:-8791}"
WORKFRONT_PORT="${PANOPOCKETS_WORKFRONT_PORT:-8792}"
DEEPAGENT_PORT="${PANOPOCKETS_DEEPAGENT_PORT:-8793}"
CONTROL_PLANE_HOST="${PANOPOCKETS_CP_HOST:-127.0.0.1}"
CONTROL_PLANE_PORT="${PANOPOCKETS_CP_PORT:-8780}"
DAEMON_HOST="${PANOPOCKETS_DAEMON_HOST:-127.0.0.1}"
DAEMON_PORT="${PANOPOCKETS_DAEMON_PORT:-8765}"
UI_HOST="${PANOPOCKETS_UI_HOST:-127.0.0.1}"
UI_PORT="${PANOPOCKETS_UI_PORT:-5173}"

WITH_TRAY=0
NO_UI=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: scripts/dev_all.sh [OPTIONS]

Options:
  --with-tray    Also launch desktop/tray.py (auto-selects GUI or headless)
  --no-ui        Do not start the Vite UI dev server
  --dry-run      Print startup plan and verify prerequisites without launching
  -h, --help     Show this help message

Environment overrides (all default to strict loopback 127.0.0.1):
  PANOPOCKETS_PYTHON          Path to venv Python (default: .venv/bin/python)
  PANOPOCKETS_AUTH_PORT       Mock Automation Auth port (default: 8791)
  PANOPOCKETS_WORKFRONT_PORT  Mock Workfront API port (default: 8792)
  PANOPOCKETS_DEEPAGENT_PORT  Mock DeepAgent Server port (default: 8793)
  PANOPOCKETS_CP_PORT         Control plane port (default: 8780)
  PANOPOCKETS_DAEMON_PORT     Daemon IPC port (default: 8765)
  PANOPOCKETS_UI_PORT         Vite dev UI port (default: 5173)
  PANOPOCKETS_KEYSTORE        "os" (default) or "memory" for headless dev
  PANOPOCKETS_VAULT_DIR       Override vault root directory (default: ~/.panopockets)
  PANOPOCKETS_RUNTIME_DIR     Override runtime dir for TUF keys/lockfile (temp dir if unset)
  PANOPOCKETS_CP_KEYS_DIR     Override persistent TUF-Lite control-plane keys directory
  PANOPOCKETS_POLL_TICK_SECONDS  Background Workfront poll scheduler tick (default: 5)
  PANOPOCKETS_CP_REFRESH_SECONDS Background control-plane refresh interval (default: 60)
  PANOPOCKETS_ALLOW_LIVE_MODELS  Set to 1 to keep COPILOT_CLI_PATH/PANOPOCKETS_GATEWAY_* (default: 0, synthetic-only)
  NO_PROXY                    Automatically includes 127.0.0.1,localhost,::1
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-tray) WITH_TRAY=1; shift ;;
    --no-ui) NO_UI=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

# Ensure loopback hosts are excluded from any corporate HTTPS proxy.
if [[ -n "${NO_PROXY:-}" ]]; then
  export NO_PROXY="${NO_PROXY},127.0.0.1,localhost,::1"
else
  export NO_PROXY="127.0.0.1,localhost,::1"
fi
export no_proxy="$NO_PROXY"
export PYTHONUNBUFFERED=1

# Ensure only strict loopback hosts are permitted in dev launcher.
for host_check in "$SANDBOX_HOST" "$CONTROL_PLANE_HOST" "$DAEMON_HOST" "$UI_HOST"; do
  case "$host_check" in
    127.0.0.1|localhost|::1) ;;
    *)
      echo "error: dev_all.sh permits loopback hosts only (got '$host_check')" >&2
      exit 2
      ;;
  esac
done

PIDS=()
NAMES=()
CLEANING_UP=0
OWNED_RUNTIME_DIR=""

format_url_host() {
  local h="$1"
  if [[ "$h" == *:* ]]; then
    printf '[%s]' "$h"
  else
    printf '%s' "$h"
  fi
}

SANDBOX_URL_HOST="$(format_url_host "$SANDBOX_HOST")"
CP_URL_HOST="$(format_url_host "$CONTROL_PLANE_HOST")"
DAEMON_URL_HOST="$(format_url_host "$DAEMON_HOST")"
UI_URL_HOST="$(format_url_host "$UI_HOST")"

build_allowed_origins() {
  local primary="http://${UI_URL_HOST}:${UI_PORT}"
  local origins="$primary"
  if [[ "$UI_HOST" == "127.0.0.1" ]]; then
    origins="${origins},http://localhost:${UI_PORT}"
  elif [[ "$UI_HOST" == "localhost" ]]; then
    origins="${origins},http://127.0.0.1:${UI_PORT}"
  fi
  if [[ -n "${PANOPOCKETS_ALLOWED_ORIGINS:-}" ]]; then
    origins="${origins},${PANOPOCKETS_ALLOWED_ORIGINS}"
  fi
  printf '%s' "$origins"
}

cleanup() {
  local exit_code=$?
  if [[ "$CLEANING_UP" -eq 1 ]]; then
    return
  fi
  CLEANING_UP=1
  trap - EXIT INT TERM

  if [[ "${#PIDS[@]}" -gt 0 ]]; then
    echo ""
    echo "[dev_all] Shutting down ${#PIDS[@]} background service(s)..."
    for (( i=${#PIDS[@]}-1; i>=0; i-- )); do
      local pid="${PIDS[$i]}"
      local name="${NAMES[$i]}"
      if kill -0 "$pid" 2>/dev/null; then
        echo "[dev_all] Stopping $name (pid=$pid)"
        kill -TERM "$pid" 2>/dev/null || true
      fi
    done

    local deadline=$((SECONDS + 5))
    while [[ "$SECONDS" -lt "$deadline" ]]; do
      local alive=0
      for pid in "${PIDS[@]}"; do
        if kill -0 "$pid" 2>/dev/null; then
          alive=1
          break
        fi
      done
      [[ "$alive" -eq 0 ]] && break
      sleep 0.2
    done

    for (( i=${#PIDS[@]}-1; i>=0; i-- )); do
      local pid="${PIDS[$i]}"
      if kill -0 "$pid" 2>/dev/null; then
        echo "[dev_all] Force-killing ${NAMES[$i]} (pid=$pid)"
        kill -KILL "$pid" 2>/dev/null || true
      fi
    done
    wait 2>/dev/null || true
  fi

  if [[ -n "$OWNED_RUNTIME_DIR" && -d "$OWNED_RUNTIME_DIR" ]]; then
    rm -rf "$OWNED_RUNTIME_DIR" 2>/dev/null || true
  fi
  exit "$exit_code"
}

trap cleanup EXIT INT TERM

start_service() {
  local name="$1"
  shift
  echo "[dev_all] Starting $name..."
  "$@" &
  local pid=$!
  PIDS+=("$pid")
  NAMES+=("$name")
}

check_python_module() {
  local mod="$1"
  "$PYTHON_BIN" -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('$mod') else 1)" 2>/dev/null
}

wait_for_tcp() {
  local host="$1"
  local port="$2"
  local name="$3"
  local timeout_s="${4:-15}"
  local service_pid="${5:-}"
  local deadline=$((SECONDS + timeout_s))
  while [[ "$SECONDS" -lt "$deadline" ]]; do
    if [[ -n "$service_pid" ]] && ! kill -0 "$service_pid" 2>/dev/null; then
      echo "[dev_all] error: $name (pid=$service_pid) exited before opening $host:$port" >&2
      return 1
    fi
    if "$PYTHON_BIN" -c "
import socket, sys
try:
    s = socket.create_connection(('$host', $port), timeout=0.5)
    s.close()
    sys.exit(0)
except OSError:
    sys.exit(1)
" 2>/dev/null; then
      echo "[dev_all] $name ready on $host:$port"
      return 0
    fi
    sleep 0.25
  done
  echo "[dev_all] error: $name did not open $host:$port within ${timeout_s}s" >&2
  return 1
}

wait_for_http_health() {
  local url="$1"
  local name="$2"
  local timeout_s="${3:-15}"
  local service_pid="${4:-}"
  local deadline=$((SECONDS + timeout_s))
  while [[ "$SECONDS" -lt "$deadline" ]]; do
    if [[ -n "$service_pid" ]] && ! kill -0 "$service_pid" 2>/dev/null; then
      echo "[dev_all] error: $name (pid=$service_pid) exited before passing $url" >&2
      return 1
    fi
    if "$PYTHON_BIN" -c "
import sys, urllib.request
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
try:
    with opener.open('$url', timeout=1.0) as r:
        sys.exit(0 if r.status == 200 else 1)
except Exception:
    sys.exit(1)
" 2>/dev/null; then
      echo "[dev_all] $name healthy at $url"
      return 0
    fi
    sleep 0.25
  done
  echo "[dev_all] error: $name failed health check at $url within ${timeout_s}s" >&2
  return 1
}

RESOLVED_ALLOWED_ORIGINS="$(build_allowed_origins)"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dev_all] DRY RUN (repo: $REPO_ROOT)"
  echo "  python:          $PYTHON_BIN ($( [[ -x "$PYTHON_BIN" ]] && echo present || echo missing ))"
  echo "  sandbox:         panopockets.sandbox.run_sandbox (auth:$AUTH_PORT, workfront:$WORKFRONT_PORT, deepagent:$DEEPAGENT_PORT)"
  echo "  control_plane:   panopockets.control_plane.cli serve --keys-dir <runtime>/cp_keys --bundle-dir control_plane_bundle (http://$CP_URL_HOST:$CONTROL_PLANE_PORT)"
  echo "  daemon:          panopockets.cli daemon --host $DAEMON_HOST --port $DAEMON_PORT (trusted pinned root.json, auto-polling, Work IQ stdio proxy, per-boot 256-bit IPC token via env)"
  echo "  daemon_url:      http://$DAEMON_URL_HOST:$DAEMON_PORT"
  echo "  ui_url:          http://$UI_URL_HOST:$UI_PORT (PANOPOCKETS_ENV=sandbox)"
  echo "  allowed_origins: $RESOLVED_ALLOWED_ORIGINS"
  if [[ "$NO_UI" -eq 0 ]]; then
    echo "  ui:              npm --prefix ui run dev (http://$UI_URL_HOST:$UI_PORT -> proxy /api/v1 to PANOPOCKETS_DAEMON_URL)"
  else
    echo "  ui:              disabled (--no-ui)"
  fi
  if [[ "$WITH_TRAY" -eq 1 ]]; then
    echo "  tray:            desktop/tray.py"
  else
    echo "  tray:            disabled (pass --with-tray to enable)"
  fi
  echo "  NO_PROXY:        $NO_PROXY"
  exit 0
fi

if [[ ! -x "$PYTHON_BIN" ]]; then
  echo "error: Python virtualenv not found at $PYTHON_BIN (bootstrap .venv first)" >&2
  exit 1
fi

# Private per-run runtime directory for TUF-Lite keys, bundle state, and daemon lockfile.
if [[ -n "${PANOPOCKETS_RUNTIME_DIR:-}" ]]; then
  RUNTIME_DIR="$PANOPOCKETS_RUNTIME_DIR"
  mkdir -p "$RUNTIME_DIR"
else
  RUNTIME_DIR="$(mktemp -d "${TMPDIR:-/tmp}/panopockets-dev.XXXXXX")"
  OWNED_RUNTIME_DIR="$RUNTIME_DIR"
fi
chmod 0700 "$RUNTIME_DIR"

CP_KEYS_DIR="${PANOPOCKETS_CP_KEYS_DIR:-$RUNTIME_DIR/cp_keys}"
mkdir -p "$CP_KEYS_DIR"
chmod 0700 "$CP_KEYS_DIR"

if [[ ! -f "$CP_KEYS_DIR/keystore.json" || ! -f "$CP_KEYS_DIR/root.json" ]]; then
  echo "[dev_all] Initializing TUF-Lite control-plane trust root in $CP_KEYS_DIR..."
  "$PYTHON_BIN" -m panopockets.control_plane.cli init \
    --keys-dir "$CP_KEYS_DIR" \
    --tenant-id acme-synth \
    --environment sandbox >/dev/null
fi

# Generate per-boot 256-bit CSPRNG IPC bearer token strictly in memory (preserve if caller injected one).
# Never echoed to stdout/logs, never written to disk, never passed in CLI args.
if [[ -z "${PANOPOCKETS_IPC_TOKEN:-}" ]]; then
  PANOPOCKETS_IPC_TOKEN="$("$PYTHON_BIN" -c 'import secrets; print(secrets.token_hex(32))')"
fi
export PANOPOCKETS_IPC_TOKEN
export PANOPOCKETS_ENV="sandbox"
# Keep dev_all synthetic-only by default (never accidentally invoke live models from shell env).
if [[ "${PANOPOCKETS_ALLOW_LIVE_MODELS:-0}" != "1" ]]; then
  unset COPILOT_CLI_PATH PANOPOCKETS_GATEWAY_URL PANOPOCKETS_GATEWAY_API_KEY
fi
export PANOPOCKETS_BUNDLE_DIR="$REPO_ROOT/control_plane_bundle"
export PANOPOCKETS_PINNED_ROOT="$CP_KEYS_DIR/root.json"
export PANOPOCKETS_BUNDLE_STATE_PATH="${PANOPOCKETS_BUNDLE_STATE_PATH:-$RUNTIME_DIR/bundle_state.json}"
export PANOPOCKETS_LOCK_PATH="${PANOPOCKETS_LOCK_PATH:-$RUNTIME_DIR/daemon.lock}"
export PANOPOCKETS_AUTH_URL="http://${SANDBOX_URL_HOST}:${AUTH_PORT}"
export PANOPOCKETS_WORKFRONT_URL="http://${SANDBOX_URL_HOST}:${WORKFRONT_PORT}"
export PANOPOCKETS_DEEPAGENT_URL="http://${SANDBOX_URL_HOST}:${DEEPAGENT_PORT}"
export PANOPOCKETS_CONTROL_PLANE_URL="http://${CP_URL_HOST}:${CONTROL_PLANE_PORT}"
export PANOPOCKETS_DAEMON_URL="http://${DAEMON_URL_HOST}:${DAEMON_PORT}"
export PANOPOCKETS_UI_URL="http://${UI_URL_HOST}:${UI_PORT}"
export PANOPOCKETS_ALLOWED_ORIGINS="$RESOLVED_ALLOWED_ORIGINS"

cd "$REPO_ROOT"

# 1. Contract & Failure-Simulation Sandbox
if check_python_module "panopockets.sandbox.run_sandbox"; then
  start_service "sandbox" "$PYTHON_BIN" -m panopockets.sandbox.run_sandbox \
    --host "$SANDBOX_HOST" \
    --auth-port "$AUTH_PORT" \
    --workfront-port "$WORKFRONT_PORT" \
    --deepagent-port "$DEEPAGENT_PORT"
  SANDBOX_PID="${PIDS[${#PIDS[@]}-1]}"
  wait_for_http_health "${PANOPOCKETS_AUTH_URL}/health" "sandbox-auth" 15 "$SANDBOX_PID"
  wait_for_http_health "${PANOPOCKETS_WORKFRONT_URL}/health" "sandbox-workfront" 15 "$SANDBOX_PID"
  wait_for_http_health "${PANOPOCKETS_DEEPAGENT_URL}/health" "sandbox-deepagent" 15 "$SANDBOX_PID"
else
  echo "[dev_all] warning: panopockets.sandbox.run_sandbox not yet present; skipping sandbox" >&2
fi

# 2. Local TUF-Lite Control Plane Server (signed with initialized CP_KEYS_DIR)
if check_python_module "panopockets.control_plane.cli"; then
  start_service "control-plane" "$PYTHON_BIN" -m panopockets.control_plane.cli serve \
    --bundle-dir "$REPO_ROOT/control_plane_bundle" \
    --keys-dir "$CP_KEYS_DIR" \
    --tenant-id acme-synth \
    --environment sandbox \
    --host "$CONTROL_PLANE_HOST" --port "$CONTROL_PLANE_PORT"
  CP_PID="${PIDS[${#PIDS[@]}-1]}"
  wait_for_http_health "${PANOPOCKETS_CONTROL_PLANE_URL}/health" "control-plane" 15 "$CP_PID"
else
  echo "[dev_all] warning: panopockets.control_plane.cli not yet present; skipping control plane" >&2
fi

# 3. Always-On Local Daemon (trusted remote CP verification, Work IQ proxy, auto-polling, single worker)
if check_python_module "panopockets.cli"; then
  start_service "daemon" "$PYTHON_BIN" -m panopockets.cli daemon \
    --host "$DAEMON_HOST" --port "$DAEMON_PORT" \
    --lock-path "$PANOPOCKETS_LOCK_PATH"
  DAEMON_PID="${PIDS[${#PIDS[@]}-1]}"
  wait_for_http_health "${PANOPOCKETS_DAEMON_URL}/health" "daemon" 15 "$DAEMON_PID"
else
  echo "[dev_all] warning: panopockets.cli not yet present; skipping daemon" >&2
fi

# 4. Locked React + A2UI Frontend (Vite dev proxy reads PANOPOCKETS_DAEMON_URL + PANOPOCKETS_IPC_TOKEN)
if [[ "$NO_UI" -eq 0 ]]; then
  if [[ -f "$REPO_ROOT/ui/package.json" ]] && command -v npm >/dev/null 2>&1; then
    start_service "ui" npm --prefix "$REPO_ROOT/ui" run dev -- \
      --host "$UI_HOST" --port "$UI_PORT" --strictPort
    UI_PID="${PIDS[${#PIDS[@]}-1]}"
    wait_for_tcp "$UI_HOST" "$UI_PORT" "ui" 20 "$UI_PID"
  else
    echo "[dev_all] warning: ui/package.json or npm missing; skipping UI" >&2
  fi
fi

# 5. Optional Menu Bar / System Tray companion
if [[ "$WITH_TRAY" -eq 1 ]]; then
  start_service "tray" "$PYTHON_BIN" "$REPO_ROOT/desktop/tray.py"
fi

if [[ "${#PIDS[@]}" -eq 0 ]]; then
  echo "error: no services could be started" >&2
  exit 1
fi

echo ""
echo "[dev_all] Stack running (press Ctrl-C to shut down cleanly):"
echo "  Sandbox Auth:  ${PANOPOCKETS_AUTH_URL}"
echo "  Sandbox WF:    ${PANOPOCKETS_WORKFRONT_URL}"
echo "  Sandbox DA:    ${PANOPOCKETS_DEEPAGENT_URL}"
echo "  Control Plane: ${PANOPOCKETS_CONTROL_PLANE_URL} (pinned root: ${PANOPOCKETS_PINNED_ROOT})"
echo "  Daemon IPC:    ${PANOPOCKETS_DAEMON_URL} (auth: per-boot 256-bit bearer token in env)"
echo "  Allowed Origins: ${PANOPOCKETS_ALLOWED_ORIGINS}"
if [[ "$NO_UI" -eq 0 ]]; then
  echo "  UI:            ${PANOPOCKETS_UI_URL}"
fi
echo ""

# Monitor children; if any core process exits unexpectedly, trigger cleanup.
while true; do
  for (( i=0; i<${#PIDS[@]}; i++ )); do
    if ! kill -0 "${PIDS[$i]}" 2>/dev/null; then
      echo "[dev_all] Service '${NAMES[$i]}' (pid=${PIDS[$i]}) exited; stopping stack." >&2
      exit 1
    fi
  done
  sleep 1
done
