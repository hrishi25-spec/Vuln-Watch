#!/usr/bin/env bash
# Build and run the whole Vuln Watch app: Rust backend + frontend.
# Usage: ./run.sh [dev|prod]
#   prod (default): release backend + production preview on :4173
#   dev:            debug backend + Vite dev server (hot reload) on :5173
set -euo pipefail

# Always work from the project root: .env and the SQLite path are cwd-relative.
cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"

# ---- output helpers --------------------------------------------------------
if [[ -t 1 ]]; then
  C_INFO=$'\033[36m' C_OK=$'\033[32m' C_WARN=$'\033[33m' C_ERR=$'\033[31m' C_OFF=$'\033[0m'
else
  C_INFO='' C_OK='' C_WARN='' C_ERR='' C_OFF=''
fi
info() { printf '%s==>%s %s\n' "$C_INFO" "$C_OFF" "$*"; }
warn() { printf '%s[warn]%s %s\n' "$C_WARN" "$C_OFF" "$*" >&2; }
die()  { printf '%s[error]%s %s\n' "$C_ERR" "$C_OFF" "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: ./run.sh [dev|prod]

  dev    backend (debug) + Vite dev server with hot reload on http://localhost:5173
  prod   backend (release) + production preview on http://localhost:4173 (default)
EOF
}

# ---- mode ------------------------------------------------------------------
MODE=prod
case "${1:-}" in
  ""|prod) MODE=prod ;;
  dev) MODE=dev ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac

# ---- shared state / cleanup ------------------------------------------------
backend_pid=""
frontend_pid=""
frontend_pgid="" # set when the frontend runs in its own process group
cleaned_up=0

# shellcheck disable=SC2329  # invoked indirectly via trap
cleanup() {
  [[ $cleaned_up == 1 ]] && return 0
  cleaned_up=1
  local alive

  # SIGTERM first. The frontend leads its own process group (setsid), so the
  # whole group is signalled and Vite's children (esbuild) go down with it.
  if [[ -n $backend_pid ]]; then kill -TERM "$backend_pid" 2>/dev/null || true; fi
  if [[ -n $frontend_pid ]]; then
    if [[ -n $frontend_pgid && $frontend_pgid == "$frontend_pid" ]]; then
      kill -TERM -- "-$frontend_pgid" 2>/dev/null || true
    else
      kill -TERM "$frontend_pid" 2>/dev/null || true
    fi
  fi

  # Give them a moment to exit, then force-kill whatever is left.
  for _ in {1..20}; do
    alive=0
    if [[ -n $backend_pid ]] && kill -0 "$backend_pid" 2>/dev/null; then alive=1; fi
    if [[ -n $frontend_pid ]]; then
      if [[ -n $frontend_pgid && $frontend_pgid == "$frontend_pid" ]]; then
        kill -0 -- "-$frontend_pgid" 2>/dev/null && alive=1
      else
        kill -0 "$frontend_pid" 2>/dev/null && alive=1
      fi
    fi
    (( alive == 0 )) && break
    sleep 0.1
  done
  if [[ -n $backend_pid ]]; then kill -KILL "$backend_pid" 2>/dev/null || true; fi
  if [[ -n $frontend_pid ]]; then
    if [[ -n $frontend_pgid && $frontend_pgid == "$frontend_pid" ]]; then
      kill -KILL -- "-$frontend_pgid" 2>/dev/null || true
    else
      kill -KILL "$frontend_pid" 2>/dev/null || true
    fi
  fi

  if [[ -n $backend_pid ]]; then wait "$backend_pid" 2>/dev/null || true; fi
  if [[ -n $frontend_pid ]]; then wait "$frontend_pid" 2>/dev/null || true; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ---- shared helpers --------------------------------------------------------
preflight() {
  local cmd node_version node_major node_minor
  for cmd in cargo node npm curl; do
    command -v "$cmd" >/dev/null 2>&1 || die "Missing required command: $cmd (install it and retry)"
  done

  node_version=$(node -v) # e.g. v24.23.0
  if [[ $node_version =~ ^v([0-9]+)\.([0-9]+) ]]; then
    node_major=${BASH_REMATCH[1]}
    node_minor=${BASH_REMATCH[2]}
    if (( node_major == 20 && node_minor >= 19 )) ||
       (( node_major == 22 && node_minor >= 12 )) ||
       (( node_major > 22 )); then
      : # supported
    else
      die "Node $node_version is too old: web/ needs ^20.19.0 || >=22.12.0"
    fi
  else
    warn "Could not parse Node version '$node_version'; continuing anyway."
  fi
}

# Read one KEY=value from .env without sourcing it (last line wins, CR/quotes stripped).
env_value() {
  sed -n -E "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" .env |
    tail -n 1 | tr -d '\r' |
    sed -E "s/[[:space:]]+#.*$//; s/^[[:space:]]+//; s/[[:space:]]+$//; s/^'(.*)'\$/\\1/; s/^\"(.*)\"\$/\\1/"
}

bootstrap_env() {
  if [[ ! -f .env ]]; then
    cp .env.example .env
    info "No .env found; copied .env.example to .env"
  fi

  local bind_addr bind_host
  # An exported BIND_ADDR wins over .env, matching dotenvy::dotenv()
  # in the server (which never overrides existing env vars).
  bind_addr=${BIND_ADDR:-$(env_value BIND_ADDR)}
  bind_addr=${bind_addr:-127.0.0.1:3000}
  if [[ $bind_addr != *:* ]]; then
    die "Could not parse HOST:PORT from BIND_ADDR='$bind_addr' in .env (expected HOST:PORT)"
  fi
  bind_host=${bind_addr%:*}
  port=${bind_addr##*:}
  if [[ -z $bind_host || ! $port =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then
    die "Could not parse HOST:PORT from BIND_ADDR='$bind_addr' in .env (expected HOST:PORT)"
  fi
  # R-05: connect target for curl/Vite — wildcard binds are reached via
  # loopback; IPv6 hosts stay bracketed for URLs (bash /dev/tcp strips
  # the brackets in port_in_use).
  case $bind_host in
    0.0.0.0) connect_host=127.0.0.1 ;;
    '[::]'|'::') connect_host='[::1]' ;;
    *) connect_host=$bind_host ;;
  esac
  api_url="http://$connect_host:$port/api/assets"

  # F-13: point the Vite /api proxy at the same host+port
  # (vite.config.ts reads VITE_API_TARGET), so any BIND_ADDR works.
  export VITE_API_TARGET="http://$connect_host:$port"
}

port_in_use() {
  local p=$1
  if command -v ss >/dev/null 2>&1; then
    ss -ltn 2>/dev/null | awk -v port=":$p" 'NR > 1 && $4 ~ port "$" { found = 1 } END { exit !found }'
  elif curl -s --noproxy '*' -o /dev/null --max-time 1 "http://${connect_host:-127.0.0.1}:$p/" 2>/dev/null; then
    return 0
  else
    local tcp_host=${connect_host:-127.0.0.1}
    tcp_host=${tcp_host#[}
    tcp_host=${tcp_host%]}
    (exec 3<>"/dev/tcp/$tcp_host/$p") 2>/dev/null
  fi
}

require_free_port() { # port label
  if port_in_use "$1"; then
    die "$2 port $1 is already in use. Stop the process listening on it and retry."
  fi
}

install_web_deps() {
  if [[ ! -d web/node_modules ]] || [[ web/package-lock.json -nt web/node_modules/.package-lock.json ]]; then
    info "Installing frontend dependencies..."
    if ! ( cd web && npm ci ); then
      warn "npm ci failed; falling back to npm install."
      ( cd web && npm install ) || die "npm install failed."
    fi
  fi
}

# Poll a URL until it answers, the timeout expires (1) or the process dies (2).
wait_for_url() {
  local url=$1 pid=$2 timeout=${3:-30}
  local deadline=$((SECONDS + timeout))
  while (( SECONDS < deadline )); do
    if [[ -n $pid ]] && ! kill -0 "$pid" 2>/dev/null; then
      return 2
    fi
    if curl --noproxy '*' -fsS -o /dev/null --max-time 2 "$url" 2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

start_backend() { # debug|release
  local profile=$1 rc=0
  # Honor CARGO_TARGET_DIR (F-13) instead of assuming ./target.
  local target_dir="${CARGO_TARGET_DIR:-./target}"
  if [[ $profile == release ]]; then
    info "Building backend (release). The first build can take a few minutes..."
    cargo build --release -p vulnwatch-server || die "Backend build failed."
    info "Starting backend on http://$connect_host:$port ..."
    "$target_dir/release/vulnwatch-server" &
  else
    info "Building backend (debug)..."
    cargo build -p vulnwatch-server || die "Backend build failed."
    info "Starting backend on http://$connect_host:$port ..."
    # Quieter default for dev, but never override an explicit RUST_LOG.
    RUST_LOG="${RUST_LOG:-info,vulnwatch_server=debug}" "$target_dir/debug/vulnwatch-server" &
  fi
  backend_pid=$!

  wait_for_url "$api_url" "$backend_pid" 30 || rc=$?
  case $rc in
    0) info "Backend is up." ;;
    2) die "Backend exited before becoming ready (see its output above)." ;;
    *) die "Backend did not answer at $api_url within 30s." ;;
  esac
}

start_frontend() { # base_url label cmd...
  local url=$1 label=$2
  shift 2
  info "Starting $label on $url ..."

  # setsid puts Vite in its own process group so cleanup can take its
  # children (esbuild) down too.
  if command -v setsid >/dev/null 2>&1; then
    ( cd web && exec setsid "$@" ) &
    frontend_pid=$!
    frontend_pgid=$frontend_pid
  else
    ( cd web && exec "$@" ) &
    frontend_pid=$!
  fi

  local rc=0 code
  wait_for_url "$url/" "$frontend_pid" 30 || rc=$?
  case $rc in
    0) ;;
    2) die "${label^} exited before becoming ready (see its output above)." ;;
    *) die "${label^} did not answer on $url within 30s." ;;
  esac

  code=$(curl --noproxy '*' -s -o /dev/null --max-time 5 -w '%{http_code}' "$url/api/assets" || true)
  [[ $code == 200 ]] ||
    die "Frontend is up but its /api proxy returned '$code' (expected 200). Check that the backend runs on $VITE_API_TARGET and matches the proxy in web/vite.config.ts."
}

open_browser() { # url
  if [[ -n ${WAYLAND_DISPLAY:-} || -n ${DISPLAY:-} ]] && command -v xdg-open >/dev/null 2>&1; then
    ( xdg-open "$1" >/dev/null 2>&1 || true ) &
  fi
}

wait_for_services() { # frontend label
  local wait_status=0
  wait -n "$backend_pid" "$frontend_pid" || wait_status=$?
  if ! kill -0 "$backend_pid" 2>/dev/null; then
    die "Backend (vulnwatch-server) exited unexpectedly (status $wait_status)."
  fi
  die "$1 (vite) exited unexpectedly (status $wait_status)."
}

# ---- main ------------------------------------------------------------------
main() {
  local frontend_port frontend_label
  preflight
  bootstrap_env

  if [[ $MODE == dev ]]; then
    frontend_port=5173
    frontend_label="Frontend dev"
  else
    frontend_port=4173
    frontend_label="Frontend preview"
  fi
  require_free_port "$port" "Backend"
  require_free_port "$frontend_port" "$frontend_label"
  install_web_deps

  if [[ $MODE == dev ]]; then
    start_backend debug
    start_frontend "http://localhost:$frontend_port" "Vite dev server" ./node_modules/.bin/vite --strictPort
    open_browser "http://localhost:$frontend_port"
    printf '\n%sVuln Watch (dev) -> http://localhost:%s   (API: http://%s:%s)   Frontend hot-reloads; restart this script after Rust changes. Ctrl+C to stop.%s\n\n' \
      "$C_OK" "$frontend_port" "$connect_host" "$port" "$C_OFF"
    wait_for_services "Frontend dev server"
  else
    start_backend release
    info "Building frontend (type-check + vite build)..."
    ( cd web && npm run build ) || die "Frontend build failed."
    start_frontend "http://localhost:$frontend_port" "frontend preview" ./node_modules/.bin/vite preview --strictPort
    open_browser "http://localhost:$frontend_port"
    printf '\n%sVuln Watch is running -> http://localhost:%s   (API: http://%s:%s)   Press Ctrl+C to stop.%s\n\n' \
      "$C_OK" "$frontend_port" "$connect_host" "$port" "$C_OFF"
    wait_for_services "Frontend preview"
  fi
}

main "$@"
