#!/usr/bin/env bash
# Stop the Vuln Watch app started by ./run.sh (prod or dev).
# Only touches processes that belong to THIS project, matched via /proc.
set -euo pipefail

ROOT=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)
SELF=$$
MY_PGID=$(ps -o pgid= -p "$$" 2>/dev/null | tr -d '[:space:]' || true)

launchers=() backends=() frontends=()

# ---- /proc helpers ---------------------------------------------------------
cmdline_of() { tr '\0' ' ' 2>/dev/null < "/proc/$1/cmdline" || true; }
cwd_of()     { readlink "/proc/$1/cwd" 2>/dev/null || true; }
exe_of()     { readlink "/proc/$1/exe" 2>/dev/null || true; }
pgid_of()    { ps -o pgid= -p "$1" 2>/dev/null | tr -d '[:space:]' || true; }

alive() { # like kill -0, but ignores zombies
  kill -0 "$1" 2>/dev/null || return 1
  local state
  state=$(sed -E 's/^[0-9]+ \(.*\) ([A-Za-z]).*/\1/' "/proc/$1/stat" 2>/dev/null || true)
  [[ $state != Z ]]
}

parent_of() {
  sed -E 's/^[0-9]+ \(.*\) //' "/proc/$1/stat" 2>/dev/null | awk '{ print $2 }' || true
}

# Never touch the shell that invoked us, or anything above it: a compound
# command like `./run.sh dev & ... ./stop.sh` mentions run.sh in its cmdline.
ancestors=()
p=$$
while [[ -n $p && $p != 0 && $p != 1 ]]; do
  p=$(parent_of "$p")
  [[ -n $p ]] && ancestors+=("$p")
done

# ---- find our processes ----------------------------------------------------
for d in /proc/[0-9]*; do
  pid=${d#/proc/}
  if [[ $pid == "$SELF" ]]; then continue; fi
  if [[ " ${ancestors[*]} " == *" $pid "* ]]; then continue; fi
  cwd=$(cwd_of "$pid")
  cmd=$(cmdline_of "$pid")
  exe=$(exe_of "$pid")
  exe_base=${exe##*/}

  # Launcher must be an actual shell running run.sh — not any process
  # in $ROOT merely mentioning it in its arguments (vim/cat run.sh).
  if [[ $cwd == "$ROOT" && ( $exe_base == bash || $exe_base == sh ) && $cmd == *run.sh* ]]; then
    launchers+=("$pid")
  elif [[ $exe == "$ROOT/target/release/vulnwatch-server" || $exe == "$ROOT/target/debug/vulnwatch-server" || ( $cwd == "$ROOT" && $exe_base == vulnwatch-server ) ]]; then
    # The cwd+exe-name arm also catches CARGO_TARGET_DIR builds (F-13).
    backends+=("$pid")
  elif [[ $cwd == "$ROOT/web" || $cwd == "$ROOT/web/"* ]]; then
    # Only real Vite/esbuild processes, never a shell that merely says "vite".
    if [[ $exe_base == esbuild || ( $exe_base == node && $cmd == *vite* ) ]]; then
      frontends+=("$pid")
    fi
  fi
done

check_ports() { # informational only; never kills
  command -v ss >/dev/null 2>&1 || return 0
  local listeners p backend_port=3000
  # F-13: honor a custom BIND_ADDR port from .env when present.
  if [[ -f "$ROOT/.env" ]]; then
    local v
    v=$(sed -n -E 's/^[[:space:]]*BIND_ADDR[[:space:]]*=[[:space:]]*//p' "$ROOT/.env" | tail -n 1 | tr -d '\r' | sed -E "s/[[:space:]]+#.*$//; s/^[[:space:]]+//; s/[[:space:]]+$//; s/^'(.*)'\$/\\1/; s/^\"(.*)\"\$/\\1/")
    if [[ $v =~ :([0-9]+)$ ]]; then
      backend_port=${BASH_REMATCH[1]}
    fi
  fi
  listeners=$(ss -ltn 2>/dev/null | awk 'NR > 1 { print $4 }' || true)
  for p in "$backend_port" 4173 5173; do
    if grep -q ":$p\$" <<<"$listeners"; then
      echo "Note: port $p is still in use by another process (left untouched)."
    fi
  done
}

if (( ${#launchers[@]} + ${#backends[@]} + ${#frontends[@]} == 0 )); then
  echo "Vuln Watch is not running."
  check_ports
  exit 0
fi

wait_gone() { # timeout pids...
  local timeout=$1; shift
  local deadline=$((SECONDS + timeout)) p any
  while (( SECONDS < deadline )); do
    any=0
    for p in "$@"; do
      if alive "$p"; then any=1; fi
    done
    (( any == 0 )) && return 0
    sleep 0.1
  done
  return 1
}

kill_group() { # pid signal - kill the process group, unless it is ours
  local pid=$1 sig=$2 pgid
  pgid=$(pgid_of "$pid")
  if [[ -n $pgid && $pgid != "$MY_PGID" ]]; then
    kill -"$sig" -- "-$pgid" 2>/dev/null || true
  fi
}

# 1) Ask the launcher(s) to stop; run.sh's trap shuts the children down.
if (( ${#launchers[@]} )); then
  kill -TERM "${launchers[@]}" 2>/dev/null || true
  wait_gone 5 "${launchers[@]}" || true
fi

# 2) Orphans (crashed launcher) or anything that ignored TERM.
remaining=()
for p in "${launchers[@]}" "${backends[@]}" "${frontends[@]}"; do
  if alive "$p"; then remaining+=("$p"); fi
done

if (( ${#remaining[@]} )); then
  for p in "${remaining[@]}"; do kill -TERM "$p" 2>/dev/null || true; done
  for p in "${frontends[@]}"; do kill_group "$p" TERM; done
  wait_gone 3 "${remaining[@]}" || true

  stubborn=()
  for p in "${remaining[@]}"; do
    if alive "$p"; then
      kill -KILL "$p" 2>/dev/null || true
      stubborn+=("$p")
    fi
  done
  for p in "${frontends[@]}"; do kill_group "$p" KILL; done

  if (( ${#stubborn[@]} )); then
    wait_gone 2 "${stubborn[@]}" || true
    survivors=()
    for p in "${stubborn[@]}"; do
      if alive "$p"; then survivors+=("$p"); fi
    done
    if (( ${#survivors[@]} )); then
      echo "Failed to stop these processes:" >&2
      for p in "${survivors[@]}"; do
        printf '  pid %s: %s\n' "$p" "$(cmdline_of "$p")" >&2
      done
      exit 1
    fi
  fi
fi

echo "Stopped."
check_ports
exit 0
