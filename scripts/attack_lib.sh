# Shared helpers for the attack demos and captures. Source from the project root.
# Every run gets its own fresh TREASURY_RUNTIME, so its logs belong to that run only.
PYTHON=${PYTHON:-python3}
PAUSE=${PAUSE:-3}
SERVER_PORT=5050
MALLORY_PORT=6000
export PYTHONDONTWRITEBYTECODE=1
background_pids=""

new_runtime() {
    TREASURY_RUNTIME=$(mktemp -d "${TMPDIR:-/tmp}/treasury-$1.XXXXXXXX")
    TREASURY_RUNTIME=$(cd "$TREASURY_RUNTIME" && pwd)
    export TREASURY_RUNTIME
}

say() { printf '\n\033[1m=== %s ===\033[0m\n' "$*"; sleep "$PAUSE"; }
note() { printf '\033[1m>>> %s\033[0m\n' "$*"; }

stop_background() {
    for pid in $background_pids; do kill "$pid" 2>/dev/null || true; done
    for pid in $background_pids; do wait "$pid" 2>/dev/null || true; done
    background_pids=""
}
trap stop_background EXIT

log_count() { grep -c "$2" "$TREASURY_RUNTIME/logs/$1.log" 2>/dev/null || true; }

wait_for_log() {  # wait_for_log <program> <text> [count already there before]
    before=${3:-0}
    for _ in $(seq 1 75); do
        now=$(log_count "$1" "$2")
        if [ "${now:-0}" -gt "$before" ]; then return 0; fi
        sleep 0.2
    done
    printf 'Timed out waiting for %s to log "%s"\n' "$1" "$2" >&2
    return 1
}

setup_roles() {  # setup_roles M1 M2 ... : founder, server and member keys + certificates
    "$PYTHON" -m treasury.founder init >/dev/null 2>&1
    "$PYTHON" -m treasury.server --generate-key >/dev/null 2>&1
    for m in "$@"; do "$PYTHON" -m treasury.member --name "$m" --generate-key >/dev/null 2>&1; done
    "$PYTHON" -m treasury.founder issue server "$@" >/dev/null 2>&1
}

start_server() {  # start_server [server args...]
    before=$(log_count server "listening on")
    "$PYTHON" -m treasury.server "$@" > "$TREASURY_RUNTIME/server.out" 2>&1 &
    background_pids="$background_pids $!"
    wait_for_log server "listening on" "${before:-0}"
}

start_mallory() {  # start_mallory [mallory args...]
    before=$(log_count mallory "listening on")
    "$PYTHON" -m treasury.mallory "$@" > "$TREASURY_RUNTIME/mallory.out" 2>&1 &
    background_pids="$background_pids $!"
    wait_for_log mallory "listening on" "${before:-0}"
}

member() {  # member <name> [member args...]; never stops the demo on a refusal
    name=$1; shift
    "$PYTHON" -m treasury.member --name "$name" "$@" 2>&1 || true
}

show_log() {  # show_log <program> <grep pattern>
    printf -- '--- %s.log ---\n' "$1"
    grep -E "$2" "$TREASURY_RUNTIME/logs/$1.log" || true
}

start_capture() {  # start_capture <file.pcapng> <seconds>; no-op without tshark
    capture_pid=""
    if [ -z "${TSHARK:-}" ]; then return 0; fi
    "$TSHARK" -i "$CAPTURE_IFACE" -f "tcp port $SERVER_PORT or tcp port $MALLORY_PORT" \
        -a "duration:$2" -w "$1" -q > /dev/null 2>&1 &
    capture_pid=$!
    sleep 3
}

finish_capture() {
    if [ -n "${capture_pid:-}" ]; then wait "$capture_pid" || true; fi
}

save_run_logs() {  # save_run_logs <evidence folder> <weak runtime> <secure runtime>
    out="evidence/$1"
    rm -rf "$out/weak_run_logs" "$out/secure_run_logs"
    mkdir -p "$out/weak_run_logs" "$out/secure_run_logs"
    cp "$2"/logs/*.log "$out/weak_run_logs/"
    cp "$3"/logs/*.log "$out/secure_run_logs/"
    printf '\nLogs of this run saved in %s/ (weak_run_logs, secure_run_logs)\n' "$out"
}
