#!/bin/sh
# Run both secure login modes for M1 and M2 with fresh per-program files.
set -eu
cd "$(dirname "$0")/.."
PYTHON=${PYTHON:-python3}
TREASURY_RUNTIME=${TREASURY_RUNTIME:-$(mktemp -d "${TMPDIR:-/tmp}/treasury-demo.XXXXXXXX")}
export TREASURY_RUNTIME
export PYTHONDONTWRITEBYTECODE=1
mkdir -p "$TREASURY_RUNTIME"
printf 'Runtime directory: %s\n' "$TREASURY_RUNTIME"

"$PYTHON" -m treasury.founder init
"$PYTHON" -m treasury.server --generate-key
for member in M1 M2 M3 M4 M5; do
    "$PYTHON" -m treasury.member --name "$member" --generate-key
done
"$PYTHON" -m treasury.founder issue server M1 M2 M3 M4 M5

"$PYTHON" -m treasury.server &
treasury_pid=$!
trap 'kill "$treasury_pid" 2>/dev/null || true; wait "$treasury_pid" 2>/dev/null || true' EXIT
ready=0
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if grep -q 'listening on' "$TREASURY_RUNTIME/logs/server.log"; then
        ready=1
        break
    fi
    kill -0 "$treasury_pid"
    sleep 0.2
done
if [ "$ready" -ne 1 ]; then
    printf 'The Treasury server did not start.\n' >&2
    exit 1
fi

"$PYTHON" -m treasury.member --name M1 --register --login interactive --seq 1
"$PYTHON" -m treasury.member --name M2 --register --login noninteractive --seq 1 \
    --body '{"amount":35,"reason":"posters"}'
"$PYTHON" -m treasury.member --name M1 --login noninteractive --seq 2 \
    --body '{"amount":12,"reason":"printing"}'
"$PYTHON" -m treasury.member --name M2 --login interactive --seq 2 \
    --body '{"amount":20,"reason":"supplies"}'
"$PYTHON" -m treasury.server --ledger
