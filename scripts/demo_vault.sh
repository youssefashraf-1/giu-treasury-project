#!/bin/sh
# Run both threshold openings over the real secure TCP channel.
set -eu
cd "$(dirname "$0")/.."
PYTHON=${PYTHON:-python3}
TREASURY_RUNTIME=${TREASURY_RUNTIME:-$(mktemp -d "${TMPDIR:-/tmp}/treasury-vault.XXXXXXXX")}
TREASURY_RUNTIME=$(mkdir -p "$TREASURY_RUNTIME" && cd "$TREASURY_RUNTIME" && pwd)
export TREASURY_RUNTIME PYTHONDONTWRITEBYTECODE=1
threshold=${1:-3}
members=${2:-5}
port=${TREASURY_PORT:-5050}
printf 'Runtime directory: %s\n' "$TREASURY_RUNTIME"

member() {
    name=$1
    shift
    "$PYTHON" -m treasury.member --name "M$name" --n "$members" --port "$port" "$@"
}

"$PYTHON" -m treasury.founder --n "$members" init
"$PYTHON" -m treasury.server --n "$members" --generate-key
set -- server
for i in $(seq 1 "$members"); do
    member "$i" --generate-key
    set -- "$@" "M$i"
done
"$PYTHON" -m treasury.founder --n "$members" issue "$@"
printf 'Treasury demo vault\nThis file opens after the required number of verified approvals.\n' > "$TREASURY_RUNTIME/input.txt"
"$PYTHON" -m treasury.founder --n "$members" vault "$TREASURY_RUNTIME/input.txt" --t "$threshold"

"$PYTHON" -m treasury.server --n "$members" --port "$port" &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true' EXIT
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if grep -q 'listening on' "$TREASURY_RUNTIME/logs/server.log"; then break; fi
    kill -0 "$server_pid"
    sleep 0.2
done
grep -q 'listening on' "$TREASURY_RUNTIME/logs/server.log"

for i in $(seq 1 "$members"); do
    member "$i" --register --seq 1 --vault-check
done

open_with() {
    base=$1
    label=$2
    shift 2
    opening=$(member 1 --seq "$base" --vault-open | awk '/^Vault opening / {print $3}')
    test -n "$opening"
    printf '%s group: %s | Opening %s\n' "$label" "$*" "$opening"
    count=0
    output="$TREASURY_RUNTIME/opened-$label.txt"
    for i in "$@"; do
        if [ "$count" -eq "$((threshold - 1))" ]; then
            member 1 --seq "$((base + 3))" --vault-status "$opening" --output "$output"
            test ! -e "$output"
            # If M1 still has to approve, preserve its next sequence.
            if [ "$i" -eq 1 ]; then approval_seq=$((base + 4)); else approval_seq=$((base + 1)); fi
        else
            approval_seq=$((base + 1))
        fi
        member "$i" --seq "$approval_seq" --vault-approve "$opening"
        count=$((count + 1))
    done
    member 1 --seq "$((base + 6))" --vault-status "$opening" --output "$output"
    cmp "$TREASURY_RUNTIME/input.txt" "$output"
    printf '%s opening matches the input file byte for byte.\n' "$label"
}

if [ "$threshold" -eq 3 ] && [ "$members" -eq 5 ]; then
    open_with 10 first 1 3 5
    open_with 20 second 2 4 5
else
    open_with 10 first $(seq 1 "$threshold")
    open_with 20 second $(seq "$((members - threshold + 1))" "$members")
fi
cmp "$TREASURY_RUNTIME/opened-first.txt" "$TREASURY_RUNTIME/opened-second.txt"
printf 'Threshold verified: %s of %s. Both groups recovered the same file.\n' "$threshold" "$members"
