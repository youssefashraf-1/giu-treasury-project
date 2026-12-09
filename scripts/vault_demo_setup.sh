# Shared setup for the vault and voting demos. Source from the project root.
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
