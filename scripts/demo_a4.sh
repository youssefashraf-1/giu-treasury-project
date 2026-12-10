#!/bin/sh
# Attack A4: replay M1's captured non-interactive proof while M1 is offline.
# Set TSHARK and CAPTURE_IFACE to save the one-connection Wireshark capture.
set -eu
cd "$(dirname "$0")/.."
. ./scripts/attack_lib.sh

say "STEP 1 - Goal: log in as M1 while M1 is offline by replaying a captured (R,z) proof"

new_runtime a4-replay
RUN=$TREASURY_RUNTIME
CAPTURE="$RUN/5_A4_replay.pcapng"
setup_roles M1

say "STEP 2 - Record M1's non-interactive proof through A1 with --weak no-nonce"
start_server --weak unsigned-handshake --weak no-nonce
start_mallory --attack A1 --weak no-nonce --record-login --connections 1
member M1 --weak unsigned-handshake --weak no-nonce --port "$MALLORY_PORT" \
    --register --login noninteractive | grep -E "accepted|failed|WEAK" || true
sleep 1
show_log mallory "A4 recording|LOGIN PROOF"

say "STEP 3 - Close M1; replay the saved proof over a new connection"
start_capture "$CAPTURE" "${SECONDS_PER_CAPTURE:-25}"
"$PYTHON" -m treasury.mallory --attack A4 --weak no-nonce || true
finish_capture
show_log server "login M1 noninteractive|WEAK no-nonce|rejected and closed"
show_log mallory "A4: replayed|A4: replay rejected"
note "The server accepted the login proof. A4 authenticates M1 but does not create a ledger request."
"$PYTHON" -m treasury.server --ledger

say "STEP 4 - Keep the unsigned handshake weak, restore nonce binding, and replay again"
stop_background
start_server --weak unsigned-handshake
"$PYTHON" -m treasury.mallory --attack A4 || true
show_log server "login M1 noninteractive|login proof rejected|rejected and closed"
show_log mallory "A4: replayed|A4: replay rejected"
stop_background

out=evidence/5_A4_replay
mkdir -p "$out"
if [ -f "$CAPTURE" ]; then cp "$CAPTURE" "$out/5_A4_replay.pcapng"; fi
for program in M1 founder mallory server; do
    if [ -f "$RUN/logs/$program.log" ]; then cp "$RUN/logs/$program.log" "$out/$program.log"; fi
done
"$PYTHON" -m treasury.server --ledger > "$out/ledger.txt" 2>/dev/null || :
cat > "$out/README.md" <<'EOF'
# A4 replay evidence

`5_A4_replay.pcapng` captures Mallory's direct connection to the server while
M1's program is offline. The weak replay is accepted; a second replay after
restoring nonce binding is rejected. `server.log` and `mallory.log` contain both
outcomes. The attack logs in M1 but sends no signed request, so it adds no ledger
entry.

The login proof is encrypted on the wire. Mallory's recording step in `mallory.log`
shows the `(R,z)` values she observed and saved from M1's earlier non-interactive
login through the A1 proxy.
EOF
printf '\nA4 evidence saved to %s\n' "$out"
