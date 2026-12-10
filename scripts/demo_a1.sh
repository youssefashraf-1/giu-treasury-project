#!/bin/sh
# Attack A1, unsigned handshake, in the four steps of "How to run each attack live".
# Weak and secure runs use their own fresh runtimes; both sets of logs are saved in evidence/A1_recording/.
# For the recording (at most 3 minutes): PAUSE=6 ./scripts/demo_a1.sh
set -eu
cd "$(dirname "$0")/.."
. ./scripts/attack_lib.sh

say "STEP 1 - Goal: Mallory sits between M1 and the server and reads everything, including M1's login. Weakness: --weak unsigned-handshake (nobody signs X and Y)"

new_runtime a1-weak
WEAK_RUN=$TREASURY_RUNTIME
setup_roles M1
start_server --weak unsigned-handshake
start_mallory --attack A1 --weak unsigned-handshake --connections 1
say "STEP 2 - Server runs with --weak, Mallory listens on :$MALLORY_PORT, M1 connects to Mallory instead of :$SERVER_PORT"
member M1 --weak unsigned-handshake --port "$MALLORY_PORT" --register --login noninteractive \
    --seq 1 --body '{"amount":50,"reason":"pizza"}' | grep -E "accepted|failed|WEAK" || true
sleep 1
show_log mallory "intercepted|HER OWN|NO signature|A1 read"

say "STEP 3 - Damage: Mallory read M1's login (R, z) and the signed request in clear. Now she also tries to CHANGE the amount"
start_mallory --attack A1 --weak unsigned-handshake --connections 1 --tamper
member M1 --weak unsigned-handshake --port "$MALLORY_PORT" --login interactive \
    --seq 2 --body '{"amount":50,"reason":"pizza"}' | grep -E "accepted|failed" || true
sleep 1
show_log mallory "TAMPER"
show_log server "rejected and closed|request M1"
note "She can read, but she cannot change a signed request: the server rejects her edit. Ledger:"
"$PYTHON" -m treasury.server --ledger
stop_background

say "STEP 4 - Secure version: restart everything WITHOUT --weak and run the same Mallory"
new_runtime a1-secure
SECURE_RUN=$TREASURY_RUNTIME
setup_roles M1
start_server
start_mallory --attack A1 --connections 1
member M1 --port "$MALLORY_PORT" --register --login noninteractive --seq 1 \
    --body '{"amount":50,"reason":"pizza"}' | grep -E "accepted|failed" || true
sleep 1
show_log M1 "server handshake signature|failed"
show_log mallory "WITH signature|A1 FAILED"
note "The line of code that stops her (M1 checks the server's signature on [hs-server, GROUP, M1, X, Y]):"
grep -n -B1 'raise ProtocolError("server handshake signature invalid")' treasury/channel.py
stop_background

save_run_logs A1_recording "$WEAK_RUN" "$SECURE_RUN"
