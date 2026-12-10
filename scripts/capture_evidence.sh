#!/bin/sh
# Make the remaining Milestone 1 captures, each in its own folder with the logs of
# every program from that same run:
#   evidence/1_plain/           --weak no-encryption: login R, z and the request in clear
#   evidence/3_A1_mitm/         attack A1: M1 -> Mallory :6000 -> server :5050
#   evidence/6_replayed_frame/  Mallory resends one encrypted frame; the server closes
#
# macOS:   TSHARK=/Applications/Wireshark.app/Contents/MacOS/tshark CAPTURE_IFACE=lo0 ./scripts/capture_evidence.sh
# Linux:   TSHARK=tshark CAPTURE_IFACE=lo ./scripts/capture_evidence.sh
# Windows: TSHARK="/c/Program Files/Wireshark/tshark.exe" CAPTURE_IFACE='\Device\NPF_Loopback' sh scripts/capture_evidence.sh
# Captures use the filter "tcp port 5050 or tcp port 6000" and stop on their own.
set -eu
cd "$(dirname "$0")/.."
PAUSE=0
. ./scripts/attack_lib.sh
: "${TSHARK:?set TSHARK to the tshark program}"
: "${CAPTURE_IFACE:?set CAPTURE_IFACE to the loopback interface}"
SECONDS_PER_CAPTURE=${SECONDS_PER_CAPTURE:-25}

save() {  # save <folder name>: copy this run's capture and logs into evidence/<folder>
    out="evidence/$1"
    rm -rf "$out"
    mkdir -p "$out"
    cp "$TREASURY_RUNTIME/$1.pcapng" "$out/"
    cp "$TREASURY_RUNTIME"/logs/*.log "$out/"
    "$PYTHON" -m treasury.server --ledger > "$out/ledger.txt" 2>/dev/null || true
    printf 'Saved %s: %s\n' "$out" "$(ls "$out" | tr '\n' ' ')"
}

say "1_plain: M1 registers, logs in and sends one request with --weak no-encryption"
new_runtime plain
setup_roles M1
start_server --weak no-encryption
start_capture "$TREASURY_RUNTIME/1_plain.pcapng" "$SECONDS_PER_CAPTURE"
member M1 --weak no-encryption --register --login interactive --seq 1 \
    --body '{"amount":50,"reason":"pizza"}' | grep -E "accepted|failed" || true
finish_capture
stop_background
save 1_plain

say "3_A1_mitm: attack A1 (read, then tamper) with --weak unsigned-handshake"
new_runtime a1-mitm
setup_roles M1
start_server --weak unsigned-handshake
start_capture "$TREASURY_RUNTIME/3_A1_mitm.pcapng" "$SECONDS_PER_CAPTURE"
start_mallory --attack A1 --weak unsigned-handshake --connections 1
member M1 --weak unsigned-handshake --port "$MALLORY_PORT" --register --login noninteractive \
    --seq 1 --body '{"amount":50,"reason":"pizza"}' | grep -E "accepted|failed" || true
start_mallory --attack A1 --weak unsigned-handshake --connections 1 --tamper
member M1 --weak unsigned-handshake --port "$MALLORY_PORT" --login interactive \
    --seq 2 --body '{"amount":50,"reason":"pizza"}' | grep -E "accepted|failed" || true
finish_capture
stop_background
save 3_A1_mitm

say "6_replayed_frame: secure version; Mallory resends M1's encrypted signed request (counter 3)"
new_runtime replay
setup_roles M1
start_server
start_capture "$TREASURY_RUNTIME/6_replayed_frame.pcapng" "$SECONDS_PER_CAPTURE"
start_mallory --attack replay --replay-counter 3 --connections 1
member M1 --port "$MALLORY_PORT" --register --login interactive --seq 1 \
    --body '{"amount":50,"reason":"pizza"}' | grep -E "accepted|failed" || true
finish_capture
stop_background
save 6_replayed_frame
