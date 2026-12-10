#!/bin/sh
# Attack A5, cheating member, in the four steps of "How to run each attack live".
# M3 plays Mallory: it sends d_3 * g instead of d_3. No Wireshark needed (program logs only).
# Both runs' logs are saved in evidence/A5_recording/. For the recording (at most 3 minutes): PAUSE=6 ./scripts/demo_a5.sh
set -eu
cd "$(dirname "$0")/.."
. ./scripts/attack_lib.sh

vault_setup() {  # fresh 3-of-5 vault, server started with the given args, all shares checked
    setup_roles M1 M2 M3 M4 M5
    printf 'Treasury vault: club savings 12,400 EGP\n' > "$TREASURY_RUNTIME/input.txt"
    "$PYTHON" -m treasury.founder vault "$TREASURY_RUNTIME/input.txt" --t 3 >/dev/null 2>&1
    start_server "$@"
    for i in 1 2 3 4 5; do member "M$i" --register --seq 1 --vault-check >/dev/null; done
}

open_vault() {  # prints the new opening number
    member M1 --seq "$1" --vault-open | awk '/^Vault opening / {print $3}'
}

say "STEP 1 - Goal: M3 (Mallory) sabotages the vault opening by sending d_3*g instead of d_3. Weakness: --weak no-proof (shares are sent without a Chaum-Pedersen proof)"

new_runtime a5-weak
WEAK_RUN=$TREASURY_RUNTIME
vault_setup --weak no-proof
say "STEP 2 - Server runs with --weak no-proof. M1 asks to open the vault; M1, M3 (cheating) and M5 send their d_i"
opening=$(open_vault 3)
note "Vault opening $opening requested by M1"
member M1 --weak no-proof --seq 4 --vault-approve "$opening" | grep -E "accepted|failed" || true
member M3 --weak no-proof --cheat --seq 3 --vault-approve "$opening" | grep -E "CHEATING|accepted|failed" || true
member M5 --weak no-proof --seq 3 --vault-approve "$opening" | grep -E "accepted|failed" || true
show_log server "WEAK no-proof: decryption share"

say "STEP 3 - Damage: three shares were accepted, but the vault does not open, and nothing says who cheated"
member M1 --seq 6 --vault-status "$opening" --output "$TREASURY_RUNTIME/opened.txt" | grep -E "verified|failed" || true
show_log server "vault opening|rejected and closed"
stop_background

say "STEP 4 - Secure version: restart WITHOUT --weak. Every d_i must come with a proof that it used the real share"
new_runtime a5-secure
SECURE_RUN=$TREASURY_RUNTIME
vault_setup
opening=$(open_vault 3)
note "Vault opening $opening requested by M1"
member M1 --seq 4 --vault-approve "$opening" | grep -E "accepted|failed" || true
member M3 --cheat --seq 3 --vault-approve "$opening" | grep -E "CHEATING|accepted|failed" || true
member M5 --seq 3 --vault-approve "$opening" | grep -E "accepted|failed" || true
show_log server "decryption share from"
member M1 --seq 6 --vault-status "$opening" --output "$TREASURY_RUNTIME/opened.txt" | grep -E "pending|verified" || true
note "M3 was caught and rejected. Another valid member, M4, approves instead:"
member M4 --seq 3 --vault-approve "$opening" | grep -E "accepted|failed" || true
member M1 --seq 8 --vault-status "$opening" --output "$TREASURY_RUNTIME/opened.txt" | grep -E "pending|verified" || true
show_log server "vault opening"
cmp "$TREASURY_RUNTIME/input.txt" "$TREASURY_RUNTIME/opened.txt" && note "Opened file is identical to the founder's file: $(cat "$TREASURY_RUNTIME/opened.txt")"
note "The line of code that stops M3 (server checks g^z = T1*h_i^e and c1^z = T2*d_i^e):"
grep -n "accepted = verify_decryption_share" treasury/vault_service.py
grep -n -A1 "return (pow(G, z, P) == T1" treasury/opening.py
stop_background

save_run_logs A5_recording "$WEAK_RUN" "$SECURE_RUN"
