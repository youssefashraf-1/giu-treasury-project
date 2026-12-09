#!/bin/sh
# Run both threshold openings over the real secure TCP channel.
set -eu
cd "$(dirname "$0")/.."
. ./scripts/vault_demo_setup.sh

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
