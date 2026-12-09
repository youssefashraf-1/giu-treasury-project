#!/bin/sh
# Demonstrate synthetic spending votes over the real secure TCP channel.
set -eu
cd "$(dirname "$0")/.."
set -- 3 5
. ./scripts/vault_demo_setup.sh

run_vote() {
    base=$1
    yes_votes=$2
    expected=$3
    vote=$(member 1 --seq "$base" --vote-propose --body '{"amount":75,"reason":"Club event supplies"}' |
        awk '/^Spending vote / {print $3}')
    test -n "$vote"
    printf 'Spending proposal opened as vote %s.\n' "$vote"
    member 1 --seq "$((base + 1))" --vote-status "$vote"
    for i in $(seq 1 5); do
        choice=no
        if [ "$i" -le "$yes_votes" ]; then choice=yes; fi
        member "$i" --seq "$((base + 2))" --ballot "$vote" --choice "$choice"
    done
    member 1 --seq "$((base + 5))" --vote-status "$vote"
    member 1 --seq "$((base + 6))" --vote-approve "$vote"
    member 3 --seq "$((base + 6))" --vote-approve "$vote"
    pending=$(member 1 --seq "$((base + 8))" --vote-status "$vote")
    printf '%s\n' "$pending"
    case "$pending" in
        *"5/5 ballots, 2/3 tally approvals") ;;
        *) printf 'Expected a pending result at two approvals.\n' >&2; exit 1 ;;
    esac
    member 5 --seq "$((base + 6))" --vote-approve "$vote"
    tally=$(member 1 --seq "$((base + 9))" --vote-status "$vote")
    printf '%s\n' "$tally"
    test "$tally" = "Vote $vote total: $yes_votes yes, $((5 - yes_votes)) no | $expected"
}

run_vote 10 3 APPROVED
run_vote 30 2 REJECTED
printf 'Both aggregate outcomes verified. Matching server log: %s/logs/server.log\n' "$TREASURY_RUNTIME"
