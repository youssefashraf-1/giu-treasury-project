"""Member commands for private ballot submission and full-roster tally approval."""
from .framing import ProtocolError, decode_json
from .opening import make_decryption_share
from .requests import exchange_signed_request
from .vault import VaultManifest
from .vault_client import checked_share
from .voting import encrypt_vote, sign_ballot, verify_ballot_board


def run_vote_command(args, channel, sock, private, founder_key, log) -> None:
    def send(seq, op, body, kind="vote-ok"):
        return exchange_signed_request(channel, sock, log, private, args.name, seq, op, body, kind)

    if args.vote_propose:
        proposal = decode_json(args.body.encode("utf-8"))
        result = send(args.seq, "vote-propose", proposal)
        print(f"Spending vote {result['vote']} opened")
        return

    if args.vote_status is not None:
        result = send(args.seq, "vote-status", {"vote": args.vote_status})
        number = result["vote"]
        if result["status"] == "pending":
            print(f"Vote {number} pending: {result['ballots']}/{result['members']} ballots, "
                  f"{result['verified']}/{result['threshold']} tally approvals")
        elif result["status"] == "tallied":
            outcome = "APPROVED" if result["approved"] else "REJECTED"
            print(f"Vote {number} total: {result['yes']} yes, {result['no']} no | {outcome}")
        else:
            print(f"Vote {number}: aggregate outside the tally range")
        return

    if args.ballot is not None:
        number = args.ballot
        result = send(args.seq, "vote-info", {"vote": number})
        manifest = VaultManifest.verify(result["manifest"], founder_key)
        choice = args.choice
        encrypted = encrypt_vote(int(choice == "yes"), manifest.commitments[0])
        ballot = sign_ballot(private, args.name, number, encrypted)
        result = send(args.seq + 1, "vote-ballot",
                      {"vote": number, "vault": manifest.id, "ballot": ballot})
        print(f"{args.name}: signed encrypted ballot accepted for vote {number} "
              f"({result['ballots']}/{result['members']})")
        return

    number = args.vote_approve
    result = send(args.seq, "vote-board", {"vote": number})
    manifest = VaultManifest.verify(result["manifest"], founder_key)
    c1, _ = verify_ballot_board(result["board"], manifest.member_count, number, founder_key)
    share = checked_share(args.name, manifest)
    if share is None:
        send(args.seq + 1, "vault-complaint",
             {"vault": manifest.id, "reason": "share commitment check failed"}, "vault-ok")
        raise ProtocolError("share commitment check failed; signed complaint recorded")
    log.info("verified the full signed ballot board for vote %d", number)
    index = int(args.name[1:])
    proof = make_decryption_share(share, index, c1, manifest.member_key(index))
    result = send(args.seq + 1, "vote-approve", {"vote": number, "vault": manifest.id, "proof": proof})
    print(f"{args.name}: aggregate proof accepted for vote {number} "
          f"({result['verified']}/{result['threshold']})")
