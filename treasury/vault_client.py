"""Member-side vault commands over an authenticated Milestone 1 channel."""
import base64

from .config import G, P, Q
from .encoding import hex_prefix, parse_hex
from .framing import ProtocolError
from .identity import write_new
from .opening import HEX_DIGITS, make_decryption_share
from .requests import exchange_signed_request
from .sharing import verify_share
from .vault import VaultManifest, share_path


def checked_share(name, manifest) -> int | None:
    index = int(name[1:])
    manifest.member_key(index)
    try:
        share = parse_hex(share_path(name, manifest.id).read_text(encoding="ascii"), HEX_DIGITS)
    except (FileNotFoundError, ValueError):
        return None
    return share if verify_share(share, index, manifest.commitments, P, Q, G) else None


def run_vault_command(args, channel, sock, private, founder_key, log) -> None:
    def send(seq, op, body):
        return exchange_signed_request(channel, sock, log, private, args.name, seq, op, body, "vault-ok")

    if args.vault_open:
        result = send(args.seq, "vault-open", {})
        print(f"Vault opening {result['opening']} | {result['threshold']} approvals required")
        return
    if args.vault_status is not None:
        result = send(args.seq, "vault-status", {"opening": args.vault_status})
        if result["status"] == "pending":
            print(f"Vault opening {result['opening']} pending: {result['verified']}/{result['threshold']} approved")
            return
        write_new(args.output, base64.b64decode(result["data"], validate=True))
        print(f"Vault opening {result['opening']} verified: file saved to {args.output}")
        return

    result = send(args.seq, "vault-info", {"opening": args.vault_approve})
    manifest = VaultManifest.verify(result["manifest"], founder_key)
    index = int(args.name[1:])
    h_i = manifest.member_key(index)
    share = checked_share(args.name, manifest)
    if share is None:
        send(args.seq + 1, "vault-complaint",
             {"vault": manifest.id, "reason": "share commitment check failed"})
        raise ProtocolError("share commitment check failed; signed complaint recorded")
    log.info("founder signature and share commitment verified for vault %s", manifest.id[:12])
    if args.vault_check:
        print(f"{args.name}: share matches the founder's commitments")
        return
    weak = getattr(args, "weak", frozenset())
    cheat = getattr(args, "cheat", False)
    proof = make_decryption_share(share, index, manifest.c1, h_i)
    if cheat:
        # Attack A5: replace the honest d_i = c1^(s_i) with d_i * g. The proof still
        # belongs to the honest d_i, so a server that checks proofs rejects it.
        honest = parse_hex(proof["d"], HEX_DIGITS)
        proof["d"] = format(honest * G % P, "x")
        log.warning("CHEATING (A5): sending d_%d*g=%s instead of d_%d=%s",
                    index, proof["d"][:8], index, hex_prefix(honest))
    if "no-proof" in weak:
        log.warning("WEAK no-proof: sending d_%d=%s WITHOUT a proof", index, proof["d"][:8])
        body = {"opening": args.vault_approve, "vault": manifest.id, "d": proof["d"]}
    else:
        log.info("sending d_%d=%s with proof T1=%s T2=%s z=%s", index, proof["d"][:8],
                 proof["T1"][:8], proof["T2"][:8], proof["z"][:8])
        body = {"opening": args.vault_approve, "vault": manifest.id, "proof": proof}
    result = send(args.seq + 1, "vault-share", body)
    what = "share accepted WITHOUT a proof" if "no-proof" in weak else "proof accepted"
    print(f"{args.name}: {what} for opening {result['opening']} "
          f"({result['verified']}/{result['threshold']} verified)")
