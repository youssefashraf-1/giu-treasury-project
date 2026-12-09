"""Member-side vault commands over an authenticated Milestone 1 channel."""
import base64

from .config import G, P, Q
from .encoding import parse_hex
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
    proof = make_decryption_share(share, index, manifest.c1, h_i)
    result = send(args.seq + 1, "vault-share",
                  {"opening": args.vault_approve, "vault": manifest.id, "proof": proof})
    print(f"{args.name}: proof accepted for opening {result['opening']} "
          f"({result['verified']}/{result['threshold']} verified)")
