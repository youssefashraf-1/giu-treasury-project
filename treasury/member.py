"""Member entry point for secure login and signed treasury requests."""
import argparse
from getpass import getpass
from pathlib import Path
import re

from .channel import member_handshake
from .config import DATA_DIR, DEFAULT_N, G, GROUP, HOST, P, Q, SERVER_PORT, WEAKNESS_NAMES
from .config import validate_group
from .encoding import hex_prefix, parse_hex
from .framing import ProtocolError, decode_json, require_fields
from .identity import generate_identity, load_identity, write_new
from .logging_utils import get_logger
from .login import begin_interactive_login, make_interactive_response
from .login import make_noninteractive_response, register_login_secret
from .network import connect
from .requests import MAX_SEQUENCE, sign_request
from .vault_client import run_vault_command
from .vote_client import run_vote_command


def own_login_secret(name: str, register: bool) -> tuple[int, int]:
    path = DATA_DIR / name / "login.secret"
    if register:
        secret, _ = register_login_secret(name, P, Q, G)
        try:
            write_new(path, format(secret, "x").encode("ascii"))
        except FileExistsError:
            pass
    try:
        secret = parse_hex(path.read_text(encoding="ascii"), (Q.bit_length() + 3) // 4)
    except FileNotFoundError as exc:
        raise ProtocolError("use --register on the first run for this member") from exc
    if not 1 <= secret < Q:
        raise ProtocolError("invalid local login secret")
    return secret, pow(G, secret, P)


def require_reply(channel, sock, log, kind: str, *fields) -> dict:
    message = require_fields(channel.receive(sock, log), "type", *fields)
    if message["type"] != kind:
        raise ProtocolError(f"expected {kind} from server")
    return message


def login(sock, channel, name, mode, secret, commitment, log, weak=frozenset()) -> None:
    if mode == "interactive":
        k, R = begin_interactive_login()
        log.info("sending interactive commitment R=%s", hex_prefix(R))
        channel.send(sock, {"type": "login", "mode": mode, "R": format(R, "x")}, log)
        reply = require_reply(channel, sock, log, "challenge", "e")
        e = parse_hex(reply["e"], 32)
        z = make_interactive_response(secret, e, Q, k=k)
        del k
        proof = {"type": "proof", "z": format(z, "x")}
        log.info("received e=%s, sending proof z=%s", hex_prefix(e), hex_prefix(z))
    else:
        channel.send(sock, {"type": "login", "mode": mode}, log)
        reply = require_reply(channel, sock, log, "challenge", "N")
        nonce = parse_hex(reply["N"], 32)
        bind_nonce = "no-nonce" not in weak
        R, z = make_noninteractive_response(name, secret, commitment, nonce,
                                             bind_nonce=bind_nonce)
        if not bind_nonce:
            log.warning("WEAK no-nonce: building a replayable proof without the server nonce")
        proof = {"type": "proof", "R": format(R, "x"), "z": format(z, "x")}
        log.info("received N=%s, sending proof R=%s z=%s",
                 hex_prefix(nonce), hex_prefix(R), hex_prefix(z))
    channel.send(sock, proof, log)
    require_reply(channel, sock, log, "login-ok")
    log.info("%s login accepted", mode)


def main() -> None:
    parser = argparse.ArgumentParser(description="Treasury secure member")
    parser.add_argument("--name", default="M1")
    parser.add_argument("--n", type=int, default=DEFAULT_N)
    parser.add_argument("--host", choices=[HOST], default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--generate-key", action="store_true")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--login", choices=["interactive", "noninteractive"], default="interactive")
    parser.add_argument("--seq", type=int, help="send a signed request with this sequence number")
    parser.add_argument("--op", default="spend")
    parser.add_argument("--body", default='{"amount":50,"reason":"pizza"}')
    vault = parser.add_mutually_exclusive_group()
    vault.add_argument("--vault-check", action="store_true", help="check the founder-signed commitments")
    vault.add_argument("--vault-open", action="store_true", help="request a new vault opening")
    vault.add_argument("--vault-approve", type=int, metavar="ID", help="approve an opening")
    vault.add_argument("--vault-status", type=int, metavar="ID", help="retrieve an opening result")
    vault.add_argument("--vote-propose", action="store_true", help="open a signed spending proposal")
    vault.add_argument("--ballot", type=int, metavar="ID", help="submit one encrypted ballot")
    vault.add_argument("--vote-approve", type=int, metavar="ID", help="approve just the full aggregate tally")
    vault.add_argument("--vote-status", type=int, metavar="ID", help="view the aggregate vote result")
    parser.add_argument("--choice", choices=["yes", "no"], help="local choice for --ballot")
    parser.add_argument("--output", type=Path, help="new destination file for --vault-status")
    parser.add_argument("--weak", action="append", default=[], choices=sorted(WEAKNESS_NAMES),
                        help="switch on a deliberate weakness for an attack demo (repeatable)")
    parser.add_argument("--cheat", action="store_true",
                        help="attack A5: send d_i * g instead of d_i with --vault-approve")
    args = parser.parse_args()
    args.weak = frozenset(args.weak)
    uses_vault = (args.vault_check or args.vault_open or args.vault_approve is not None
                  or args.vault_status is not None)
    uses_vote = (args.vote_propose or args.ballot is not None or args.vote_approve is not None
                 or args.vote_status is not None)
    if (uses_vault or uses_vote) and args.seq is None:
        parser.error("vault and vote commands require --seq")
    if args.choice is not None and args.ballot is None:
        parser.error("--choice is only for --ballot")
    if args.cheat and args.vault_approve is None:
        parser.error("--cheat is only for --vault-approve")
    if (args.vault_status is not None) != (args.output is not None):
        parser.error("--vault-status and --output must be used together")
    two_requests = (args.vault_check or args.vault_approve is not None
                    or args.ballot is not None or args.vote_approve is not None)
    if two_requests and args.seq == MAX_SEQUENCE:
        parser.error("this action may need one more sequence number")
    validate_group()
    if not re.fullmatch(r"M[1-9][0-9]*", args.name) or not 1 <= int(args.name[1:]) <= args.n:
        parser.error("member name is outside the configured roster")
    if args.seq is not None and not 0 <= args.seq <= MAX_SEQUENCE:
        parser.error("sequence number must be a nonnegative, signed 64-bit integer")

    log = get_logger(args.name)
    try:
        if args.generate_key:
            generate_identity(args.name)
            log.info("generated member signing key and exported public key")
            return
        if args.ballot is not None and args.choice is None:
            args.choice = getpass("Private ballot (yes/no): ").strip().lower()
            if args.choice not in ("yes", "no"):
                raise ProtocolError("enter yes or no")
        for weakness in sorted(args.weak):
            log.warning("WEAK MODE --weak %s is ON: this member is deliberately insecure", weakness)
        private, certificate, founder_key = load_identity(args.name)
        secret, commitment = own_login_secret(args.name, args.register)
        with connect(args.host, args.port) as sock:
            channel = member_handshake(sock, args.name, private, certificate, founder_key, log,
                                       args.weak)
            if args.register:
                log.info("sending registration X_M=%s", hex_prefix(commitment))
                channel.send(sock, {"type": "register", "X_M": format(commitment, "x")}, log)
                require_reply(channel, sock, log, "registration-ok")
            login(sock, channel, args.name, args.login, secret, commitment, log, args.weak)
            del secret
            if uses_vault:
                run_vault_command(args, channel, sock, private, founder_key, log)
            elif uses_vote:
                run_vote_command(args, channel, sock, private, founder_key, log)
            elif args.seq is not None:
                body = decode_json(args.body.encode("utf-8"))
                if not isinstance(body, dict) or not args.op:
                    raise ProtocolError("the request needs an operation and a JSON object body")
                request = sign_request(private, GROUP, args.name, args.seq, args.op, body)
                log.info("sending signed request seq=%d op=%r signature=%s",
                         args.seq, args.op, request["sig"][:8])
                channel.send(sock, request, log)
                response = require_reply(channel, sock, log, "request-ok", "entry", "seq")
                if response["seq"] != args.seq:
                    raise ProtocolError("server acknowledged a different sequence number")
                log.info("server accepted seq=%d into ledger #%d", args.seq, response["entry"])
    except (ValueError, OSError, EOFError, ProtocolError, RecursionError) as exc:
        log.error("connection or setup failed: %s", exc)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
