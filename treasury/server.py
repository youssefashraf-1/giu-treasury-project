"""Loopback Milestone 1 server with authenticated sessions and a persistent ledger."""
import argparse
import sqlite3

from .channel import server_handshake
from .config import DATA_DIR, DEFAULT_N, G, GROUP, HOST, P, Q, SERVER_PORT, WEAKNESS_NAMES
from .config import validate_group
from .encoding import H, hex_prefix, parse_hex
from .framing import ProtocolError, require_fields
from .identity import generate_identity, load_identity
from .logging_utils import get_logger
from .login import is_group_element, verify_interactive_login
from .network import serve_connections
from .state import TreasuryState
from .vault import VAULT_PATH, EncryptedVault
from .vault_service import VAULT_OPERATIONS, VaultService
from .vote_service import VOTE_OPERATIONS, VoteService

LOGIN_HEX_DIGITS = (P.bit_length() + 3) // 4


def authenticate(sock, channel, name, state, log, weak=frozenset()) -> None:
    message = channel.receive(sock, log)
    if message and message.get("type") == "register":
        require_fields(message, "type", "X_M")
        commitment = parse_hex(message["X_M"], LOGIN_HEX_DIGITS)
        if not is_group_element(commitment, P, Q):
            raise ProtocolError("registration commitment is outside the login subgroup")
        added = state.register(name, commitment)
        log.info("registration %s X_M=%s: %s", name, hex_prefix(commitment),
                 "stored first commitment" if added else "same commitment already registered")
        channel.send(sock, {"type": "registration-ok"}, log)
        message = channel.receive(sock, log)

    commitment = state.commitment(name)
    if not message or message.get("type") != "login":
        raise ProtocolError("expected login before a signed request")

    if message.get("mode") == "interactive":
        require_fields(message, "type", "mode", "R")
        R = parse_hex(message["R"], LOGIN_HEX_DIGITS)
        if not is_group_element(R, P, Q):
            raise ProtocolError("interactive R is outside the login subgroup")
        e = state.issue_nonce()
        log.info("login %s interactive: received R=%s, sending e=%032x", name, hex_prefix(R), e)
        channel.send(sock, {"type": "challenge", "e": f"{e:032x}"}, log)
        proof = require_fields(channel.receive(sock, log), "type", "z")
    elif message.get("mode") == "noninteractive":
        require_fields(message, "type", "mode")
        nonce = state.issue_nonce()
        log.info("login %s noninteractive: sending one-time N=%032x", name, nonce)
        channel.send(sock, {"type": "challenge", "N": f"{nonce:032x}"}, log)
        proof = require_fields(channel.receive(sock, log), "type", "R", "z")
        R = parse_hex(proof["R"], LOGIN_HEX_DIGITS)
        if "no-nonce" in weak:
            e = H("login", name, commitment, R, q=Q)
            log.warning("WEAK no-nonce: verifying the login without binding it to N")
        else:
            e = H("login", name, commitment, R, nonce, q=Q)
    else:
        raise ProtocolError("unknown login mode")
    if proof["type"] != "proof":
        raise ProtocolError("expected login proof")
    z = parse_hex(proof["z"], LOGIN_HEX_DIGITS)
    accepted = verify_interactive_login(R, z, e, commitment, P, Q, G)
    log.info("login %s %s: R=%s e=%s z=%s X_M=%s g^z = R*X_M^e: %s",
             name, message["mode"], hex_prefix(R), hex_prefix(e), hex_prefix(z),
             hex_prefix(commitment), "OK" if accepted else "FAILED")
    if not accepted:
        raise ProtocolError("login proof rejected")
    channel.send(sock, {"type": "login-ok"}, log)


def session(sock, address, identity, members, state, log, vault=None, votes=None,
            weak=frozenset()) -> None:
    name = f"peer at {address[0]}:{address[1]}"
    try:
        name, member_key, member_cert, channel = server_handshake(sock, *identity, members, log, weak)
        authenticate(sock, channel, name, state, log, weak)
        while True:
            request = channel.receive(sock, log)
            if request is None:
                log.info("connection %s closed", name)
                return
            op = request.get("op")
            if isinstance(op, str) and op in VAULT_OPERATIONS:
                if vault is None:
                    raise ProtocolError("no vault configured; run founder vault setup and restart the server")
                entry, result = state.record_request(name, member_key, request, vault.process)
                audit = {key: value for key, value in result.items() if key not in {"data", "manifest"}}
                log.info("vault %s %s seq=%d ledger #%d %s", name, op, request["seq"], entry, audit)
                channel.send(sock, {"type": "vault-ok", "result": result, "seq": request["seq"]}, log)
                continue
            if isinstance(op, str) and op in VOTE_OPERATIONS:
                if votes is None:
                    raise ProtocolError("voting requires a configured threshold vault")

                def apply_vote(db, member, signed_request, entry):
                    return votes.process(db, member, signed_request, entry, member_key, member_cert)

                entry, result = state.record_request(name, member_key, request, apply_vote)
                audit = {key: value for key, value in result.items()
                         if key not in {"manifest", "board", "proposal"}}
                log.info("vote %s %s seq=%d ledger #%d %s", name, op, request["seq"], entry, audit)
                channel.send(sock, {"type": "vote-ok", "result": result, "seq": request["seq"]}, log)
                continue
            entry = state.append_request(name, member_key, request)
            amount = request["body"].get("amount")
            log.info("request %s seq=%d op=%r amount=%r signature=%s OK, ledger #%d",
                     name, request["seq"], request["op"], amount, request["sig"][:8], entry)
            channel.send(sock, {"type": "request-ok", "entry": entry, "seq": request["seq"]}, log)
    except (ProtocolError, ValueError, OSError, RecursionError) as exc:
        log.warning("connection %s rejected and closed: %s", name, exc)
    except sqlite3.Error:
        log.exception("connection %s closed because the state store failed", name)


def main() -> None:
    parser = argparse.ArgumentParser(description="Treasury secure server")
    parser.add_argument("--name", choices=["server"], default="server")
    parser.add_argument("--host", choices=[HOST], default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--n", type=int, default=DEFAULT_N)
    parser.add_argument("--weak", action="append", default=[], choices=sorted(WEAKNESS_NAMES),
                        help="switch on a deliberate weakness for an attack demo (repeatable)")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--generate-key", action="store_true")
    action.add_argument("--ledger", action="store_true")
    args = parser.parse_args()
    validate_group()
    if args.n < 1:
        parser.error("n must be positive")
    log = get_logger("server")
    state_path = DATA_DIR / "server" / "ledger.sqlite3"
    try:
        if args.generate_key:
            generate_identity("server")
            log.info("generated server signing key and exported public key")
            return
        if args.ledger:
            if not state_path.is_file():
                raise FileNotFoundError("server ledger has not been initialized")
            for entry, member, request in TreasuryState(state_path).entries():
                print(f"{entry} {member} {request}")
            return
        identity = load_identity("server")
        state = TreasuryState(state_path)
        members = {f"M{i}" for i in range(1, args.n + 1)}
        weak = frozenset(args.weak)
        for weakness in sorted(weak):
            log.warning("WEAK MODE --weak %s is ON: this server is deliberately insecure", weakness)
        vault = votes = None
        if VAULT_PATH.is_file():
            encrypted = EncryptedVault.load(identity[2])
            manifest = encrypted.manifest
            if manifest.member_count != args.n:
                raise ProtocolError("server --n differs from the founder-signed vault roster")
            vault = VaultService(encrypted, state_path, weak, log)
            votes = VoteService(manifest, state_path)
            log.info("loaded founder-signed vault %s (%d of %d)",
                     manifest.id[:12], manifest.threshold, manifest.member_count)
        log.info("loaded founder-signed server certificate for group %s", GROUP)

        def handle_connection(sock, address):
            session(sock, address, identity, members, state, log, vault, votes, weak)

        serve_connections(handle_connection, args.host, args.port, log)
    except KeyboardInterrupt:
        log.info("server stopped")
    except (OSError, ValueError, ProtocolError, sqlite3.Error) as exc:
        log.error("server failed: %s", exc)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
