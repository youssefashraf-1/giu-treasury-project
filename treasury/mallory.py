"""Mallory: an attacker proxy between a member (port 6000) and the server (port 5050).

Attacks
  A1      Man in the middle on the handshake. Mallory runs her own ECDH with each
          side and re-encrypts every frame, so she reads M1's login and requests.
          --tamper also changes the amount in M1's signed request: the server
          still rejects it because the request signature covers the body.
          Against the secure (signed) handshake M1 detects her and hangs up.
  A4      Replays M1's recorded non-interactive (R, z) proof while M1 is offline.
          --weak no-nonce removes the fresh server nonce from the proof hash.
  replay  Mallory relays the secure channel untouched, then resends one captured
          encrypted frame. The server sees a repeated nonce counter and closes.

A5 (cheating member) needs no proxy: run the cheating member with --cheat.

Mallory never reads another program's private files. She only uses what she sees
on the wire plus keys she makes herself.
"""
import argparse
import json
import socket
import threading
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from .channel import NONCE_BYTES, SecureChannel, _decode_point, _point_hex
from .channel import derive_directional_keys, generate_p256_keypair, member_handshake
from .certificates import public_key_from_pem
from .config import DATA_DIR, HOST, MALLORY_PORT, RUNTIME_DIR, SERVER_PORT, WEAKNESS_NAMES
from .config import validate_group
from .encoding import canonical_json
from .framing import ProtocolError, decode_json, recv_frame, recv_json, send_frame, send_json
from .logging_utils import get_logger

RELAY_TIMEOUT_SECONDS = 30
HANDSHAKE_FRAMES_FROM_MEMBER = 2  # {"cert", "X"} and {"sig"} in the signed handshake


def short(value, width=8) -> str:
    text = value if isinstance(value, str) else json.dumps(value, separators=(",", ":"))
    return text if len(text) <= width else text[:width]


def describe(message: dict) -> str:
    """One readable line for a decrypted message, showing what Mallory learned."""
    kind = message.get("type")
    if "op" in message and "sig" in message:
        return (f"SIGNED REQUEST op={message['op']} seq={message['seq']} "
                f"body={json.dumps(message['body'], separators=(',', ':'))} sig={short(message['sig'])}")
    if kind == "register":
        return f"registration X_M={short(message['X_M'])}"
    if kind == "login":
        extra = f" R={short(message['R'])}" if "R" in message else ""
        return f"LOGIN mode={message.get('mode')}{extra}"
    if kind == "challenge":
        return "challenge " + " ".join(f"{k}={short(v)}" for k, v in message.items() if k != "type")
    if kind == "proof":
        return "LOGIN PROOF " + " ".join(f"{k}={short(v)}" for k, v in message.items() if k != "type")
    fields = " ".join(f"{k}={short(v, 24)}" for k, v in message.items())
    return fields[:160]


def close_both(*socks) -> None:
    for sock in socks:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def relay(source, target, transform, log, label) -> None:
    """Move frames one way until either side stops, then stop the other side too."""
    try:
        while True:
            frame = recv_frame(source)
            if frame is None:
                log.info("%s: connection closed", label)
                return
            out = transform(frame)
            if out is not None:
                send_frame(target, out)
    except (ProtocolError, OSError) as exc:
        log.info("%s: stopped (%s)", label, exc)
    finally:
        close_both(source, target)


def run_pair(handler, member_sock, server_sock):
    """Run the two relay directions in parallel and wait for both."""
    threads = [threading.Thread(target=fn, daemon=True) for fn in handler]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    member_sock.close()
    server_sock.close()


def attack_a1(member_sock, server_sock, args, log) -> None:
    hello = recv_json(member_sock)
    if not isinstance(hello, dict) or "cert" not in hello or "X" not in hello:
        log.info("A1: unexpected first message, giving up")
        return
    name = hello["cert"].get("name", "?")
    X_member = hello["X"]
    login_mode = None
    log.info("A1: intercepted %s hello on :%d, certificate for %s, X=%s",
             name, args.listen_port, name, X_member[2:10])

    my_x, my_X_pub = generate_p256_keypair()
    X_mallory = _point_hex(my_X_pub)
    send_json(server_sock, {"cert": hello["cert"], "X": X_mallory})
    log.info("A1: sent %s's certificate to the server on :%d with HER OWN X=%s (M1 sent X=%s)",
             name, args.server_port, X_mallory[2:10], X_member[2:10])

    reply = recv_json(server_sock)
    if not isinstance(reply, dict) or "Y" not in reply:
        log.info("A1: server refused the handshake")
        return
    Y_server = reply["Y"]
    my_y, my_Y_pub = generate_p256_keypair()
    Y_mallory = _point_hex(my_Y_pub)
    fake = {"cert": reply["cert"], "Y": Y_mallory}
    if "sig" in reply:
        # She cannot sign as the server. The best she can do is pass on the real
        # signature, which covers (X_mallory, Y_server), not (X_member, Y_mallory).
        fake["sig"] = reply["sig"]
        log.info("A1: server sent Y=%s WITH signature=%s over (%s, X=%s, Y=%s); "
                 "she cannot sign for her Y=%s, so she forwards the server's signature",
                 Y_server[2:10], reply["sig"][:8], name, X_mallory[2:10], Y_server[2:10], Y_mallory[2:10])
    else:
        log.info("A1: server sent Y=%s with NO signature; she sends %s her own Y=%s",
                 Y_server[2:10], name, Y_mallory[2:10])
    send_json(member_sock, fake)

    if "sig" in reply:
        answer = recv_json(member_sock)
        if answer is None:
            log.info("A1 FAILED: %s closed the connection; the server's handshake signature "
                     "did not match the X and Y that %s saw", name, name)
        else:
            send_json(server_sock, answer)
            log.info("A1: forwarded %s's handshake signature; it covers the wrong X and Y", name)
            recv_json(server_sock)
            log.info("A1 FAILED: the server closed the connection")
        return

    m2s, s2m = derive_directional_keys(my_y.exchange(ec.ECDH(), _decode_point(X_member)),
                                       name, X_member, Y_mallory)
    to_member = SecureChannel(s2m, m2s)          # Mallory pretends to be the server
    m2s, s2m = derive_directional_keys(my_x.exchange(ec.ECDH(), _decode_point(Y_server)),
                                       name, X_mallory, Y_server)
    to_server = SecureChannel(m2s, s2m)          # Mallory pretends to be the member
    del my_x, my_y
    log.info("A1: two separate AES-GCM channels set up (%s<->Mallory, Mallory<->server); "
             "she now decrypts and re-encrypts every frame", name)

    def member_to_server(frame):
        nonlocal login_mode
        message = decode_json(to_member.decrypt(frame))
        log.info("A1 read %s -> server: %s", name, describe(message))
        if message.get("type") == "login":
            login_mode = message.get("mode")
        if (args.record_login and name == "M1" and login_mode == "noninteractive"
                and message.get("type") == "proof" and {"R", "z"} <= message.keys()):
            path = Path(args.record_file) if args.record_file else RUNTIME_DIR / "mallory_recording.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            recording = {"name": name, "certificate": hello["cert"],
                         "proof": {"R": message["R"], "z": message["z"]}}
            path.write_text(json.dumps(recording, sort_keys=True, separators=(",", ":")) + "\n",
                            encoding="utf-8")
            log.info("A4 recording: saved M1's public certificate and non-interactive proof "
                     "R=%s z=%s to %s", short(message["R"]), short(message["z"]), path)
        if args.tamper and isinstance(message, dict) and "op" in message and "sig" in message:
            body = message.get("body")
            if isinstance(body, dict) and "amount" in body:
                before = body["amount"]
                message = {**message, "body": {**body, "amount": args.tamper_amount}}
                log.info("A1 TAMPER: changed amount %s -> %s and kept %s's signature=%s",
                         before, args.tamper_amount, name, message["sig"][:8])
        return to_server.encrypt(canonical_json(message))

    def server_to_member(frame):
        message = decode_json(to_server.decrypt(frame))
        log.info("A1 read server -> %s: %s", name, describe(message))
        return to_member.encrypt(canonical_json(message))

    run_pair([lambda: relay(member_sock, server_sock, member_to_server, log, f"{name} -> server"),
              lambda: relay(server_sock, member_sock, server_to_member, log, f"server -> {name}")],
             member_sock, server_sock)


def attack_a4(args, log) -> bool:
    """Replay a recorded M1 non-interactive proof over Mallory's own weak session."""
    path = Path(args.record_file) if args.record_file else RUNTIME_DIR / "mallory_recording.json"
    try:
        recording = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log.error("A4: cannot read recorded login proof %s: %s", path, exc)
        return False
    if (not isinstance(recording, dict) or recording.get("name") != "M1"
            or not isinstance(recording.get("certificate"), dict)
            or not isinstance(recording.get("proof"), dict)
            or set(recording["proof"]) != {"R", "z"}
            or any(not isinstance(recording["proof"][key], str) for key in ("R", "z"))):
        log.error("A4: recording must contain M1's public certificate and an R,z proof")
        return False

    try:
        founder_key = public_key_from_pem((DATA_DIR / "founder.pub").read_text(encoding="ascii"))
        with socket.create_connection((HOST, args.server_port), timeout=RELAY_TIMEOUT_SECONDS) as sock:
            sock.settimeout(RELAY_TIMEOUT_SECONDS)
            log.info("A4: M1 is offline; Mallory connects directly to the server using M1's public certificate")
            channel = member_handshake(sock, "M1", None, recording["certificate"], founder_key,
                                       log, frozenset({"unsigned-handshake"}))
            channel.send(sock, {"type": "login", "mode": "noninteractive"}, log)
            challenge = channel.receive(sock, log)
            if not isinstance(challenge, dict) or challenge.get("type") != "challenge" or "N" not in challenge:
                log.error("A4: server did not issue the expected non-interactive challenge")
                return False
            log.info("A4: received fresh N=%s and ignored it", short(challenge["N"]))
            channel.send(sock, {"type": "proof", **recording["proof"]}, log)
            reply = channel.receive(sock, log)
            if isinstance(reply, dict) and reply.get("type") == "login-ok":
                log.info("A4: replayed M1's recorded (R,z); server accepted login while M1 is offline")
                return True
            log.info("A4: replay rejected; server did not accept M1's recorded proof")
            return False
    except (OSError, ValueError, ProtocolError) as exc:
        log.info("A4: replay rejected or connection failed: %s", exc)
        return False


def attack_replay(member_sock, server_sock, args, log) -> None:
    seen = {"frames": 0, "replayed": False}

    def member_to_server(frame):
        index = seen["frames"]
        seen["frames"] += 1
        if index < HANDSHAKE_FRAMES_FROM_MEMBER:
            log.info("replay: relayed clear handshake frame %d (%d bytes)", index, len(frame))
            return frame
        counter = int.from_bytes(frame[:NONCE_BYTES], "big")
        log.info("replay: captured encrypted frame counter=%d (%d bytes), cannot read it", counter, len(frame))
        if counter == args.replay_counter and not seen["replayed"]:
            seen["replayed"] = True
            send_frame(server_sock, frame)
            log.info("replay: RESENDING the same frame counter=%d (%d bytes) to the server",
                     counter, len(frame))
        return frame

    def server_to_member(frame):
        return frame

    run_pair([lambda: relay(member_sock, server_sock, member_to_server, log, "member -> server"),
              lambda: relay(server_sock, member_sock, server_to_member, log, "server -> member")],
             member_sock, server_sock)
    if seen["replayed"]:
        log.info("replay: the server closed the connection after the repeated counter")


def main():
    parser = argparse.ArgumentParser(description="Mallory, the attacker proxy")
    parser.add_argument("--attack", required=True, choices=["A1", "A4", "replay"])
    parser.add_argument("--weak", choices=sorted(WEAKNESS_NAMES),
                        help="the weakness switched on in the victims (logged for the demo)")
    parser.add_argument("--listen-port", type=int, default=MALLORY_PORT)
    parser.add_argument("--server-port", type=int, default=SERVER_PORT)
    parser.add_argument("--connections", type=int, default=0,
                        help="stop after this many member connections (0 = run until Ctrl+C)")
    parser.add_argument("--tamper", action="store_true", help="A1: change the amount in signed requests")
    parser.add_argument("--tamper-amount", type=int, default=5000)
    parser.add_argument("--record-login", action="store_true",
                        help="A1: save M1's public certificate and non-interactive proof for A4")
    parser.add_argument("--record-file", help="A4 recording path (default: runtime/mallory_recording.json)")
    parser.add_argument("--replay-counter", type=int, default=3,
                        help="replay: which encrypted member frame to resend (3 = the signed "
                             "request after --register and an interactive login)")
    args = parser.parse_args()
    validate_group()
    log = get_logger("mallory")
    if args.attack == "A4":
        log.info("attack A4, victims' weakness: %s; connecting directly to %s:%d",
                 args.weak or "none (secure version)", HOST, args.server_port)
        attack_a4(args, log)
        return
    log.info("attack %s, victims' weakness: %s; listening on %s:%d, server at %s:%d",
             args.attack, args.weak or "none (secure version)", HOST, args.listen_port, HOST, args.server_port)
    attack = attack_a1 if args.attack == "A1" else attack_replay

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((HOST, args.listen_port))
        listener.listen()
        handled = 0
        try:
            while not args.connections or handled < args.connections:
                member_sock, address = listener.accept()
                handled += 1
                log.info("member connected from %s:%d (connection %d)", *address, handled)
                member_sock.settimeout(RELAY_TIMEOUT_SECONDS)
                try:
                    server_sock = socket.create_connection((HOST, args.server_port),
                                                           timeout=RELAY_TIMEOUT_SECONDS)
                except OSError as exc:
                    log.info("cannot reach the server: %s", exc)
                    member_sock.close()
                    continue
                try:
                    attack(member_sock, server_sock, args, log)
                except (ProtocolError, OSError, ValueError) as exc:
                    log.info("connection ended: %s", exc)
                finally:
                    member_sock.close()
                    server_sock.close()
        except KeyboardInterrupt:
            pass
    log.info("mallory stopped")


if __name__ == "__main__":
    main()
