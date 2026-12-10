"""Signed ephemeral P-256 handshake and authenticated AES-256-GCM frames."""
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .certificates import certified_key, sign, verify
from .config import GROUP
from .encoding import canonical_json, sha256
from .framing import ProtocolError, decode_json, recv_frame, recv_json, require_fields
from .framing import send_frame, send_json

P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
NONCE_BYTES = 12
TAG_BYTES = 16


def generate_p256_keypair():
    private = ec.derive_private_key(1 + secrets.randbelow(P256_ORDER - 1), ec.SECP256R1())
    return private, private.public_key()


def build_handshake_transcript(member_name: str, X_hex: str, Y_hex: str) -> list:
    return ["hs", GROUP, member_name, X_hex, Y_hex]


def derive_directional_keys(shared_secret: bytes, member_name: str,
                            X_hex: str, Y_hex: str) -> tuple[bytes, bytes]:
    transcript = canonical_json(build_handshake_transcript(member_name, X_hex, Y_hex))
    info = f"ICS505|{GROUP}|channel|".encode() + sha256(transcript)
    keypair = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=info).derive(shared_secret)
    return keypair[:32], keypair[32:]


def _point_hex(public_key) -> str:
    return public_key.public_bytes(serialization.Encoding.X962,
                                   serialization.PublicFormat.UncompressedPoint).hex()


def _decode_point(value: str):
    if (not isinstance(value, str) or len(value) != 130 or not value.startswith("04")
            or any(c not in "0123456789abcdef" for c in value)):
        raise ProtocolError("expected a lowercase uncompressed P-256 point")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(value))
    except ValueError as exc:
        raise ProtocolError("invalid P-256 point") from exc


class SecureChannel:
    """Owns one send key, one receive key, and a counter for each direction."""

    def __init__(self, send_key: bytes, receive_key: bytes):
        if len(send_key) != 32 or len(receive_key) != 32 or send_key == receive_key:
            raise ValueError("AES-256-GCM requires distinct 32-byte directional keys")
        self._sender = AESGCM(send_key)
        self._receiver = AESGCM(receive_key)
        self.send_counter = 0
        self.receive_counter = 0

    def encrypt(self, plaintext: bytes) -> bytes:
        try:
            nonce = self.send_counter.to_bytes(NONCE_BYTES, "big")
        except OverflowError as exc:
            raise ProtocolError("send counter exhausted") from exc
        frame = nonce + self._sender.encrypt(nonce, plaintext, None)
        self.send_counter += 1
        return frame

    def decrypt(self, frame: bytes) -> bytes:
        if len(frame) < NONCE_BYTES + TAG_BYTES:
            raise ProtocolError("truncated encrypted frame")
        nonce = frame[:NONCE_BYTES]
        counter = int.from_bytes(nonce, "big")
        if counter != self.receive_counter:
            raise ProtocolError(f"encrypted frame counter {counter}, expected {self.receive_counter}")
        try:
            plaintext = self._receiver.decrypt(nonce, frame[NONCE_BYTES:], None)
        except InvalidTag as exc:
            raise ProtocolError(f"AES-GCM authentication failed at counter {counter}") from exc
        self.receive_counter += 1
        return plaintext

    def send(self, sock, message: dict, log) -> None:
        frame = self.encrypt(canonical_json(message))
        send_frame(sock, frame)
        log.info("sent AES-GCM counter=%d (%d bytes)", self.send_counter - 1, len(frame))

    def receive(self, sock, log) -> dict | None:
        frame = recv_frame(sock)
        if frame is None:
            return None
        message = decode_json(self.decrypt(frame))
        if not isinstance(message, dict):
            raise ProtocolError("expected encrypted JSON object")
        log.info("received AES-GCM counter=%d authentication OK", self.receive_counter - 1)
        return message


class PlainChannel:
    """WEAK no-encryption: same interface as SecureChannel, but frames are plain JSON."""

    def __init__(self):
        self.send_counter = 0
        self.receive_counter = 0

    def send(self, sock, message: dict, log) -> None:
        frame = canonical_json(message)
        send_frame(sock, frame)
        log.info("WEAK no-encryption: sent PLAINTEXT frame %d (%d bytes)", self.send_counter, len(frame))
        self.send_counter += 1

    def receive(self, sock, log) -> dict | None:
        frame = recv_frame(sock)
        if frame is None:
            return None
        message = decode_json(frame)
        if not isinstance(message, dict):
            raise ProtocolError("expected JSON object")
        log.info("WEAK no-encryption: received PLAINTEXT frame %d", self.receive_counter)
        self.receive_counter += 1
        return message


def _channel(send_key: bytes, receive_key: bytes, weak):
    return PlainChannel() if "no-encryption" in weak else SecureChannel(send_key, receive_key)


def member_handshake(sock, name: str, private_key, certificate: dict, founder_key, log,
                     weak=frozenset()):
    ephemeral, public = generate_p256_keypair()
    X = _point_hex(public)
    send_json(sock, {"cert": certificate, "X": X})
    log.info("sent certificate and ephemeral X=%s", X[2:10])
    reply = recv_json(sock)
    if "unsigned-handshake" in weak:
        # A1 weakness: nobody signs the handshake, so a proxy can swap X and Y unnoticed.
        require_fields(reply, "cert", "Y")
        certified_key(reply["cert"], founder_key, "server")
        Y = reply["Y"]
        peer = _decode_point(Y)
        log.info("WEAK unsigned-handshake: server certificate OK, Y=%s, NO handshake signature checked",
                 Y[2:10])
        keys = derive_directional_keys(ephemeral.exchange(ec.ECDH(), peer), name, X, Y)
        del ephemeral
        return _channel(*keys, weak)
    if isinstance(reply, dict) and "sig" not in reply:
        raise ProtocolError("server handshake signature missing")
    require_fields(reply, "cert", "Y", "sig")
    server_key = certified_key(reply["cert"], founder_key, "server")
    Y = reply["Y"]
    peer = _decode_point(Y)
    if not verify(server_key, ["hs-server", GROUP, name, X, Y], reply["sig"]):
        raise ProtocolError("server handshake signature invalid")
    log.info("server certificate OK (group %s), Y=%s, handshake signature=%s OK",
             GROUP, Y[2:10], reply["sig"][:8])
    signature = sign(private_key, ["hs-member", GROUP, name, X, Y])
    send_json(sock, {"sig": signature})
    log.info("sent member handshake signature=%s", signature[:8])
    keys = derive_directional_keys(ephemeral.exchange(ec.ECDH(), peer), name, X, Y)
    del ephemeral
    return _channel(*keys, weak)


def server_handshake(sock, private_key, certificate: dict, founder_key, members, log,
                     weak=frozenset()):
    hello = require_fields(recv_json(sock), "cert", "X")
    name = hello["cert"].get("name") if isinstance(hello["cert"], dict) else None
    if name not in members:
        raise ProtocolError("certificate name is outside the configured member roster")
    member_key = certified_key(hello["cert"], founder_key, name)
    X = hello["X"]
    peer = _decode_point(X)
    log.info("handshake %s: certificate OK (group %s), X=%s", name, GROUP, X[2:10])
    ephemeral, public = generate_p256_keypair()
    Y = _point_hex(public)
    if "unsigned-handshake" in weak:
        send_json(sock, {"cert": certificate, "Y": Y})
        log.info("WEAK unsigned-handshake: sent server certificate, Y=%s, NO signature; "
                 "member signature NOT required", Y[2:10])
        member_key_bytes, server_key_bytes = derive_directional_keys(
            ephemeral.exchange(ec.ECDH(), peer), name, X, Y)
        del ephemeral
        return name, member_key, hello["cert"], _channel(server_key_bytes, member_key_bytes, weak)
    signature = sign(private_key, ["hs-server", GROUP, name, X, Y])
    send_json(sock, {"cert": certificate, "Y": Y, "sig": signature})
    log.info("sent server certificate, Y=%s, handshake signature=%s", Y[2:10], signature[:8])
    reply = recv_json(sock)
    if isinstance(reply, dict) and "sig" not in reply:
        raise ProtocolError("member handshake signature missing")
    require_fields(reply, "sig")
    if not verify(member_key, ["hs-member", GROUP, name, X, Y], reply["sig"]):
        raise ProtocolError("member handshake signature invalid")
    log.info("handshake %s: signature=%s OK", name, reply["sig"][:8])
    member_key_bytes, server_key_bytes = derive_directional_keys(
        ephemeral.exchange(ec.ECDH(), peer), name, X, Y)
    del ephemeral
    return name, member_key, hello["cert"], _channel(server_key_bytes, member_key_bytes, weak)
