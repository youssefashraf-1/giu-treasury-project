"""Weak modes and attacks A1, A5 and the frame replay: weak versions break, secure versions stop them."""
from datetime import date, timedelta
import base64
import logging
from pathlib import Path
import socket
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization

from treasury import mallory
from treasury.certificates import create_certificate
from treasury.channel import PlainChannel, SecureChannel, generate_p256_keypair
from treasury.channel import member_handshake, server_handshake
from treasury.config import G, GROUP, P
from treasury.framing import ProtocolError, recv_frame, send_frame
from treasury.opening import make_decryption_share
from treasury.requests import sign_request
from treasury.state import TreasuryState
from treasury.vault import EncryptedVault, publish_vault, share_path
from treasury.vault_service import VaultService

LOG = logging.getLogger("test-attacks")
LOG.addHandler(logging.NullHandler())
LOG.propagate = False


def pem(public_key):
    return public_key.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def in_thread(target, *args):
    box = {}

    def run():
        try:
            box["value"] = target(*args)
        except Exception as exc:  # recorded for the assertion in the main thread
            box["error"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, box


class Handshakes(unittest.TestCase):
    def setUp(self):
        self.founder, self.founder_pub = generate_p256_keypair()
        expiry = (date.today() + timedelta(days=1)).isoformat()
        self.server_key, server_pub = generate_p256_keypair()
        self.member_key, member_pub = generate_p256_keypair()
        self.server_cert = create_certificate(self.founder, "server", pem(server_pub), expiry).to_dict()
        self.member_cert = create_certificate(self.founder, "M1", pem(member_pub), expiry).to_dict()
        self.sockets = []

    def tearDown(self):
        for sock in self.sockets:
            sock.close()

    def pair(self):
        a, b = socket.socketpair()
        for sock in (a, b):
            sock.settimeout(10)
        self.sockets += [a, b]
        return a, b

    def server_side(self, sock, weak=frozenset()):
        return server_handshake(sock, self.server_key, self.server_cert, self.founder_pub,
                                {"M1"}, LOG, weak)

    def member_side(self, sock, weak=frozenset()):
        return member_handshake(sock, "M1", self.member_key, self.member_cert, self.founder_pub, LOG, weak)

    def test_unsigned_handshake_runs_without_any_signature(self):
        member_sock, server_sock = self.pair()
        weak = frozenset({"unsigned-handshake"})
        thread, box = in_thread(self.server_side, server_sock, weak)
        channel = self.member_side(member_sock, weak)
        thread.join(10)
        self.assertNotIn("error", box)
        self.assertIsInstance(channel, SecureChannel)
        channel.send(member_sock, {"type": "ping"}, LOG)
        self.assertEqual(box["value"][3].receive(server_sock, LOG), {"type": "ping"})

    def test_secure_member_refuses_an_unsigned_server(self):
        member_sock, server_sock = self.pair()
        thread, _ = in_thread(self.server_side, server_sock, frozenset({"unsigned-handshake"}))
        with self.assertRaisesRegex(ProtocolError, "server handshake signature missing"):
            self.member_side(member_sock)
        member_sock.close()
        thread.join(10)

    def test_no_encryption_sends_plain_json(self):
        member_sock, server_sock = self.pair()
        weak = frozenset({"no-encryption"})
        thread, box = in_thread(self.server_side, server_sock, weak)
        channel = self.member_side(member_sock, weak)
        thread.join(10)
        self.assertIsInstance(channel, PlainChannel)
        channel.send(member_sock, {"type": "login", "R": "abc"}, LOG)
        self.assertEqual(recv_frame(server_sock), b'{"R":"abc","type":"login"}')

    def run_mallory(self, weak, tamper):
        """M1 <-> Mallory (A1 proxy) <-> server, all over real sockets."""
        member_sock, mallory_front = self.pair()
        mallory_back, server_sock = self.pair()
        args = SimpleNamespace(listen_port=6000, server_port=5050, tamper=tamper, tamper_amount=5000,
                               record_login=False, record_file=None)
        with self.assertLogs("treasury-test-mallory", level="INFO") as seen:
            log = logging.getLogger("treasury-test-mallory")
            proxy, proxy_box = in_thread(mallory.attack_a1, mallory_front, mallory_back, args, log)
            server, server_box = in_thread(self.server_side, server_sock, weak)
            try:
                channel = self.member_side(member_sock, weak)
            except ProtocolError as exc:
                member_sock.close()
                server_sock.close()
                proxy.join(10)
                return exc, None, seen
            server.join(10)
            request = sign_request(self.member_key, GROUP, "M1", 1, "spend", {"amount": 50, "reason": "pizza"})
            channel.send(member_sock, request, LOG)
            received = server_box["value"][3].receive(server_sock, LOG)
            member_sock.close()
            server_sock.close()
            proxy.join(10)
        return None, received, seen

    def test_a1_mallory_reads_everything_with_the_unsigned_handshake(self):
        error, received, seen = self.run_mallory(frozenset({"unsigned-handshake"}), tamper=False)
        self.assertIsNone(error)
        self.assertEqual(received["body"], {"amount": 50, "reason": "pizza"})
        self.assertTrue(any("SIGNED REQUEST op=spend" in line and '"amount":50' in line for line in seen.output))
        self.assertTrue(any("HER OWN X" in line for line in seen.output))

    def test_a1_tampered_request_no_longer_matches_its_signature(self):
        from treasury.requests import verify_request
        error, received, _ = self.run_mallory(frozenset({"unsigned-handshake"}), tamper=True)
        self.assertIsNone(error)
        self.assertEqual(received["body"]["amount"], 5000)
        _, member_pub = self.member_key, self.member_key.public_key()
        self.assertFalse(verify_request(member_pub, received, 0, name="M1"))

    def test_a1_signed_handshake_stops_mallory(self):
        error, received, seen = self.run_mallory(frozenset(), tamper=False)
        self.assertIsInstance(error, ProtocolError)
        self.assertIn("server handshake signature invalid", str(error))
        self.assertIsNone(received)
        self.assertTrue(any("A1 FAILED" in line for line in seen.output))

    def test_replayed_frame_closes_the_channel(self):
        sender = SecureChannel(b"a" * 32, b"b" * 32)
        receiver = SecureChannel(b"b" * 32, b"a" * 32)
        a, b = self.pair()
        for _ in range(4):
            frame = sender.encrypt(b'{"type":"x"}')
            send_frame(a, frame)
            receiver.decrypt(recv_frame(b))
        send_frame(a, frame)  # Mallory resends the last captured frame (counter 3)
        with self.assertRaisesRegex(ProtocolError, "counter 3, expected 4"):
            receiver.decrypt(recv_frame(b))


class CheatingMember(unittest.TestCase):
    """A5: M3 sends d_3 * g instead of d_3."""

    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.data = Path(root.name) / "data"
        for name, value in (("DATA_DIR", self.data), ("VAULT_PATH", self.data / "server" / "vault.json")):
            patcher = patch(f"treasury.vault.{name}", value)
            patcher.start()
            self.addCleanup(patcher.stop)
        founder, founder_pub = generate_p256_keypair()
        source = Path(root.name) / "input"
        self.plaintext = b"club savings"
        source.write_bytes(self.plaintext)
        self.vault_id = publish_vault(source, 3, 5, founder)
        self.vault = EncryptedVault.load(founder_pub)
        self.keys = [generate_p256_keypair() for _ in range(5)]

    def service(self, weak):
        state = TreasuryState(self.data / "server" / "ledger.sqlite3")
        service = VaultService(self.vault, state.path, weak)
        seqs = {}

        def call(i, op, body):
            private, public = self.keys[i - 1]
            seqs[i] = seqs.get(i, 0) + 1
            request = sign_request(private, GROUP, f"M{i}", seqs[i], op, body)
            return state.record_request(f"M{i}", public, request, service.process)[1]
        return call

    def proof(self, i, cheat=False):
        share = int(share_path(f"M{i}", self.vault_id).read_text(), 16)
        manifest = self.vault.manifest
        proof = make_decryption_share(share, i, manifest.c1, manifest.member_key(i))
        if cheat:
            proof["d"] = format(int(proof["d"], 16) * G % P, "x")
        return proof

    def test_without_proofs_the_vault_fails_and_nobody_knows_why(self):
        call = self.service({"no-proof"})
        opening = call(1, "vault-open", {})["opening"]
        for i in (1, 3, 5):
            result = call(i, "vault-share", {"opening": opening, "vault": self.vault_id,
                                             "d": self.proof(i, cheat=(i == 3))["d"]})
        self.assertEqual(result["verified"], 3)
        with self.assertRaisesRegex(ProtocolError, "vault ciphertext authentication failed"):
            call(1, "vault-status", {"opening": opening})

    def test_with_proofs_the_cheater_is_rejected_and_another_member_opens(self):
        call = self.service(frozenset())
        opening = call(1, "vault-open", {})["opening"]
        params = {"opening": opening, "vault": self.vault_id}
        call(1, "vault-share", {**params, "proof": self.proof(1)})
        with self.assertRaisesRegex(ProtocolError, "vault proof rejected"):
            call(3, "vault-share", {**params, "proof": self.proof(3, cheat=True)})
        call(5, "vault-share", {**params, "proof": self.proof(5)})
        self.assertEqual(call(1, "vault-status", {"opening": opening})["status"], "pending")
        call(4, "vault-share", {**params, "proof": self.proof(4)})
        result = call(1, "vault-status", {"opening": opening})
        self.assertEqual(base64.b64decode(result["data"]), self.plaintext)

    def test_secure_server_refuses_a_share_without_proof(self):
        call = self.service(frozenset())
        opening = call(1, "vault-open", {})["opening"]
        with self.assertRaisesRegex(ProtocolError, "Unexpected message fields"):
            call(1, "vault-share", {"opening": opening, "vault": self.vault_id, "d": self.proof(1)["d"]})


if __name__ == "__main__":
    unittest.main()
