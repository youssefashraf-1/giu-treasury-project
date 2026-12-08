"""Verify the secure protocol and defensive rejection paths."""
from datetime import date, timedelta
import logging
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization

from treasury.certificates import certified_key, create_certificate, sign
from treasury.channel import SecureChannel, derive_directional_keys, generate_p256_keypair, member_handshake
from treasury.config import G, GROUP, P, Q
from treasury.encoding import H
from treasury.framing import ProtocolError, recv_frame, send_frame
from treasury.login import begin_interactive_login, is_group_element, make_interactive_response
from treasury.login import make_noninteractive_response, register_login_secret, verify_interactive_login
from treasury.requests import sign_request, verify_request
from treasury.state import TreasuryState


def public_pem(public_key):
    return public_key.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


class Certificates(unittest.TestCase):
    def setUp(self):
        self.founder, self.founder_pub = generate_p256_keypair()
        _, self.member_pub = generate_p256_keypair()
        self.expiry = (date.today() + timedelta(days=1)).isoformat()
        self.certificate = self.issue(self.founder)

    def issue(self, issuer):
        return create_certificate(issuer, "M1", public_pem(self.member_pub), self.expiry).to_dict()

    def test_founder_issued_certificate_accepted(self):
        verified = certified_key(self.certificate, self.founder_pub, "M1")
        self.assertEqual(verified.public_numbers(), self.member_pub.public_numbers())

    def test_wrong_issuer_group_and_name_refused(self):
        other, _ = generate_p256_keypair()
        foreign = {**self.certificate, "group": "11-22-33"}
        del foreign["sig"]
        foreign["sig"] = sign(self.founder, foreign)
        for cert, name, reason in (
            (self.issue(other), "M1", "founder signature"),
            (foreign, "M1", "group mismatch"),
            (self.certificate, "M2", "name mismatch"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ProtocolError, reason):
                certified_key(cert, self.founder_pub, name)

    def test_handshake_stops_when_server_signature_is_missing(self):
        member, _ = generate_p256_keypair()
        with patch("treasury.channel.send_json") as sent, patch(
                "treasury.channel.recv_json", return_value={"cert": {}, "Y": ""}):
            with self.assertRaisesRegex(ProtocolError, "server handshake signature missing"):
                member_handshake(None, "M1", member, self.certificate, self.founder_pub,
                                 logging.getLogger(__name__))
            sent.assert_called_once()

    def test_expired_certificate_refused(self):
        self.expiry = (date.today() - timedelta(days=1)).isoformat()
        with self.assertRaisesRegex(ProtocolError, "expired"):
            certified_key(self.issue(self.founder), self.founder_pub, "M1")


class Channel(unittest.TestCase):
    def setUp(self):
        self.member = SecureChannel(b"a" * 32, b"b" * 32)
        self.server = SecureChannel(b"b" * 32, b"a" * 32)

    def test_directional_keys_are_bound_to_the_transcript(self):
        context = (b"s" * 32, "M1", "X", "Y")
        upstream, downstream = derive_directional_keys(*context)
        self.assertEqual(len(upstream), 32)
        self.assertEqual(len(downstream), 32)
        self.assertNotEqual(upstream, downstream)
        self.assertNotEqual((upstream, downstream), derive_directional_keys(*context[:-1], "new Y"))

    def test_binary_frame_round_trip_and_independent_counters(self):
        left, right = socket.socketpair()
        with left, right:
            for i in range(2):
                packet = self.member.encrypt(b"message")
                self.assertEqual(packet[:12], i.to_bytes(12, "big"))
                send_frame(left, packet)
                self.assertEqual(self.server.decrypt(recv_frame(right)), b"message")
            reply = self.server.encrypt(b"reply")
            self.assertEqual(reply[:12], bytes(12))
            self.assertEqual(self.member.decrypt(reply), b"reply")

    def test_used_counter_refused_without_advancing(self):
        frame = self.member.encrypt(b"test")
        self.assertEqual(self.server.decrypt(frame), b"test")
        with self.assertRaisesRegex(ProtocolError, "counter 0, expected 1"):
            self.server.decrypt(frame)
        self.assertEqual(self.server.receive_counter, 1)

    def test_invalid_tag_refused_without_advancing(self):
        frame = self.member.encrypt(b"test")
        invalid = frame[:-1] + bytes([frame[-1] ^ 1])
        with self.assertRaisesRegex(ProtocolError, "authentication failed"):
            self.server.decrypt(invalid)
        self.assertEqual(self.server.receive_counter, 0)


class LoginAndLedger(unittest.TestCase):
    def test_interactive_proof_and_subgroup(self):
        x, X = register_login_secret("M1", P, Q, G)
        k, R = begin_interactive_login()
        e = (1 << 127) + 15
        z = make_interactive_response(x, e, Q, k=k)
        self.assertTrue(verify_interactive_login(R, z, e, X, P, Q, G))
        for value in (0, 1, P - 1, P):
            self.assertFalse(is_group_element(value, P, Q))
        self.assertFalse(verify_interactive_login(1, z, e, X, P, Q, G))

    def test_noninteractive_proof_is_bound_to_fresh_challenge(self):
        x, X = register_login_secret("M1", P, Q, G)
        R, z = make_noninteractive_response("M1", x, X, 345)
        original = H("login", "M1", X, R, 345, q=Q)
        different = H("login", "M1", X, R, 346, q=Q)
        self.assertTrue(verify_interactive_login(R, z, original, X, P, Q, G))
        self.assertFalse(verify_interactive_login(R, z, different, X, P, Q, G))

    def test_registration_and_nonce_invariants_survive_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.db"
            state = TreasuryState(path)
            self.assertTrue(state.register("M1", 4))
            with patch("treasury.state.secrets.randbits", side_effect=[10, 10, 21]):
                self.assertEqual(state.issue_nonce(), 10)
                restarted = TreasuryState(path)
                self.assertEqual(restarted.issue_nonce(), 21)
            self.assertEqual(restarted.commitment("M1"), 4)
            self.assertFalse(restarted.register("M1", 4))
            with self.assertRaisesRegex(ProtocolError, "different login commitment"):
                restarted.register("M1", 16)

    def test_signature_covers_body_member_group_and_sequence(self):
        private, public = generate_p256_keypair()
        request = sign_request(private, GROUP, "M1", 5, "spend", {"amount": 50})
        self.assertTrue(verify_request(public, request, 4, name="M1"))
        self.assertFalse(verify_request(public, request, 5, name="M1"))
        self.assertFalse(verify_request(public, request, 4, name="M2"))
        self.assertFalse(verify_request(public, request, 4, name="M1", group="11-22-33"))
        changed_body = {**request, "body": {"amount": 60}}
        self.assertFalse(verify_request(public, changed_body, 4, name="M1"))

    def test_only_valid_increasing_requests_reach_persistent_ledger(self):
        private, public = generate_p256_keypair()
        first = sign_request(private, GROUP, "M1", 1, "spend", {"amount": 50})
        second = sign_request(private, GROUP, "M1", 2, "spend", {"amount": 60})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.db"
            state = TreasuryState(path)
            self.assertEqual(state.append_request("M1", public, first), 1)
            restarted = TreasuryState(path)
            with self.assertRaises(ProtocolError):
                restarted.append_request("M1", public, first)
            self.assertEqual(restarted.append_request("M1", public, second), 2)
            self.assertEqual(len(restarted.entries()), 2)
