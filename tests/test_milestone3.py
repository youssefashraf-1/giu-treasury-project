"""Check signed ballots, aggregate-only approval, and persistent tally decisions."""
from datetime import date, timedelta
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization

from treasury.certificates import create_certificate
from treasury.channel import generate_p256_keypair
from treasury.config import GROUP
from treasury.framing import ProtocolError
from treasury.opening import make_decryption_share
from treasury.requests import sign_request
from treasury.state import TreasuryState
from treasury.vault import VaultManifest, create_vault
from treasury.vote_service import VoteService
from treasury.voting import encrypt_vote, sign_ballot, verify_ballot, verify_ballot_board


class VoteTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = TreasuryState(Path(directory.name) / "state.db")
        founder, self.founder_pub = generate_p256_keypair()
        package, self.shares = create_vault(b"test vault", 2, 3, founder)
        self.manifest = VaultManifest.verify(package["manifest"], self.founder_pub)
        self.service = VoteService(self.manifest, self.state.path)
        self.roles = {}
        self.next_seq = {}
        for name in ("M1", "M2", "M3"):
            private, public = generate_p256_keypair()
            pem = public.public_bytes(serialization.Encoding.PEM,
                                      serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
            expiry = (date.today() + timedelta(days=1)).isoformat()
            cert = create_certificate(founder, name, pem, expiry).to_dict()
            self.roles[name] = private, public, cert
            self.next_seq[name] = 1

    def call(self, name, op, body):
        private, public, cert = self.roles[name]
        seq = self.next_seq[name]
        request = sign_request(private, GROUP, name, seq, op, body)

        def apply(db, member, signed_request, entry):
            return self.service.process(db, member, signed_request, entry, public, cert)

        _, response = self.state.record_request(name, public, request, apply)
        self.next_seq[name] += 1
        return response

    def ballot(self, name, number, bit):
        private, _, _ = self.roles[name]
        return sign_ballot(private, name, number, encrypt_vote(bit, self.manifest.commitments[0]))

    def test_signature_is_bound_to_vote_and_member(self):
        ballot = self.ballot("M1", 1, 0)
        _, public, _ = self.roles["M1"]
        self.assertEqual(len(verify_ballot(ballot, public, "M1", 1)), 2)
        for name, number in (("M1", 2), ("M2", 1)):
            with self.subTest(name=name, number=number):
                with self.assertRaisesRegex(ProtocolError, "signature rejected"):
                    verify_ballot(ballot, public, name, number)
        with self.assertRaises(ValueError):
            encrypt_vote(5, self.manifest.commitments[0])

    def test_vote_needs_every_ballot_and_a_unique_threshold(self):
        proposal = {"amount": 15, "reason": "printing"}
        number = self.call("M1", "vote-propose", proposal)["vote"]
        other = self.call("M1", "vote-propose", proposal)["vote"]
        self.assertGreater(other, number)
        body = {"vote": number, "vault": self.manifest.id}
        first = self.ballot("M1", number, 1)
        self.call("M1", "vote-ballot", {**body, "ballot": first})
        with self.assertRaisesRegex(ProtocolError, "already submitted"):
            self.call("M1", "vote-ballot", {**body, "ballot": first})
        with self.assertRaisesRegex(ProtocolError, "every member"):
            self.call("M1", "vote-board", {"vote": number})
        self.call("M2", "vote-ballot", {**body, "ballot": self.ballot("M2", number, 1)})
        self.call("M3", "vote-ballot", {**body, "ballot": self.ballot("M3", number, 0)})
        self.service = VoteService(self.manifest, self.state.path)
        board = self.call("M1", "vote-board", {"vote": number})["board"]
        self.assertEqual({row["member"] for row in board}, {"M1", "M2", "M3"})
        with self.assertRaisesRegex(ProtocolError, "duplicate member"):
            verify_ballot_board([board[0], board[0], board[2]], 3, number, self.founder_pub)
        c1, _ = verify_ballot_board(board, 3, number, self.founder_pub)

        with self.assertRaisesRegex(ProtocolError, "tally proof rejected"):
            self.call("M2", "vote-approve", {**body, "proof": {}})
        for i in (1, 3):
            proof = make_decryption_share(self.shares[i - 1], i, c1, self.manifest.member_key(i))
            self.call(f"M{i}", "vote-approve", {**body, "proof": proof})
            if i == 1:
                repeat = self.call("M1", "vote-approve", {**body, "proof": proof})
                self.assertEqual(repeat["verified"], 1)
                self.assertFalse(repeat["new_approval"])
                pending = self.call("M2", "vote-status", {"vote": number})
                self.assertEqual(pending["status"], "pending")
                self.assertNotIn("yes", pending)
        result = self.call("M2", "vote-status", {"vote": number})
        self.assertEqual((result["yes"], result["no"], result["approved"]), (2, 1, False))
        self.assertEqual(self.call("M1", "vote-status", {"vote": other})["ballots"], 0)
