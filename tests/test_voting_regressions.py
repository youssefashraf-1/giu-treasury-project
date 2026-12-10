"""Regression coverage for the private vote client and five-member tally."""

from contextlib import redirect_stdout
from datetime import date, timedelta
from io import StringIO
from math import prod
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives import serialization

from treasury.certificates import create_certificate
from treasury.channel import generate_p256_keypair
from treasury.config import GROUP, P
from treasury.framing import ProtocolError
from treasury.opening import make_decryption_share, verify_decryption_share
from treasury.requests import sign_request, verify_request
from treasury.state import TreasuryState
from treasury.vault import VaultManifest, create_vault
from treasury.vote_client import run_vote_command
from treasury.vote_service import VoteService
from treasury.voting import encrypt_vote, sign_ballot


class VotingRegressionTests(unittest.TestCase):
    def setUp(self):
        founder, self.founder_public = generate_p256_keypair()
        package, self.shares = create_vault(b"voting test vault", 3, 5, founder)
        self.manifest = VaultManifest.verify(package["manifest"], self.founder_public)
        self.members = {}
        self.sequence = {}
        expiry = (date.today() + timedelta(days=1)).isoformat()
        for index in range(1, 6):
            name = f"M{index}"
            private, public = generate_p256_keypair()
            pem = public.public_bytes(serialization.Encoding.PEM,
                                      serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
            self.members[name] = private, public, create_certificate(founder, name, pem, expiry).to_dict()
            self.sequence[name] = 1

    def ballot_board(self, number, yes_votes):
        board = []
        for index, (name, (private, _, certificate)) in enumerate(self.members.items(), start=1):
            ciphertext = encrypt_vote(int(index <= yes_votes), self.manifest.commitments[0])
            board.append({"member": name, "certificate": certificate,
                          "ballot": sign_ballot(private, name, number, ciphertext)})
        return board

    def send_vote_request(self, name, operation, body):
        private, public, certificate = self.members[name]
        seq = self.sequence[name]
        request = sign_request(private, GROUP, name, seq, operation, body)

        def apply(db, member, signed_request, entry):
            return self.service.process(db, member, signed_request, entry, public, certificate)

        _, result = self.state.record_request(name, public, request, apply)
        self.sequence[name] += 1
        return result

    def test_approval_client_stops_before_accessing_its_share_on_invalid_boards(self):
        number = 12
        args = SimpleNamespace(name="M1", seq=1, vote_propose=False, vote_status=None,
                               ballot=None, vote_approve=number)
        private, _, _ = self.members["M1"]
        board = self.ballot_board(number, 3)
        wrong_certificate = {**board[-1], "certificate": board[0]["certificate"]}
        cases = ((board[:-1], "ballot from every member"),
                 ([*board[:-1], wrong_certificate], "certificate name mismatch"))

        for invalid_board, error in cases:
            with self.subTest(error=error):
                channel = Mock()
                channel.receive.return_value = {
                    "type": "vote-ok", "seq": 1,
                    "result": {"manifest": self.manifest.wire, "board": invalid_board},
                }
                with patch("treasury.vote_client.checked_share") as checked_share:
                    with self.assertRaisesRegex(ProtocolError, error):
                        run_vote_command(args, channel, object(), private, self.founder_public, Mock())
                    checked_share.assert_not_called()
                channel.send.assert_called_once()
                self.assertEqual(channel.send.call_args.args[1]["op"], "vote-board")

    def test_approval_client_signs_a_proof_for_the_full_board_aggregate(self):
        number = 12
        args = SimpleNamespace(name="M1", seq=1, vote_propose=False, vote_status=None,
                               ballot=None, vote_approve=number)
        private, public, _ = self.members["M1"]
        board = self.ballot_board(number, 3)
        channel = Mock()
        channel.receive.side_effect = [
            {"type": "vote-ok", "seq": 1, "result": {"manifest": self.manifest.wire, "board": board}},
            {"type": "vote-ok", "seq": 2, "result": {"verified": 1, "threshold": 3}},
        ]
        with (
            patch("treasury.vote_client.checked_share", return_value=self.shares[0]),
            redirect_stdout(StringIO()),
        ):
            run_vote_command(args, channel, object(), private, self.founder_public, Mock())

        fetch, approval = [call.args[1] for call in channel.send.call_args_list]
        self.assertEqual((fetch["op"], approval["op"]), ("vote-board", "vote-approve"))
        self.assertTrue(verify_request(public, approval, 1, name="M1"))
        body = approval["body"]
        self.assertEqual((body["vote"], body["vault"]), (number, self.manifest.id))
        expected_c1 = prod(int(row["ballot"]["c1"], 16) for row in board) % P
        self.assertTrue(verify_decryption_share(body["proof"], 1, expected_c1, self.manifest.member_key(1)))

    def test_five_member_tally_counts_edge_totals_and_applies_pass_boundary(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = TreasuryState(Path(directory.name) / "treasury.sqlite3")
        self.service = VoteService(self.manifest, self.state.path)

        proposal = {"amount": 20, "reason": "Supplies"}
        for yes_votes, approved in ((0, False), (2, False), (3, True), (5, True)):
            with self.subTest(yes_votes=yes_votes):
                number = self.send_vote_request("M1", "vote-propose", proposal)["vote"]
                body = {"vote": number, "vault": self.manifest.id}
                board = self.ballot_board(number, yes_votes)
                for row in board:
                    self.send_vote_request(row["member"], "vote-ballot", {**body, "ballot": row["ballot"]})

                aggregate_c1 = prod(int(row["ballot"]["c1"], 16) for row in board) % P
                for index in (1, 3, 5):
                    if index == 5:
                        status = self.send_vote_request("M2", "vote-status", {"vote": number})
                        self.assertEqual((status["status"], status["verified"]), ("pending", 2))
                        self.assertNotIn("yes", status)
                    proof = make_decryption_share(self.shares[index - 1], index, aggregate_c1,
                                                  self.manifest.member_key(index))
                    self.send_vote_request(f"M{index}", "vote-approve", {**body, "proof": proof})

                status = self.send_vote_request("M2", "vote-status", {"vote": number})
                self.assertEqual(status["status"], "tallied")
                self.assertEqual((status["yes"], status["no"], status["approved"]),
                                 (yes_votes, 5 - yes_votes, approved))
