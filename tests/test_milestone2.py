"""Verify the secure vault math and persistent server decisions."""
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from treasury.channel import generate_p256_keypair
from treasury.config import GROUP, G, P, Q
from treasury.framing import ProtocolError
from treasury.opening import make_decryption_share, verify_decryption_share
from treasury.requests import sign_request, verify_request
from treasury.state import TreasuryState
from treasury.vault import EncryptedVault, VaultManifest, create_vault, publish_vault, share_path
from treasury.vault_client import run_vault_command
from treasury.vault_service import VaultService


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        root = Path(self.root.name)
        self.data = root / "data"
        self.vault_path = self.data / "server" / "vault.json"
        for name, value in (("DATA_DIR", self.data), ("VAULT_PATH", self.vault_path)):
            patcher = patch(f"treasury.vault.{name}", value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.founder, self.founder_pub = generate_p256_keypair()
        self.source = root / "input"
        self.plaintext = bytes(range(256))
        self.source.write_bytes(self.plaintext)
        self.vault_id = publish_vault(self.source, 3, 5, self.founder)
        self.vault = EncryptedVault.load(self.founder_pub)
        self.manifest = self.vault.manifest
        self.keys = [generate_p256_keypair() for _ in range(5)]

    def proof(self, i):
        share = int(share_path(f"M{i}", self.vault_id).read_text(), 16)
        self.assertEqual(pow(G, share, P), self.manifest.member_key(i))
        return make_decryption_share(share, i, self.manifest.c1, self.manifest.member_key(i))

    def test_founder_writes_only_package_and_private_member_shares(self):
        files = {f.relative_to(self.data).as_posix() for f in self.data.rglob("*") if f.is_file()}
        self.assertEqual(files, {"server/vault.json", *(
            f"M{i}/vault-{self.vault_id}.share" for i in range(1, 6))})
        if os.name == "posix":  # Windows files have no POSIX permission bits
            for i in range(1, 6):
                self.assertEqual(share_path(f"M{i}", self.vault_id).stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.manifest.id, self.vault_id)
        with self.assertRaises(FileExistsError):
            publish_vault(self.source, 3, 5, self.founder)

    def test_server_requires_a_distinct_threshold_and_preserves_approvals(self):
        state = TreasuryState(self.data / "server" / "ledger.sqlite3")
        service = VaultService(self.vault, state.path)

        def call(i, seq, op, body):
            private, public = self.keys[i - 1]
            name = f"M{i}"
            request = sign_request(private, GROUP, name, seq, op, body)
            _, result = state.record_request(name, public, request, service.process)
            return result

        opening = call(1, 1, "vault-open", {})["opening"]
        params = {"opening": opening, "vault": self.vault_id}
        for i in (1, 3):
            call(i, 2, "vault-share", {**params, "proof": self.proof(i)})
        result = call(1, 3, "vault-share", {**params, "proof": self.proof(1)})
        self.assertEqual(result["verified"], 2)
        self.assertFalse(result["new_approval"])
        result = call(1, 4, "vault-status", {"opening": opening})
        self.assertEqual(result["status"], "pending")
        self.assertNotIn("data", result)

        ledger_length = len(state.entries())
        with self.assertRaisesRegex(ProtocolError, "proof rejected"):
            call(4, 1, "vault-share", {**params, "proof": {}})
        self.assertEqual(len(state.entries()), ledger_length)

        service = VaultService(EncryptedVault.load(self.founder_pub), state.path)
        call(5, 1, "vault-share", {**params, "proof": self.proof(5)})
        with self.assertRaisesRegex(ProtocolError, "only the requester"):
            call(2, 1, "vault-status", {"opening": opening})
        self.assertEqual(call(1, 5, "vault-status", {"opening": opening})["status"], "open")

    def test_distinct_quorums_open_and_proofs_bind_to_identity(self):
        for group in ((1, 3, 5), (2, 4, 5)):
            partials = {}
            for i in group:
                proof = self.proof(i)
                self.assertTrue(verify_decryption_share(
                    proof, i, self.manifest.c1, self.manifest.member_key(i)))
                self.assertFalse(verify_decryption_share(
                    proof, i % 5 + 1, self.manifest.c1, self.manifest.member_key(i % 5 + 1)))
                partials[i] = int(proof["d"], 16)
            self.assertEqual(self.vault.decrypt(partials), self.plaintext)

    def test_manifest_requires_trusted_founder(self):
        _, other_pub = generate_p256_keypair()
        with self.assertRaisesRegex(ProtocolError, "founder signature"):
            VaultManifest.verify(self.manifest.wire, other_pub)

    def test_member_without_a_valid_share_sends_signed_complaint(self):
        share_path("M1", self.vault_id).unlink()
        args = SimpleNamespace(name="M1", seq=1, vault_open=False, vault_status=None,
                               vault_approve=4, vault_check=False)
        private, public = self.keys[0]
        channel = Mock()
        channel.receive.side_effect = [
            {"type": "vault-ok", "seq": 1, "result": {"manifest": self.manifest.wire}},
            {"type": "vault-ok", "seq": 2, "result": {"complaint": "recorded"}},
        ]
        with self.assertRaisesRegex(ProtocolError, "signed complaint recorded"):
            run_vault_command(args, channel, object(), private, self.founder_pub, Mock())
        sent = [call.args[1] for call in channel.send.call_args_list]
        self.assertEqual([request["op"] for request in sent], ["vault-info", "vault-complaint"])
        self.assertTrue(verify_request(public, sent[-1], 1, name="M1"))

    def test_threshold_validation_and_empty_file(self):
        with self.assertRaises(ValueError):
            create_vault(b"", 3, 2, self.founder)
        self.source.write_bytes(b"")
        self.vault_path.unlink()
        publish_vault(self.source, 1, 1, self.founder)
        vault = EncryptedVault.load(self.founder_pub)
        share = int(share_path("M1", vault.manifest.id).read_text(), 16)
        proof = make_decryption_share(share, 1, vault.manifest.c1, vault.manifest.member_key(1))
        self.assertEqual(vault.decrypt({1: int(proof["d"], 16)}), b"")
