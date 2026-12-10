"""Regression coverage for vault thresholds and ciphertext integrity."""

import base64
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from treasury.channel import generate_p256_keypair
from treasury.encoding import canonical_json
from treasury.framing import ProtocolError
from treasury.opening import make_decryption_share, verify_decryption_share
from treasury.vault import EncryptedVault, VaultManifest, create_vault


class VaultRegressionTests(unittest.TestCase):
    def setUp(self):
        self.founder, self.founder_public = generate_p256_keypair()
        self.plaintext = b"\x00Treasury vault regression\r\n\xff"

    def test_alternative_thresholds_require_a_full_quorum(self):
        for threshold, members in ((2, 4), (4, 5)):
            with self.subTest(threshold=threshold, members=members):
                package, shares = create_vault(self.plaintext, threshold, members, self.founder)
                manifest = VaultManifest.verify(package["manifest"], self.founder_public)
                vault = EncryptedVault(manifest, base64.b64decode(package["ciphertext"]))
                partials = {}
                for index, share in enumerate(shares, start=1):
                    member_key = manifest.member_key(index)
                    proof = make_decryption_share(share, index, manifest.c1, member_key)
                    self.assertTrue(verify_decryption_share(proof, index, manifest.c1, member_key))
                    partials[index] = int(proof["d"], 16)

                first_quorum = {index: partials[index] for index in range(1, threshold + 1)}
                last_indices = range(members - threshold + 1, members + 1)
                last_quorum = {index: partials[index] for index in last_indices}
                with self.assertRaisesRegex(ValueError, "insufficient verified decryption shares"):
                    vault.decrypt({index: partials[index] for index in range(1, threshold)})
                self.assertEqual(vault.decrypt(first_quorum), self.plaintext)
                self.assertEqual(vault.decrypt(last_quorum), self.plaintext)

    def test_partial_proof_is_bound_to_the_ciphertext(self):
        package, shares = create_vault(self.plaintext, 2, 4, self.founder)
        other_package, _ = create_vault(b"another vault", 2, 4, self.founder)
        manifest = VaultManifest.verify(package["manifest"], self.founder_public)
        other_manifest = VaultManifest.verify(other_package["manifest"], self.founder_public)
        member_key = manifest.member_key(1)
        proof = make_decryption_share(shares[0], 1, manifest.c1, member_key)

        self.assertTrue(verify_decryption_share(proof, 1, manifest.c1, member_key))
        self.assertFalse(verify_decryption_share(proof, 1, other_manifest.c1, member_key))

    def test_load_rejects_ciphertext_that_differs_from_signed_digest(self):
        package, _ = create_vault(self.plaintext, 2, 4, self.founder)
        with TemporaryDirectory() as directory:
            vault_path = Path(directory) / "vault.json"
            with patch("treasury.vault.VAULT_PATH", vault_path):
                vault_path.write_bytes(canonical_json(package))
                loaded = EncryptedVault.load(self.founder_public)
                self.assertEqual(loaded.ciphertext, base64.b64decode(package["ciphertext"]))

                altered = bytearray(loaded.ciphertext)
                altered[-1] ^= 1
                package["ciphertext"] = base64.b64encode(altered).decode("ascii")
                vault_path.write_bytes(canonical_json(package))
                with self.assertRaisesRegex(ProtocolError, "vault ciphertext size or digest is invalid"):
                    EncryptedVault.load(self.founder_public)
