"""Founder-signed vault setup and authenticated file encryption."""
import base64
import binascii
from dataclasses import dataclass
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .certificates import sign, verify
from .config import DATA_DIR, G, GROUP, P, Q
from .encoding import canonical_json, parse_hex, sha256
from .framing import ProtocolError, decode_json, require_fields
from .identity import write_new
from .login import is_group_element
from .opening import HEX_DIGITS, combine_decryption_shares
from .sharing import make_shares, verification_key

VAULT_PATH = DATA_DIR / "server" / "vault.json"
MAX_VAULT_BYTES = 2 * 1024 * 1024


def _file_key(m: int) -> bytes:
    secret = m.to_bytes((P.bit_length() + 7) // 8, "big")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=f"ICS505|{GROUP}|vault".encode()).derive(secret)


def _aad(t, n, commitments, c1, c2) -> bytes:
    return canonical_json(["vault-file", GROUP, t, n, commitments, c1, c2])


def create_vault(plaintext: bytes, t: int, n: int, founder_key) -> tuple[dict, list[int]]:
    if len(plaintext) > MAX_VAULT_BYTES:
        raise ValueError("vault input exceeds the 2 MiB limit")
    s = 1 + secrets.randbelow(Q - 1)
    # The course's wire group excludes 1. Resample the polynomial if
    # a coefficient or an enrolled share would produce that public value.
    while True:
        coefficients, shares = make_shares(s, t, n, Q)
        if all(coefficients) and all(shares):
            break
    commitments = [format(pow(G, a, P), "x") for a in coefficients]
    del s, coefficients
    h = int(commitments[0], 16)
    u = 1 + secrets.randbelow(Q - 1)
    m = pow(G, u, P)
    del u
    while True:
        r = 1 + secrets.randbelow(Q - 1)
        c1 = format(pow(G, r, P), "x")
        c2_value = m * pow(h, r, P) % P
        del r
        if c2_value != 1:
            break
    c2 = format(c2_value, "x")
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(_file_key(m)).encrypt(nonce, plaintext, _aad(t, n, commitments, c1, c2))
    del m
    metadata = {"group": GROUP, "t": t, "n": n, "commitments": commitments, "c1": c1, "c2": c2,
                "nonce": nonce.hex(), "ciphertext_sha256": sha256(ciphertext).hex()}
    manifest = {"metadata": metadata, "sig": sign(founder_key, ["vault", metadata])}
    return {"manifest": manifest, "ciphertext": base64.b64encode(ciphertext).decode("ascii")}, shares


def _vault_id(metadata) -> str:
    return sha256(canonical_json(metadata)).hex()


def share_path(member: str, vault_id: str):
    return DATA_DIR / member / f"vault-{vault_id}.share"


def publish_vault(source, t: int, n: int, founder_key) -> str:
    if VAULT_PATH.exists():
        raise FileExistsError("a vault already exists in this runtime")
    with source.open("rb") as stream:
        package, shares = create_vault(stream.read(MAX_VAULT_BYTES + 1), t, n, founder_key)
    vault_id = _vault_id(package["manifest"]["metadata"])
    written = []
    published = False
    VAULT_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        # The server sees the signed package only after all member files exist.
        for i, share in enumerate(shares, 1):
            path = share_path(f"M{i}", vault_id)
            write_new(path, format(share, "x").encode("ascii"))
            written.append(path)
        with TemporaryDirectory(dir=VAULT_PATH.parent) as scratch:
            temporary_path = Path(scratch) / "vault.json"
            write_new(temporary_path, canonical_json(package))
            os.link(temporary_path, VAULT_PATH)
            published = True
    except OSError:
        if published:
            return vault_id
        for path in written:
            path.unlink(missing_ok=True)
        raise
    return vault_id


@dataclass(frozen=True)
class VaultManifest:
    wire: dict
    id: str
    threshold: int
    member_count: int
    commitments: list[int]
    c1: int
    c2: int
    nonce: bytes

    def member_key(self, index: int) -> int:
        if not 1 <= index <= self.member_count:
            raise ProtocolError("member is outside the vault roster")
        return verification_key(index, self.commitments, P, Q)

    @classmethod
    def verify(cls, manifest: dict, founder_key):
        require_fields(manifest, "metadata", "sig")
        meta = require_fields(manifest["metadata"], "group", "t", "n", "commitments", "c1", "c2",
                              "nonce", "ciphertext_sha256")
        if meta["group"] != GROUP or not verify(founder_key, ["vault", meta], manifest["sig"]):
            raise ProtocolError("vault founder signature or group is invalid")
        t, n = meta["t"], meta["n"]
        if type(t) is not int or type(n) is not int or not 1 <= t <= n < Q:
            raise ProtocolError("invalid vault threshold parameters")
        commitments = meta["commitments"]
        if not isinstance(commitments, list) or len(commitments) != t:
            raise ProtocolError("invalid vault commitments")
        values = [parse_hex(value, HEX_DIGITS) for value in [*commitments, meta["c1"], meta["c2"]]]
        if any(not is_group_element(value, P, Q) for value in values):
            raise ProtocolError("vault public value is outside the nonidentity subgroup")
        nonce = meta["nonce"]
        digest = meta["ciphertext_sha256"]
        if not isinstance(nonce, str) or len(nonce) != 24 or not isinstance(digest, str) or len(digest) != 64:
            raise ProtocolError("invalid vault nonce or ciphertext digest")
        nonce_bytes = parse_hex(nonce, 24).to_bytes(12, "big")
        parse_hex(digest, 64)
        return cls(manifest, _vault_id(meta), t, n, values[:-2], values[-2], values[-1], nonce_bytes)


@dataclass(frozen=True)
class EncryptedVault:
    manifest: VaultManifest
    ciphertext: bytes

    @classmethod
    def load(cls, founder_key):
        package = require_fields(decode_json(VAULT_PATH.read_bytes()), "manifest", "ciphertext")
        manifest = VaultManifest.verify(package["manifest"], founder_key)
        try:
            ciphertext = base64.b64decode(package["ciphertext"], validate=True)
        except (ValueError, TypeError, binascii.Error) as exc:
            raise ProtocolError("invalid vault ciphertext encoding") from exc
        if (not 16 <= len(ciphertext) <= MAX_VAULT_BYTES + 16
                or sha256(ciphertext).hex() != manifest.wire["metadata"]["ciphertext_sha256"]):
            raise ProtocolError("vault ciphertext size or digest is invalid")
        return cls(manifest, ciphertext)

    def decrypt(self, partials: dict[int, int]) -> bytes:
        data = self.manifest
        D = combine_decryption_shares(partials, data.threshold)
        m = data.c2 * pow(D, -1, P) % P
        meta = data.wire["metadata"]
        aad = _aad(data.threshold, data.member_count, meta["commitments"], meta["c1"], meta["c2"])
        try:
            return AESGCM(_file_key(m)).decrypt(data.nonce, self.ciphertext, aad)
        except InvalidTag as exc:
            raise ProtocolError("vault ciphertext authentication failed") from exc
