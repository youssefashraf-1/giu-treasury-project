"""Local per-program files for public identity and private signing material."""
import json
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .certificates import certified_key, public_key_from_pem
from .channel import generate_p256_keypair
from .config import DATA_DIR
from .encoding import canonical_json
from .framing import ProtocolError

FOUNDER_PUBLIC = DATA_DIR / "founder.pub"


def write_new(path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)


def generate_identity(name: str) -> None:
    path = DATA_DIR / name
    private, public = generate_p256_keypair()
    write_new(path / "signing.pem", private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    public_pem = public.public_bytes(serialization.Encoding.PEM,
                                     serialization.PublicFormat.SubjectPublicKeyInfo)
    public_path = FOUNDER_PUBLIC if name == "founder" else path / "identity.pub"
    write_new(public_path, public_pem, mode=0o644)


def read_private_key(name: str) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key((DATA_DIR / name / "signing.pem").read_bytes(), None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("Expected a P-256 private key")
    return key


def load_identity(name: str):
    founder_key = public_key_from_pem(FOUNDER_PUBLIC.read_text(encoding="ascii"))
    private_key = read_private_key(name)
    certificate = json.loads((DATA_DIR / name / "certificate.json").read_text())
    public_key = certified_key(certificate, founder_key, name)
    if public_key.public_numbers() != private_key.public_key().public_numbers():
        raise ProtocolError("local certificate does not match the program signing key")
    return private_key, certificate, founder_key


def write_certificate(name: str, certificate) -> None:
    write_new(DATA_DIR / name / "certificate.json", canonical_json(certificate.to_dict()), 0o644)
