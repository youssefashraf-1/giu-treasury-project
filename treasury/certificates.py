"""Founder-signed P-256 certificates and signature helpers."""
from dataclasses import asdict, dataclass
from datetime import date

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .config import GROUP
from .encoding import canonical_json
from .framing import ProtocolError


@dataclass
class Certificate:
    group: str
    name: str
    public_key: str
    expires: str
    sig: str = ""

    def unsigned_fields(self) -> dict:
        return {k: v for k, v in asdict(self).items() if k != "sig"}

    def to_dict(self) -> dict:
        return asdict(self)


def sign(private_key, value) -> str:
    return private_key.sign(canonical_json(value), ec.ECDSA(hashes.SHA256())).hex()


def verify(public_key, value, signature: str) -> bool:
    if (not isinstance(signature, str) or not 16 <= len(signature) <= 144
            or len(signature) % 2 or any(c not in "0123456789abcdef" for c in signature)):
        return False
    try:
        public_key.verify(bytes.fromhex(signature), canonical_json(value), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    return True


def public_key_from_pem(pem: str) -> ec.EllipticCurvePublicKey:
    key = serialization.load_pem_public_key(pem.encode("ascii"))
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("Expected a P-256 public key")
    return key


def create_certificate(founder_private_key, name: str, public_key_pem: str,
                       expires: str) -> Certificate:
    public_key_from_pem(public_key_pem)
    cert = Certificate(GROUP, name, public_key_pem, expires)
    cert.sig = sign(founder_private_key, cert.unsigned_fields())
    return cert


def certified_key(certificate: dict, founder_public_key, expected_name: str):
    fields = {"group", "name", "public_key", "expires", "sig"}
    if (not isinstance(certificate, dict) or set(certificate) != fields
            or any(not isinstance(value, str) for value in certificate.values())):
        raise ProtocolError("certificate has invalid fields")
    cert = Certificate(**certificate)
    if cert.group != GROUP:
        raise ProtocolError("certificate group mismatch")
    if cert.name != expected_name:
        raise ProtocolError("certificate name mismatch")
    if not verify(founder_public_key, cert.unsigned_fields(), cert.sig):
        raise ProtocolError("certificate founder signature invalid")
    try:
        expiration = date.fromisoformat(cert.expires)
        if expiration.isoformat() != cert.expires:
            raise ValueError("Expected YYYY-MM-DD")
        key = public_key_from_pem(cert.public_key)
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise ProtocolError("certificate has an invalid date or P-256 key") from exc
    if expiration < date.today():
        raise ProtocolError("certificate expired")
    return key


def verify_certificate(certificate: dict, founder_public_key, expected_name: str) -> bool:
    try:
        certified_key(certificate, founder_public_key, expected_name)
    except ProtocolError:
        return False
    return True
