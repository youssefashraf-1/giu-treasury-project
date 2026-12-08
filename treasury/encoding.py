"""Canonical encoding and shared project hash helper."""
import hashlib
import json
from typing import Any

from .config import GROUP


def canonical_json(value: Any) -> bytes:
    """Canonical JSON bytes required for signed/hashed JSON values."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def H(label: str, *values: Any, q: int) -> int:
    """Project challenge hash: H(label, values...) modulo q.

    Integers are represented as lowercase hexadecimal strings, matching the
    project specification. Strings remain strings.
    """
    encoded_values = [v if isinstance(v, str) else format(v, "x") for v in values]
    payload = json.dumps(["ICS505", GROUP, label, *encoded_values],
                         separators=(",", ":")).encode("utf-8")
    return int.from_bytes(hashlib.sha256(payload).digest(), "big") % q


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def parse_hex(value: str, max_digits: int) -> int:
    """Decode a bounded lowercase hexadecimal integer from the wire."""
    if (not isinstance(value, str) or not 1 <= len(value) <= max_digits
            or any(c not in "0123456789abcdef" for c in value)):
        raise ValueError("Invalid hexadecimal integer")
    return int(value, 16)


def hex_prefix(value: int) -> str:
    return format(value, "x")[:8]
