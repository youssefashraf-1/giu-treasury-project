"""Milestone 1 Schnorr proof-of-knowledge login."""
import secrets

from .config import G, P, Q
from .encoding import H


def is_group_element(value: int, p: int, q: int) -> bool:
    return type(value) is int and 1 < value < p and pow(value, q, p) == 1


def register_login_secret(name: str, p: int, q: int, g: int) -> tuple[int, int]:
    """Create a secret in Z_q and the public commitment for one member."""
    secret = 1 + secrets.randbelow(q - 1)
    return secret, pow(g, secret, p)


def begin_interactive_login(p: int = P, q: int = Q, g: int = G) -> tuple[int, int]:
    """Return (private nonce k, public R) before the server sends e."""
    k = 1 + secrets.randbelow(q - 1)
    return k, pow(g, k, p)


def make_interactive_response(x_M: int, challenge: int, q: int, *, k: int) -> int:
    return (k + challenge * x_M) % q


def verify_interactive_login(R: int, z: int, e: int, X_M: int, p: int, q: int, g: int) -> bool:
    return (type(z) is int and 0 <= z < q
            and type(e) is int and 0 <= e < q
            and is_group_element(R, p, q) and is_group_element(X_M, p, q)
            and pow(g, z, p) == (R * pow(X_M, e, p)) % p)


def make_noninteractive_response(name: str, x_M: int, X_M: int, nonce: int,
                                 p: int = P, q: int = Q, g: int = G, *,
                                 bind_nonce: bool = True) -> tuple[int, int]:
    k, R = begin_interactive_login(p, q, g)
    challenge_values = (name, X_M, R, nonce) if bind_nonce else (name, X_M, R)
    e = H("login", *challenge_values, q=q)
    return R, make_interactive_response(x_M, e, q, k=k)
