"""Chaum-Pedersen proofs and threshold combination for a vault ciphertext."""
import secrets

from .config import G, P, Q
from .encoding import H, parse_hex
from .login import is_group_element
from .sharing import lagrange_coefficient

HEX_DIGITS = (P.bit_length() + 3) // 4
PROOF_FIELDS = ("d", "T1", "T2", "z")


def make_decryption_share(share: int, member_index: int, c1: int, h_i: int) -> dict:
    w = 1 + secrets.randbelow(Q - 1)
    d = pow(c1, share, P)
    T1 = pow(G, w, P)
    T2 = pow(c1, w, P)
    e = H("dec", member_index, c1, h_i, d, T1, T2, q=Q)
    z = (w + e * share) % Q
    return {field: format(value, "x") for field, value in zip(PROOF_FIELDS, (d, T1, T2, z))}


def verify_decryption_share(proof: dict, index: int, c1: int, h_i: int) -> bool:
    if not isinstance(proof, dict) or set(proof) != set(PROOF_FIELDS):
        return False
    try:
        d, T1, T2, z = (parse_hex(proof[field], HEX_DIGITS) for field in PROOF_FIELDS)
    except ValueError:
        return False
    if not 0 <= z < Q or any(not is_group_element(x, P, Q) for x in (d, T1, T2)):
        return False
    e = H("dec", index, c1, h_i, d, T1, T2, q=Q)
    return (pow(G, z, P) == T1 * pow(h_i, e, P) % P
            and pow(c1, z, P) == T2 * pow(d, e, P) % P)


def combine_decryption_shares(shares: dict[int, int], threshold: int) -> int:
    """Interpolate in the exponent using already verified partial decryptions."""
    if not 1 <= threshold <= len(shares):
        raise ValueError("insufficient verified decryption shares")
    indices = sorted(shares)[:threshold]
    result = 1
    for index in indices:
        weight = lagrange_coefficient(index, indices, Q)
        result = result * pow(shares[index], weight, P) % P
    return result
