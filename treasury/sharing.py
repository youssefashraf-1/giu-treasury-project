"""Shamir sharing, Feldman commitments, and interpolation at zero."""
import secrets


def evaluate_polynomial(coefficients: list[int], x: int, q: int) -> int:
    result = 0
    for coefficient in reversed(coefficients):
        result = (result * x + coefficient) % q
    return result


def make_shares(secret: int, t: int, n: int, q: int) -> tuple[list[int], list[int]]:
    if not 1 <= t <= n < q or not 1 <= secret < q:
        raise ValueError("require 1 <= threshold <= member count and a nonzero secret")
    coefficients = [secret]
    if t > 1:
        coefficients.extend(secrets.randbelow(q) for _ in range(t - 2))
        coefficients.append(1 + secrets.randbelow(q - 1))
    shares = [evaluate_polynomial(coefficients, i, q) for i in range(1, n + 1)]
    return coefficients, shares


def verification_key(index: int, commitments: list[int], p: int, q: int) -> int:
    result, exponent = 1, 1
    for commitment in commitments:
        result = (result * pow(commitment, exponent, p)) % p
        exponent = exponent * index % q
    return result


def verify_share(share: int, member_index: int, commitments: list[int], p: int, q: int, g: int) -> bool:
    return (type(share) is int and 1 <= share < q and 1 <= member_index < q
            and pow(g, share, p) == verification_key(member_index, commitments, p, q))


def lagrange_coefficient(i: int, selected_indices: list[int], q: int) -> int:
    if (i not in selected_indices or len(set(selected_indices)) != len(selected_indices)
            or any(not 1 <= j < q for j in selected_indices)):
        raise ValueError("interpolation requires distinct nonzero member indices")
    coefficient = 1
    for j in selected_indices:
        if j != i:
            coefficient = coefficient * j * pow((j - i) % q, -1, q) % q
    return coefficient
