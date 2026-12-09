"""Signed ElGamal ballots and threshold recovery of the aggregate count."""
import secrets

from .certificates import certified_key, sign, verify
from .config import G, GROUP, P, Q
from .encoding import parse_hex
from .framing import ProtocolError, require_fields
from .login import is_group_element
from .opening import HEX_DIGITS, combine_decryption_shares


def encrypt_vote(vote: int, public_key: int, p: int = P, q: int = Q,
                 g: int = G) -> tuple[int, int]:
    if type(vote) is not int or vote not in (0, 1) or not is_group_element(public_key, p, q):
        raise ValueError("a ballot requires a bit and a valid election public key")
    while True:
        r = 1 + secrets.randbelow(q - 1)
        c1 = pow(g, r, p)
        c2 = pow(g, vote, p) * pow(public_key, r, p) % p
        if c2 != 1:
            return c1, c2


def ballot_transcript(group: str, member_name: str, vote_number: int,
                      c1: str, c2: str) -> list:
    return ["ballot", group, member_name, vote_number, c1, c2]


def sign_ballot(private_key, name: str, number: int, ballot: tuple[int, int]) -> dict:
    c1, c2 = (format(value, "x") for value in ballot)
    signature = sign(private_key, ballot_transcript(GROUP, name, number, c1, c2))
    return {"c1": c1, "c2": c2, "sig": signature}


def verify_ballot(ballot: dict, public_key, name: str, number: int) -> tuple[int, int]:
    require_fields(ballot, "c1", "c2", "sig")
    c1, c2 = ballot["c1"], ballot["c2"]
    if not verify(public_key, ballot_transcript(GROUP, name, number, c1, c2), ballot["sig"]):
        raise ProtocolError("ballot signature rejected")
    parsed = parse_hex(c1, HEX_DIGITS), parse_hex(c2, HEX_DIGITS)
    if any(not is_group_element(value, P, Q) for value in parsed):
        raise ProtocolError("ballot element is outside the nonidentity subgroup")
    return parsed


def aggregate_ballots(ballots) -> tuple[int, int]:
    c1, c2 = 1, 1
    for first, second in ballots:
        c1 = c1 * first % P
        c2 = c2 * second % P
    if c1 == 1:
        raise ProtocolError("aggregate first component is the group identity; start a new vote")
    return c1, c2


def verify_ballot_board(board, roster_size: int, number: int, founder_key) -> tuple[int, int]:
    """Recompute the full-roster aggregate before a member supplies a partial."""
    if not isinstance(board, list) or len(board) != roster_size:
        raise ProtocolError("tally board must contain a ballot from every member")
    expected = {f"M{i}" for i in range(1, roster_size + 1)}
    verified = []
    for row in board:
        require_fields(row, "member", "certificate", "ballot")
        name = row["member"]
        if not isinstance(name, str) or name not in expected:
            raise ProtocolError("tally board has an unknown or duplicate member")
        public_key = certified_key(row["certificate"], founder_key, name)
        verified.append(verify_ballot(row["ballot"], public_key, name, number))
        expected.remove(name)
    return aggregate_ballots(verified)


def recover_total(c2: int, partials: dict[int, int], threshold: int,
                  roster_size: int) -> int | None:
    D = combine_decryption_shares(partials, threshold)
    target = c2 * pow(D, -1, P) % P
    candidate = 1
    for count in range(roster_size + 1):
        if target == candidate:
            return count
        candidate = candidate * G % P
    return None
