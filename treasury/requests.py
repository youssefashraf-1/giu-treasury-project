"""Milestone 1 signed requests and sequence-number protection."""
from .certificates import sign, verify
from .config import GROUP

MAX_SEQUENCE = 2**63 - 1


def request_transcript(group: str, name: str, seq: int, op: str, body: dict) -> list:
    return ["request", group, name, seq, op, body]


def sign_request(private_key, group: str, name: str, seq: int, op: str, body: dict) -> dict:
    transcript = request_transcript(group, name, seq, op, body)
    return {"op": op, "seq": seq, "body": body, "sig": sign(private_key, transcript)}


def verify_request(public_key, request: dict, last_sequence: int, *, name: str,
                   group: str = GROUP) -> bool:
    if not isinstance(request, dict) or set(request) != {"op", "seq", "body", "sig"}:
        return False
    seq, op, body = request["seq"], request["op"], request["body"]
    if (type(seq) is not int or not last_sequence < seq <= MAX_SEQUENCE
            or not isinstance(op, str) or not op or not isinstance(body, dict)):
        return False
    return verify(public_key, request_transcript(group, name, seq, op, body), request["sig"])
