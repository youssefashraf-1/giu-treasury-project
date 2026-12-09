"""Milestone 1 signed requests and sequence-number protection."""
from .certificates import sign, verify
from .config import GROUP
from .framing import ProtocolError, require_fields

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


def exchange_signed_request(channel, sock, log, private, name, seq, op, body, reply_type):
    channel.send(sock, sign_request(private, GROUP, name, seq, op, body), log)
    reply = require_fields(channel.receive(sock, log), "type", "seq", "result")
    if reply["type"] != reply_type or reply["seq"] != seq:
        raise ProtocolError("invalid signed-operation acknowledgement")
    return reply["result"]
