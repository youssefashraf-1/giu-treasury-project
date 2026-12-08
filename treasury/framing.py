"""Four-byte big-endian length prefix for JSON and encrypted payloads."""
import json
import socket
import struct
from typing import Any

from .config import MAX_FRAME_BYTES


class ProtocolError(Exception):
    pass


def recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        chunk = sock.recv(count - len(chunks))
        if not chunk:
            if not chunks:
                return b""
            raise ProtocolError("Connection closed in the middle of a frame")
        chunks.extend(chunk)
    return bytes(chunks)


def send_frame(sock: socket.socket, payload: bytes) -> None:
    if not 1 <= len(payload) <= MAX_FRAME_BYTES:
        raise ProtocolError(f"Invalid frame length: {len(payload)}")
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def recv_frame(sock: socket.socket) -> bytes | None:
    header = recv_exact(sock, 4)
    if not header:
        return None
    (length,) = struct.unpack(">I", header)
    if not 1 <= length <= MAX_FRAME_BYTES:
        raise ProtocolError(f"Invalid frame length: {length}")
    payload = recv_exact(sock, length)
    if not payload:
        raise ProtocolError("Connection closed before frame payload")
    return payload


def _unique_object(pairs):
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return values


def _invalid_constant(value: str):
    raise ValueError(f"Invalid JSON constant: {value}")


def decode_json(payload: bytes) -> Any:
    try:
        return json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_object,
                          parse_constant=_invalid_constant)
    except (ValueError, RecursionError) as exc:
        raise ProtocolError("Frame does not contain valid UTF-8 JSON") from exc


def send_json(sock: socket.socket, value: Any) -> None:
    send_frame(sock, json.dumps(value, separators=(",", ":")).encode("utf-8"))


def recv_json(sock: socket.socket) -> Any:
    payload = recv_frame(sock)
    if payload is None:
        return None
    value = decode_json(payload)
    if value is None:
        raise ProtocolError("Unexpected null message")
    return value


def require_fields(value, *fields: str) -> dict:
    if not isinstance(value, dict) or set(value) != set(fields):
        raise ProtocolError("Unexpected message fields")
    return value
