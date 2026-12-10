"""Shared, non-secret project configuration."""
import os
from pathlib import Path

# Student IDs of the Treasury team, in ascending order.
GROUP = "16003169-16004383-16006439-16009475"

HOST = "127.0.0.1"
SERVER_PORT = 5050
MALLORY_PORT = 6000
MAX_FRAME_BYTES = 4 * 1024 * 1024
SOCKET_TIMEOUT_SECONDS = 10
RUNTIME_DIR = Path(os.environ.get("TREASURY_RUNTIME", "runtime"))
LOG_DIR = RUNTIME_DIR / "logs"
DATA_DIR = RUNTIME_DIR / "data"
DEFAULT_T = 3
DEFAULT_N = 5
MEMBER_NAMES = tuple(f"M{i}" for i in range(1, DEFAULT_N + 1))
CERTIFICATE_EXPIRY = "2026-12-31"

WEAKNESS_NAMES = {
    "unsigned-handshake", "fixed-nonce", "short-challenge", "no-nonce",
    "no-proof", "no-share-check", "unsigned-ballots",
    "no-encryption",  # only for the 1_plain.pcapng comparison capture
}

# RFC 3526 section 3. The course uses the quadratic-residue subgroup (g = 4).
P = int("".join("""
FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
15728E5A 8AACAA68 FFFFFFFF FFFFFFFF
""".split()), 16)
Q = (P - 1) // 2
G = 4


def validate_group() -> None:
    ids = GROUP.split("-")
    if len(ids) not in (3, 4) or any(not x.isascii() or not x.isdecimal() for x in ids):
        raise RuntimeError("Set GROUP to the three or four student IDs in treasury/config.py")
    numbers = list(map(int, ids))
    if numbers != sorted(set(numbers)):
        raise RuntimeError("GROUP needs distinct student IDs sorted numerically")
