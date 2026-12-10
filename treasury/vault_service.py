"""Persistent opening requests and checked partial decryptions on the server."""
import base64
from contextlib import closing
import sqlite3

from .config import P, Q
from .encoding import parse_hex
from .framing import ProtocolError, require_fields
from .login import is_group_element
from .opening import HEX_DIGITS, verify_decryption_share

VAULT_OPERATIONS = frozenset({
    "vault-open", "vault-info", "vault-status", "vault-share", "vault-complaint",
})


class VaultService:
    def __init__(self, vault, path, weak=frozenset(), log=None):
        self.vault = vault
        self.weak = frozenset(weak)
        self.log = log
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS vault_opening (
                    id INTEGER PRIMARY KEY, vault_id TEXT NOT NULL, requester TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS vault_approval (
                    opening INTEGER NOT NULL, i INTEGER NOT NULL, d TEXT NOT NULL,
                    PRIMARY KEY (opening, i)
                );
            """)

    def _info(self, message, *values):
        if self.log is not None:
            self.log.info(message, *values)

    def _opening(self, db, opening):
        if type(opening) is not int or not 1 <= opening <= 2**63 - 1:
            raise ProtocolError("invalid vault opening number")
        result = db.execute("SELECT requester FROM vault_opening WHERE id = ? AND vault_id = ?",
                            (opening, self.vault.manifest.id)).fetchone()
        if result is None:
            raise ProtocolError("vault opening does not exist")
        return result[0]

    def process(self, db, name: str, request: dict, entry: int) -> dict:
        manifest = self.vault.manifest
        index = int(name[1:])
        if not 1 <= index <= manifest.member_count:
            raise ProtocolError("identity is outside the vault roster")
        body, op = request["body"], request["op"]

        if op == "vault-open":
            require_fields(body)
            db.execute("INSERT INTO vault_opening VALUES (?, ?, ?)", (entry, manifest.id, name))
            return {"opening": entry, "threshold": manifest.threshold}

        if op == "vault-info":
            require_fields(body, "opening")
            if body["opening"] is not None:
                self._opening(db, body["opening"])
            return {"manifest": manifest.wire}

        if op == "vault-complaint":
            require_fields(body, "vault", "reason")
            if body["vault"] != manifest.id or body["reason"] != "share commitment check failed":
                raise ProtocolError("invalid vault complaint")
            return {"complaint": "recorded"}

        if op == "vault-share":
            if "no-proof" in self.weak:
                # A5 weakness: d_i arrives alone and nothing ties it to the member's share.
                require_fields(body, "opening", "vault", "d")
            else:
                require_fields(body, "opening", "vault", "proof")
            opening = body["opening"]
            self._opening(db, opening)
            if body["vault"] != manifest.id:
                raise ProtocolError("partial decryption belongs to a different vault")
            if "no-proof" in self.weak:
                d_hex = body["d"]
                if not is_group_element(parse_hex(d_hex, HEX_DIGITS), P, Q):
                    raise ProtocolError("partial decryption is outside the subgroup")
                self._info("WEAK no-proof: decryption share from %s: d=%s accepted WITHOUT a proof",
                           name, d_hex[:8])
            else:
                proof = body["proof"]
                d_hex = proof.get("d") if isinstance(proof, dict) else None
                accepted = verify_decryption_share(proof, index, manifest.c1, manifest.member_key(index))
                self._info("decryption share from %s: d=%s g^z = T1*h_i^e and c1^z = T2*d^e: proof %s",
                           name, str(d_hex)[:8], "OK" if accepted else "FAILED, rejected")
                if not accepted:
                    raise ProtocolError("vault proof rejected")
            inserted = db.execute("INSERT OR IGNORE INTO vault_approval VALUES (?, ?, ?)",
                                  (opening, index, d_hex)).rowcount
            count, = db.execute("SELECT COUNT(*) FROM vault_approval WHERE opening = ?",
                                (opening,)).fetchone()
            return {"opening": opening, "verified": count, "threshold": manifest.threshold,
                    "new_approval": bool(inserted)}

        require_fields(body, "opening")
        opening = body["opening"]
        if self._opening(db, opening) != name:
            raise ProtocolError("only the requester can retrieve this vault opening")
        rows = db.execute("SELECT i, d FROM vault_approval WHERE opening = ?", (opening,)).fetchall()
        result = {"opening": opening, "verified": len(rows), "threshold": manifest.threshold,
                  "status": "pending"}
        if len(rows) >= manifest.threshold:
            used = ",".join(f"M{i}" for i in sorted(i for i, _ in rows)[:manifest.threshold])
            try:
                plaintext = self.vault.decrypt({i: int(d, 16) for i, d in rows})
            except ProtocolError:
                self._info("vault opening %d: combined d_i from %s with Lagrange weights -> "
                           "AES-GCM authentication FAILED, vault stays locked; "
                           "nothing shows which d_i was wrong", opening, used)
                raise
            self._info("vault opening %d: combined d_i from %s with Lagrange weights -> "
                       "file decrypted OK", opening, used)
            result.update(status="open", data=base64.b64encode(plaintext).decode("ascii"))
        return result
