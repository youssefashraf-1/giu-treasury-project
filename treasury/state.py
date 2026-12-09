"""Persistent public login commitments, one-time challenges, and signed ledger."""
from contextlib import closing
import secrets
import sqlite3

from .encoding import canonical_json
from .framing import ProtocolError
from .requests import verify_request


class TreasuryState:
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS registration (
                    name TEXT PRIMARY KEY, commitment TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS issued_nonce (nonce TEXT PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS ledger (
                    id INTEGER PRIMARY KEY, member TEXT NOT NULL, seq INTEGER NOT NULL,
                    request TEXT NOT NULL, UNIQUE (member, seq)
                );
            """)

    def register(self, name: str, commitment: int) -> bool:
        public_value = format(commitment, "x")
        with closing(sqlite3.connect(self.path)) as db, db:
            added = db.execute("INSERT OR IGNORE INTO registration VALUES (?, ?)",
                               (name, public_value)).rowcount
            stored, = db.execute("SELECT commitment FROM registration WHERE name = ?", (name,)).fetchone()
            if stored != public_value:
                raise ProtocolError("registration already has a different login commitment")
            return added == 1

    def commitment(self, name: str) -> int:
        with closing(sqlite3.connect(self.path)) as db:
            entry = db.execute("SELECT commitment FROM registration WHERE name = ?", (name,)).fetchone()
        if entry is None:
            raise ProtocolError("member must register a login commitment first")
        return int(entry[0], 16)

    def issue_nonce(self) -> int:
        with closing(sqlite3.connect(self.path)) as db, db:
            while True:
                nonce = secrets.randbits(128)
                added = db.execute("INSERT OR IGNORE INTO issued_nonce VALUES (?)",
                                   (f"{nonce:032x}",)).rowcount
                if added:
                    return nonce

    def append_request(self, name: str, public_key, request: dict) -> int:
        entry, _ = self.record_request(name, public_key, request)
        return entry

    def record_request(self, name, public_key, request, process=None):
        """Record a verified request and apply its operation in one SQLite transaction."""
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            last, = db.execute("SELECT COALESCE(MAX(seq), -1) FROM ledger WHERE member = ?",
                               (name,)).fetchone()
            if not verify_request(public_key, request, last, name=name):
                raise ProtocolError(f"request signature, fields or sequence invalid (last={last})")
            cursor = db.execute("INSERT INTO ledger(member, seq, request) VALUES (?, ?, ?)",
                                (name, request["seq"], canonical_json(request).decode()))
            entry = cursor.lastrowid
            result = process(db, name, request, entry) if process else None
            return entry, result

    def entries(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT id, member, request FROM ledger ORDER BY id").fetchall()
