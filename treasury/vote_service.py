"""Persistent spending votes and tally approvals over the signed request ledger."""
from contextlib import closing
import json
import sqlite3

from .encoding import canonical_json
from .framing import ProtocolError, require_fields
from .opening import verify_decryption_share
from .requests import MAX_SEQUENCE
from .voting import aggregate_ballots, recover_total, verify_ballot

VOTE_OPERATIONS = frozenset({
    "vote-propose", "vote-info", "vote-ballot", "vote-board", "vote-approve", "vote-status",
})
MIN_YES = 3


class VoteService:
    def __init__(self, manifest, path):
        self.manifest = manifest
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS spending_vote (
                    id INTEGER PRIMARY KEY, vault_id TEXT NOT NULL, proposer TEXT NOT NULL,
                    proposal TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS spending_ballot (
                    vote INTEGER NOT NULL, i INTEGER NOT NULL, certificate TEXT NOT NULL,
                    ballot TEXT NOT NULL, PRIMARY KEY (vote, i)
                );
                CREATE TABLE IF NOT EXISTS tally_approval (
                    vote INTEGER NOT NULL, i INTEGER NOT NULL, d TEXT NOT NULL,
                    PRIMARY KEY (vote, i)
                );
            """)

    def _vote(self, db, number):
        if type(number) is not int or not 1 <= number <= MAX_SEQUENCE:
            raise ProtocolError("invalid vote number")
        row = db.execute("SELECT proposal FROM spending_vote WHERE id = ? AND vault_id = ?",
                         (number, self.manifest.id)).fetchone()
        if row is None:
            raise ProtocolError("spending vote does not exist")
        return json.loads(row[0])

    def _board(self, db, number):
        rows = db.execute("SELECT i, certificate, ballot FROM spending_ballot WHERE vote = ? ORDER BY i",
                          (number,)).fetchall()
        return [{"member": f"M{i}", "certificate": json.loads(cert), "ballot": json.loads(ballot)}
                for i, cert, ballot in rows]

    @staticmethod
    def _aggregate(board):
        return aggregate_ballots((int(row["ballot"]["c1"], 16), int(row["ballot"]["c2"], 16))
                                 for row in board)

    def process(self, db, name, request, entry, member_key, certificate) -> dict:
        manifest = self.manifest
        index = int(name[1:])
        body, op = request["body"], request["op"]
        if not 1 <= index <= manifest.member_count:
            raise ProtocolError("identity is outside the vote roster")

        if op == "vote-propose":
            require_fields(body, "amount", "reason")
            if (type(body["amount"]) not in (int, float) or not body["amount"] > 0
                    or not isinstance(body["reason"], str) or not body["reason"].strip()):
                raise ProtocolError("proposal needs a positive amount and a nonempty reason")
            db.execute("INSERT INTO spending_vote VALUES (?, ?, ?, ?)",
                       (entry, manifest.id, name, canonical_json(body).decode()))
            return {"vote": entry}

        if op == "vote-ballot":
            require_fields(body, "vote", "vault", "ballot")
        elif op == "vote-approve":
            require_fields(body, "vote", "vault", "proof")
        else:
            require_fields(body, "vote")
        number = body["vote"]
        proposal = self._vote(db, number)

        if op == "vote-info":
            return {"vote": number, "proposal": proposal, "manifest": manifest.wire}

        if op == "vote-ballot":
            if body["vault"] != manifest.id:
                raise ProtocolError("ballot belongs to a different vault")
            verify_ballot(body["ballot"], member_key, name, number)
            inserted = db.execute("INSERT OR IGNORE INTO spending_ballot VALUES (?, ?, ?, ?)",
                                  (number, index, canonical_json(certificate).decode(),
                                   canonical_json(body["ballot"]).decode())).rowcount
            if not inserted:
                raise ProtocolError("member already submitted a ballot for this vote")
            count, = db.execute("SELECT COUNT(*) FROM spending_ballot WHERE vote = ?", (number,)).fetchone()
            return {"vote": number, "ballots": count, "members": manifest.member_count}

        board = self._board(db, number)
        count = len(board)
        if op == "vote-board":
            if count != manifest.member_count:
                raise ProtocolError("collect every member's ballot before tally approval")
            return {"vote": number, "proposal": proposal, "manifest": manifest.wire, "board": board}

        if op == "vote-approve":
            if body["vault"] != manifest.id or count != manifest.member_count:
                raise ProtocolError("tally approval requires the correct vault and a full roster")
            c1, _ = self._aggregate(board)
            proof = body["proof"]
            if not verify_decryption_share(proof, index, c1, manifest.member_key(index)):
                raise ProtocolError("tally proof rejected")
            inserted = db.execute("INSERT OR IGNORE INTO tally_approval VALUES (?, ?, ?)",
                                  (number, index, proof["d"])).rowcount
            approvals, = db.execute("SELECT COUNT(*) FROM tally_approval WHERE vote = ?",
                                    (number,)).fetchone()
            return {"vote": number, "verified": approvals, "threshold": manifest.threshold,
                    "new_approval": bool(inserted)}

        rows = db.execute("SELECT i, d FROM tally_approval WHERE vote = ?", (number,)).fetchall()
        result = {"vote": number, "ballots": count, "members": manifest.member_count,
                  "verified": len(rows), "threshold": manifest.threshold, "status": "pending"}
        if count == manifest.member_count and len(rows) >= manifest.threshold:
            _, c2 = self._aggregate(board)
            total = recover_total(c2, {i: int(d, 16) for i, d in rows},
                                  manifest.threshold, manifest.member_count)
            if total is None:
                result["status"] = "invalid-tally"
            else:
                result.update(status="tallied", yes=total, no=manifest.member_count - total,
                              approved=total >= MIN_YES)
        return result
