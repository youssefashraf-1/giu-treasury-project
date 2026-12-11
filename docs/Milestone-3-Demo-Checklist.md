# Milestone 3 — Private Spending Vote · Demo Checklist

Owner: Abdelrahman Ihab (16006439). Runs on Youssef's laptop. Rehearsed and verified 10 Dec 2026: the demo ran green and 3 of 3 vote tests passed.

---

## 0. Before we start (1 min)

- [ ] Terminal at the project root with `.venv` active (`. .venv/bin/activate`).
- [ ] Port 5050 is free. If it isn't, run `export TREASURY_PORT=5051`.
- [ ] Open in the editor: `treasury/voting.py`, `treasury/vote_service.py`, `treasury/vote_client.py`.
- [ ] Open `evidence/milestone-3/server.log` as a backup in case the live run fails.

## 1. Run it

```sh
./scripts/demo_vote.sh
```

The script runs two votes on a fresh 3-of-5 vault. It ends with:
`Both aggregate outcomes verified. Matching server log: <runtime>/logs/server.log`.
Copy that path, because we open that file in step 3.

## 2. What to show on screen, in this order

| # | Show | The line to point at |
|---|------|----------------------|
| 1 | **Signed spending request opens a vote** | `Spending proposal opened as vote 6.` |
| 2 | **Five encrypted ballots** | `M1: signed encrypted ballot accepted for vote 6 (1/5)` … `M5 … (5/5)` |
| 3 | **Still pending after two approvals** | `Vote 6 pending: 5/5 ballots, 2/3 tally approvals` |
| 4 | **Result after the third approval** | `M5: aggregate proof accepted for vote 6 (3/3)` |
| 5 | **3–2 PASS** | `Vote 6 total: 3 yes, 2 no \| APPROVED` |
| 6 | **2–3 FAIL** (second vote, same steps) | `Vote 27 pending … 2/3` → `Vote 27 total: 2 yes, 3 no \| REJECTED` |

Vote numbers in a fresh run are **6** and **27**, because earlier requests also use ledger entries.

## 3. Server log: "the server never sees a vote"

Open the `server.log` from step 1 (or the backup `evidence/milestone-3/server.log`, which has the same line numbers):

| Line | What it shows |
|------|---------------|
| 95 | `vote-propose … {'vote': 6}`: the vote is opened |
| 124, 140, 156, 172, 188 | `vote-ballot … {'ballots': 1..5}`: **only a count, no choice, no c1/c2** |
| 246 | `'verified': 2 … 'status': 'pending'`: two approvals are not enough |
| 262 | `vote-approve M5 … 'verified': 3`: the third verified proof |
| 275 | `'status': 'tallied', 'yes': 3, 'no': 2, 'approved': True` |
| 288 → 468 | The same pattern for vote 27, ending `'yes': 2, 'no': 3, 'approved': False` |

If the examiner says "prove no vote is in the log", run this (it prints nothing):
```sh
grep -i -E "choice|'c1'|'c2'" <runtime>/logs/server.log
```

## 4. Code to point at if asked "where does this happen?"

| Step | File : line |
|------|-------------|
| Ballot encryption `c1 = g^r`, `c2 = g^v · h^r` with a fresh `r` | `voting.py:12–19` |
| Member signs `["ballot", GROUP, name, vote#, c1, c2]` | `voting.py:24–32` |
| Server checks the ballot signature | `voting.py:35–39` (called at `vote_service.py:88`) |
| One ballot per member | `vote_service.py:93` |
| Multiply all ballots: `C1 = ∏c1`, `C2 = ∏c2 mod p` | `voting.py:46–50` |
| Member re-checks all 5 signed ballots before decrypting | `vote_client.py:49` → `voting.py:56` |
| Chaum–Pedersen proof on the tally share (reused from M2) | `opening.py:13` (make), `opening.py:23` (verify), checked at `vote_service.py:110` |
| Lagrange combine and search `T = 0..n` | `voting.py:73–81` |
| Pass if `T ≥ 3` | `vote_service.py:15`, `:129` |

## 5. If the examiner asks for a manual run with a private prompt

Use the Milestone 2 setup from the README (same `TREASURY_RUNTIME`, server running). Then run:
```sh
python -m treasury.member --name M1 --register --seq 1 --vote-propose --body '{"amount":75,"reason":"club supplies"}'
python -m treasury.member --name M1 --seq 2 --ballot 1          # prompts "Private ballot (yes/no):"
python -m treasury.member --name M2 --register --seq 1 --ballot 1
python -m treasury.member --name M3 --register --seq 1 --ballot 1
python -m treasury.member --name M4 --register --seq 1 --ballot 1
python -m treasury.member --name M5 --register --seq 1 --ballot 1
python -m treasury.member --name M1 --seq 4 --vote-approve 1
python -m treasury.member --name M3 --seq 3 --vote-approve 1
python -m treasury.member --name M1 --seq 6 --vote-status 1     # pending 2/3
python -m treasury.member --name M5 --seq 3 --vote-approve 1
python -m treasury.member --name M1 --seq 7 --vote-status 1     # total
```
Each ballot and each approval uses **two** sequence numbers (`seq` and `seq+1`). The next command for that member therefore needs `seq+2`. The vote ID is whatever the first command prints. Use that number if the ledger isn't fresh.

## 6. Questions we must answer (short answers)

**Why does multiplying ballots add the votes?** ElGamal "in the exponent":
`(g^r1, g^v1·h^r1) × (g^r2, g^v2·h^r2) = (g^(r1+r2), g^(v1+v2)·h^(r1+r2))`.
Multiplying the ciphertexts adds the exponents, so the product of the five ballots encrypts `T = v1+…+v5`. Three members decrypt only that product and get `g^T`. `T` is at most 5, so the server finds it by trying `g^0, g^1, …, g^5`.

**Why is a member who encrypts v = 5 not caught?** The server checks only the signature and that `c1`, `c2` are valid group elements. Those checks prove *who* sent the ballot and that it wasn't changed, but not *what is inside*. Our client refuses anything but 0 or 1 (`encrypt_vote` raises), but a modified client could send `g^5·h^r` and add 4 extra yes votes. The fix is a zero-knowledge **OR-proof** (a disjunctive Chaum–Pedersen / CDS proof) that the ballot encrypts 0 **or** 1, without revealing which.

**Why is it still pending at 2 approvals?** The decryption key `s` is shared 3-of-5 with Shamir. The Lagrange combination needs `t = 3` partial decryptions, and two shares reveal nothing about `s`.

**Why does each member re-check the whole ballot board before decrypting?** If a member decrypted whatever `c1` the server sent, a dishonest server could submit **one person's ballot** as the "total" and learn that vote. The member recomputes `C1` from all five founder-certified, signed ballots, so it only ever helps decrypt the aggregate.

**Why a fresh `r` for every ballot?** With the same `r`, two ballots with the same vote would be identical, and `c2/c2' = g^(v−v')` would reveal whether two votes differ.

**Why does the ballot signature include the name and the vote number?** So a ballot can't be copied to another member or replayed into another vote. The test `test_signature_is_bound_to_vote_and_member` covers this.

**What does the tally proof check?** It is the same as M2: `g^z = T1·h_i^e` and `C1^z = T2·d_i^e`. This shows `d_i = C1^(s_i)` uses the member's real share.

## 7. A7 (optional bonus): not done

`--weak unsigned-ballots` is listed in `config.py`, but nothing uses it yet. `mallory.py` implements A1, A4 and the frame replay, not A7. The secure side (the ballot signature check) is already in place. Only show A7 if we implement it, because a bonus attack must be shown in **both** weak and secure modes.
