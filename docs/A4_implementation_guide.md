# A4 — Replayed Login (`--weak no-nonce`): Implementation Spec

> **Status: implemented.** This is the team's original plan for A4, kept for the explanation in section 1 and the evaluation questions in section 6. The final version is `scripts/demo_a4.sh`; its evidence is `evidence/5_A4_replay/` and `evidence/A4_recording/A4_screen.mov`. One difference from the plan: the replay only logs Mallory in as M1, so no ledger entry is created (she has no M1 signing key to sign a request).

**Goal (Mallory):** log in to the server **as M1 while M1 is not running**, by replaying a
`(R, z)` login proof she recorded earlier. **Weaknesses switched on:** `no-nonce` (defeats the
replay protection) **and** `unsigned-handshake` (lets her open a channel as M1 without M1's ECDSA
key — reused from A1). Both are passable together because `--weak` is `action="append"`.

**Capture to produce:** `evidence/5_A4_replay/5_A4_replay.pcapng` — Mallory's one connection
logging in as M1 with M1's program closed, plus the program logs from the same run.

---

## 1. The crypto — why this works (be ready to explain this)

Non-interactive login proof (Schnorr/Fiat–Shamir):
```
member:  k random,  R = g^k mod p
         e = H("login", name, X_M, R, N)        # N = server's fresh 128-bit nonce
         z = k + e·x_M mod q
         sends (R, z)
server:  recomputes e = H("login", name, X_M, R, N),  accepts iff  g^z == R · X_M^e mod p
```

**Why the secure version stops replay:** `N` is a *fresh* value the server issues each connection
(`state.issue_nonce()`), and it is **inside the hash `e`**. A recorded `(R, z)` was built for the
old `N`. On a new connection the server uses a *new* `N`, so it recomputes a *different* `e`, and
`g^z == R · X_M^e` no longer holds → rejected.

**The weakness (`no-nonce`):** drop `N` from the hash, so `e = H("login", name, X_M, R)`. Now `e`
depends only on `(name, X_M, R)` — all fixed in a recorded proof. The server still sends a fresh
`N`, but nobody uses it, so a replayed `(R, z)` verifies forever. That is the whole attack.

> Talking point for the eval: *"N binds the proof to one live challenge. Remove it from the hash and
> the proof is no longer tied to anything fresh, so it replays."* This is the mirror image of A1's
> "sign the handshake" lesson, one layer up.

---

## 2. Code changes (3 small edits + 1 attacker function)

### Edit 1 — `treasury/login.py`: a no-nonce proof
`make_noninteractive_response(...)` currently computes `e = H("login", name, X_M, R, nonce, q=q)`.
Add a way to omit `nonce` when the weakness is on (e.g. an extra `*, bind_nonce: bool = True`
parameter, or a sibling function). When `bind_nonce` is false, compute `e = H("login", name, X_M, R, q=q)`.
Return `(R, z)` as before.

### Edit 2 — `treasury/member.py`, `login(...)`
- The function doesn't currently receive `weak`. Thread it in (it's already available as `args.weak`
  in `main()` and is passed to `member_handshake`; pass it into `login(...)` too).
- In the `noninteractive` branch, when `"no-nonce" in weak`, call your Edit-1 path so the member
  builds the proof **without** `N`. Log a `WEAK no-nonce` line.

### Edit 3 — `treasury/server.py`, `authenticate(...)`
- Thread `weak` into `authenticate(...)` (it's available in `session(...)` as the `weak` argument;
  just pass it down).
- In the `noninteractive` branch (around line 55) it computes
  `e = H("login", name, commitment, R, nonce, q=Q)`. When `"no-nonce" in weak`, compute
  `e = H("login", name, commitment, R, q=Q)` instead (drop `nonce`). Log that the challenge is not
  bound. Everything else (the `g^z == R·X_M^e` check) stays identical.

> Note: you do **not** need to touch `issue_nonce()` / the `issued_nonce` table. The replay works
> purely because `e` stops depending on `N`. Keep the secure path exactly as-is for the contrast.

### Edit 4 — `treasury/mallory.py`: add `attack_a4`
Mallory here is **not** a proxy — there's no live M1. She connects straight to the server and
replays. Two phases:

**(a) Obtain a recorded `(R, z)` for M1.** Reuse A1: run the A1 proxy once against a real M1
non-interactive login; `mallory.log` already prints `LOGIN PROOF R=… z=…`. Have A1 also write the
full `R` and `z` (and M1's public certificate, which is public — not a private file) to a small
file, e.g. `runtime/.../mallory_recording.json`. A4 reads that file. (Recording from what she sees
on the wire is allowed; reading M1's private files is not.)

**(b) Replay with M1 offline.** New function `attack_a4(args, log)` that:
1. opens a socket to the server on `:5050` (use `socket.create_connection`, like `main()` does);
2. does the **member side of an unsigned handshake** presenting M1's public certificate and a fresh
   `X` of her own — you can factor this out of `member_handshake`'s `unsigned-handshake` path, or
   hand-roll the two JSON frames `{"cert": M1_cert, "X": …}` then read `{"cert","Y"}` and skip the
   signature (that's exactly what `unsigned-handshake` allows);
3. builds the session keys from her `x` and the server's `Y` (see `derive_directional_keys`), so she
   has a `SecureChannel` to the server;
4. sends `{"type":"login","mode":"noninteractive"}`, receives `{"type":"challenge","N":…}`,
   **ignores N**, and sends the **recorded** `{"type":"proof","R":<recorded>,"z":<recorded>}`;
5. expects `{"type":"login-ok"}` → log `A4: replayed M1's (R,z); server accepted login while M1 is offline`.

Then wire it up: add `"A4"` to the `--attack` choices, and in `main()` branch to a path that calls
`attack_a4` **without** waiting for an incoming member connection (A4 is outbound-only, unlike A1/replay
which `listener.accept()` first).

---

## 3. Running the demo (the four steps)

Use a fresh `TREASURY_RUNTIME`, same as A1. Server and members start with **both** weaknesses.

```
# setup: founder init, server --generate-key, M1..M5 --generate-key, founder issue ...
# STEP 2 (weak): start server with both weaknesses
python -m treasury.server --weak unsigned-handshake --weak no-nonce
# M1 does ONE real non-interactive login through Mallory's A1 proxy so she records (R,z):
python -m treasury.mallory --attack A1 --weak no-nonce --record-login --connections 1
python -m treasury.member --name M1 --weak unsigned-handshake --weak no-nonce --port 6000 \
       --register --login noninteractive
# STEP 3 (damage): now CLOSE M1. Mallory replays:
python -m treasury.mallory --attack A4 --weak no-nonce    # logs in as M1 with M1 offline
# server.log shows the accepted login. It is not a signed request, so no ledger row is added.
# STEP 4 (secure): restart server WITHOUT --weak no-nonce, run A4 again -> server rejects
python -m treasury.server --weak unsigned-handshake       # N back in the hash
python -m treasury.mallory --attack A4                    # replay fails: login proof rejected
```

In STEP 4 the stopping check is the same `verify_interactive_login` line — but now the server's `e`
includes a fresh `N`, so `g^z == R·X_M^e` is false and `authenticate` raises
`ProtocolError("login proof rejected")`.

A clean way to script this is to copy `scripts/demo_a1.sh` to `scripts/demo_a4.sh` and adapt the
commands above, so `PAUSE=6 ./scripts/demo_a4.sh` paces it for the recording.

---

## 4. Making `5_A4_replay.pcapng`

Capture on loopback with the Milestone-1 filter while STEP 3 runs:
```
TSHARK=/Applications/Wireshark.app/Contents/MacOS/tshark   # Wireshark on lo0
# filter: tcp.port == 5050 || tcp.port == 6000
```
Point at: **Mallory's single connection to :5050 logging in as M1 while M1's program is not running.**
Save the capture plus `mallory.log`, `server.log`, `founder.log` (and `ledger.txt`) into
`evidence/5_A4_replay/`. You can extend `scripts/capture_evidence.sh` the same way its other
captures are made, or set `TSHARK` and `CAPTURE_IFACE` when running `scripts/demo_a4.sh`. The demo saves
the capture and matching logs without rewriting the other evidence folders. Confirm with
`python scripts/check_evidence.py evidence/5_A4_replay`.

---

## 5. Verification checklist
- STEP 3: `server.log` shows `login M1 … OK` and the ledger has an M1 entry **while M1 is not running**.
- STEP 4: `server.log` shows `login M1 … FAILED` / `login proof rejected`.
- `5_A4_replay.pcapng` opens and its ports/handshake match the logs (`check_evidence.py`).
- Add the A4 filenames and video timestamps to `evidence/A1_EVIDENCE_REPORT.md` (rename it or add an A4 section).

## 6. Eval questions to prepare
- Why does `N` inside the hash stop a replay, and why does removing it enable one?
- Show in Wireshark the packet that carries the replayed login.
- "Replay this login" — run `--attack A4` live.
- Where does your GROUP value enter the `H("login", …)` hash? (It's inside `H` via the ICS505/GROUP prefix.)
- Why can Mallory open the channel at all? (unsigned-handshake; with a signed handshake she can't be M1.)
