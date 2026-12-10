# Milestone 1 — A1 Evidence Report

**Group:** `16003169-16004383-16006439-16009475`
Mohamed Shabrawy (16003169) · Omar Wael (16004383) · Abdelrahman Ihab (16006439) · Youssef Ashraf (16009475)

**Attack A1 — unsigned handshake (mandatory).** Weakness flag: `--weak unsigned-handshake`.
Mallory proxies between M1 and the server (she listens on `:6000`, forwards to the server on `:5050`),
reads M1's login and request in the weak run, and is stopped by the signed handshake in the secure run.

Prepared/verified by: Mohamed Shabrawy. Date: 2026-12-10.

---

## 1. Capture files and their program logs

All captures use the Milestone-1 filter `tcp.port == 5050 || tcp.port == 6000`.
Each folder holds one `.pcapng` plus the logs of every program from the **same run**.

| Folder | Capture file | Program logs in the same folder |
| --- | --- | --- |
| `evidence/1_plain/` | `1_plain.pcapng` | `M1.log`, `founder.log`, `server.log`, `ledger.txt` |
| `evidence/2_secure/` | `2_secure.pcapng` | `M1.log`, `founder.log`, `server.log`, `ledger.txt`, `packet-index.txt` |
| `evidence/3_A1_mitm/` | `3_A1_mitm.pcapng` | `M1.log`, `founder.log`, `server.log`, `mallory.log`, `ledger.txt` |
| `evidence/5_A4_replay/` | `5_A4_replay.pcapng` | `M1.log`, `founder.log`, `server.log`, `mallory.log`, `ledger.txt`, `README.md` |
| `evidence/6_replayed_frame/` | `6_replayed_frame.pcapng` | `M1.log`, `founder.log`, `server.log`, `mallory.log`, `ledger.txt` |

### Verification

Verified with the repo validator `scripts/check_evidence.py` on 2026-12-10 — **all four capture folders report `=> MATCHES`.** Notable automated checks for A1:

- `3_A1_mitm`: both ports 5050 and 6000 are used; **the X that M1 sends to `:6000` differs from the X the server receives on `:5050`** (`['419b49eb','b8d3ff6f']` vs `['1a751c40','aa3e1d0e']`); the GROUP value is visible in the clear handshake; all X/Y values in the capture are found in the logs.
- `6_replayed_frame`: a repeated nonce counter is seen on the wire and the server log shows the connection closed.
- `1_plain` and `2_secure`: capture ↔ log times overlap and the handshake values match the logs.

Reproduce:

```sh
. .venv/bin/activate
python scripts/check_evidence.py evidence/1_plain evidence/2_secure evidence/3_A1_mitm evidence/6_replayed_frame
```

Re-generate the captures from scratch (macOS):

```sh
TSHARK=/Applications/Wireshark.app/Contents/MacOS/tshark CAPTURE_IFACE=lo0 ./scripts/capture_evidence.sh
```

---

## 2. Screen recording

**File:** `evidence/A1_recording/A1_wireshark_demo.mov` (≈43 s, under the 3-minute limit).
Shows the macOS Terminal and the live Wireshark loopback capture side by side for a single
`PAUSE=6 ./scripts/demo_a1.sh` run. (The older `A1_demo.mp4` is a terminal-only rendering and does **not** show Wireshark; this new clip adds the Wireshark window.)

Key timestamps (approximate):

| Time | What is on screen |
| --- | --- |
| 0:00 | Wireshark capturing on `lo0` with the filter; Terminal ready; no packets yet |
| 0:07 | Command entered; **STEP 1** — goal and weakness (`--weak unsigned-handshake`) |
| 0:15 | **STEP 2** — Mallory listens on `:6000`, M1 connects to her; weak login accepted; `ledger #1`; Wireshark fills with 5050/6000 traffic |
| 0:22 | **STEP 3** — `mallory.log` shows she read M1's `LOGIN PROOF R,z` and the signed request; she tampers `amount 50 -> 5000`; the server **rejects and closes** (signature invalid); ledger still shows 50 |
| 0:37 | **STEP 4** — secure run: M1 logs `server handshake signature invalid`, `mallory` logs `A1 FAILED`; the stopping check is shown (`treasury/channel.py:157`) |
| 0:43 | `Logs of this run saved in evidence/A1_recording/`; prompt returns |

The Mac recording shows the Terminal logs from its own run. The separate `weak_run_logs/` and `secure_run_logs/` folders contain logs from the earlier Terminal-rendered demo.

---

## 3. Files produced / verified for this report

- **Produced:** `evidence/A1_recording/A1_wireshark_demo.mov` (new Terminal + Wireshark recording); this report.
- **Verified (open in Wireshark + logs from the same run):** `1_plain.pcapng`, `2_secure.pcapng`, `3_A1_mitm.pcapng`, `6_replayed_frame.pcapng`, each against its adjacent logs — all `MATCHES`.

---

## 4. A4 (optional bonus) — replayed non-interactive login

**Status:** Implemented with an accepted weak replay, a secure rejection, and a dedicated capture.

Mallory records M1's public certificate and `(R,z)` from a non-interactive login through A1; she does not
read M1's private files. With `--weak no-nonce` enabled on the member and server, the proof challenge is
`H("login", name, X_M, R)` and ignores the server's fresh `N`. Mallory can then open a new connection as
M1 using the unsigned-handshake weakness and replay the proof while M1's program is offline. When the
server is restarted without `no-nonce`, it hashes `N` into the challenge and rejects the same proof.

### Evidence

| File | What it shows |
| --- | --- |
| `evidence/5_A4_replay/5_A4_replay.pcapng` | Mallory's direct offline replay connection to port 5050, captured at 21:15:56 on 10 Dec 2026 |
| `evidence/5_A4_replay/mallory.log` | Captured proof, successful replay, then rejected replay |
| `evidence/5_A4_replay/server.log` | `login ... OK` in weak mode and `login proof rejected` after nonce binding is restored |
| `evidence/5_A4_replay/M1.log` | M1's earlier proof capture while M1 was online |
| `evidence/5_A4_replay/README.md` | Explains that authentication alone creates no signed ledger request |

Reproduce with `./scripts/demo_a4.sh`. For a capture, set `TSHARK` and `CAPTURE_IFACE` as shown in the
README. Verify the capture and matching logs with:

```sh
python scripts/check_evidence.py evidence/5_A4_replay
```

The capture was checked on 10 December 2026 and reports **MATCHES**: six TCP data packets, a visible
GROUP value, handshake points found in the logs, matching capture/log times, an encrypted login exchange,
the accepted replay in Mallory's log, and the nonce-bound rejection in the server log. The A4 packet
capture has no separate desktop video; the offline and secure outcomes are preserved in the matching
program logs.
