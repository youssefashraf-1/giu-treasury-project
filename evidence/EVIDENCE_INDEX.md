# Evidence index

GROUP `16003169-16004383-16006439-16009475`. Every capture sits in its own folder with the logs of **all programs from the same run**, as the Overview requires (Submission, item 4). Wireshark filter for all captures: `tcp.port == 5050 || tcp.port == 6000`. Use **Follow TCP Stream** to show a whole conversation.

Verify any time (read-only, needs Wireshark's `tshark`):

```sh
python scripts/check_evidence.py evidence/1_plain evidence/2_secure evidence/3_A1_mitm evidence/5_A4_replay evidence/6_replayed_frame
```

On 10 December 2026 all five printed **MATCHES**. For each capture, every handshake X and Y also appears in that folder's logs, and the capture time overlaps the log times.

## Wireshark captures (Milestone 1 table)

| Folder | How it was made | What to point at | Matching logs |
|---|---|---|---|
| [`1_plain/`](1_plain/) | `scripts/capture_evidence.sh`: server and M1 with `--weak no-encryption`. M1 registers, logs in interactively and sends one request | Packets 4/6/8 are the signed handshake. **Packet 14 `R=d1a90fb0`**, packet 16 `e`, **packet 18 `z=2cffb594`**, **packet 22 the signed request `spend 50 pizza`**, all readable in clear | `server.log` line `login M1 interactive: R=d1a90fb0 e=65984c3a z=2cffb594 … OK`; M1.log, founder.log, ledger.txt |
| [`2_secure/`](2_secure/) | The same run with the secure version (made 8 Dec on a Docker Linux loopback) | Packets 4/6/8: three handshake messages in clear, GROUP in both certificates, `X=9947aa4f`, `Y=4dc1e49c`. After them only ciphertext, with nonce counters **0,1,2,3** in each direction (first 12 bytes of each frame) | server.log, M1.log, founder.log, ledger.txt, [`packet-index.txt`](2_secure/packet-index.txt) |
| [`3_A1_mitm/`](3_A1_mitm/) | Attack A1: server and M1 with `--weak unsigned-handshake`, `python -m treasury.mallory --attack A1`, then a second connection with `--tamper` | **Two TCP connections per M1 run**: M1→Mallory on 6000 and Mallory→server on 5050. **The X differs: M1 sends `419b49eb` (packet 4), the server receives `aa3e1d0e` (packet 9).** The Y differs the same way (packets 11 and 13), and no handshake message carries a `sig`. Tamper run: M1 sends a 243-byte request (packet 85), and the server gets 245 bytes (packet 87), Mallory's `5000` | **mallory.log** shows M1's login `R`, `z` and the request in clear, plus `TAMPER: changed amount 50 -> 5000`. server.log: `rejected and closed: request signature … invalid` |
| [`5_A4_replay/`](5_A4_replay/) | `scripts/demo_a4.sh`: A1 records a non-interactive proof; Mallory then connects directly while M1 is offline | The A4 connection goes directly to port 5050. Its clear handshake identifies M1's public certificate and Mallory's fresh `X`; encrypted frames carry the login challenge and the replayed proof. The capture contains the weak accepted replay; the second, nonce-bound rejection is in the matching logs | `mallory.log` records the proof and accepted offline replay, then the rejected replay. `server.log` shows the same `(R,z)` accepted with `no-nonce`, then `login proof rejected` after `N` is restored. No signed request is sent, so the ledger stays empty |
| [`6_replayed_frame/`](6_replayed_frame/) | Secure version, `python -m treasury.mallory --attack replay --replay-counter 3` | Packets 45 and **47**: the same encrypted frame with **counter 3** twice on the server connection. Then the server closes (FIN) | server.log: `request M1 seq=1 … OK, ledger #1`, then `rejected and closed: encrypted frame counter 3, expected 4`. mallory.log: `RESENDING the same frame counter=3` |

`4_A3_short_challenge` remains an unimplemented bonus comparison. A4 is implemented and captured above.

## Attack recordings (at most 3 minutes each, four steps)

| Folder | Script (all four steps) | Video and logs of the same run | What the video and logs show |
|---|---|---|---|
| [`A1_recording/A1_wireshark_demo.mov`](A1_recording/A1_wireshark_demo.mov) | `PAUSE=6 ./scripts/demo_a1.sh`, screen-recorded on macOS (10 Dec) | `A1_wireshark_demo.mov` (43 s) | Real screen recording: Wireshark capturing on lo0 beside the terminal, all four steps. Weak: Mallory reads M1's login and signed request, her tampered amount is rejected. Secure: M1 `server handshake signature invalid`, Mallory `A1 FAILED` |
| [`A1_recording/`](A1_recording/) | `PAUSE=6 ./scripts/demo_a1.sh` | `A1_demo.mp4` (51 s), `weak_run_logs/`, `secure_run_logs/`, `terminal_output.txt`, `terminal_timeline.json` | Weak: Mallory reads `LOGIN PROOF R=… z=…` and the `SIGNED REQUEST`, and her tampered amount is rejected by the server. Secure: M1 `server handshake signature invalid`; Mallory `A1 FAILED` |
| [`A5_recording/A5_screen.mov`](A5_recording/A5_screen.mov) | `PAUSE=6 ./scripts/demo_a5.sh`, screen-recorded on macOS (11 Dec) | `A5_screen.mov` (75 s), `screen_run_logs/weak/`, `screen_run_logs/secure/` | Real screen recording: Wireshark capturing on lo0 with `tcp.port == 5050 \|\| tcp.port == 6000` beside the terminal, all four steps. Weak: M3 sends `d_3*g`, three shares `accepted WITHOUT a proof`, AES-GCM FAILED. Secure: M3 `proof FAILED, rejected`, M4 approves, `M1,M4,M5 … file decrypted OK` (19:05:23 in the video and in `screen_run_logs/secure/server.log`) |
| [`A5_recording/`](A5_recording/) | `PAUSE=6 ./scripts/demo_a5.sh` | `A5_demo.mp4` (86 s), `weak_run_logs/`, `secure_run_logs/`, `terminal_output.txt`, `terminal_timeline.json` | Weak: three shares `accepted WITHOUT a proof`, then `AES-GCM authentication FAILED … nothing shows which d_i was wrong`. Secure: `share from M3 … proof FAILED, rejected`, pending 2/3, M4 approves, `M1,M4,M5 … file decrypted OK`, identical file |
| [`A4_recording/A4_screen.mov`](A4_recording/A4_screen.mov) | `PAUSE=6 ./scripts/demo_a4.sh`, screen-recorded on macOS (11 Dec) | `A4_screen.mov` (53 s), `screen_run_logs/` | Real screen recording with Wireshark on lo0 beside the terminal: M1 → Mallory on port 6000 while she records `(R,z)`, then her direct replay to 5050 accepted with `no-nonce` (19:28:11), then rejected with N restored: `g^z = R*X_M^e: FAILED` (19:28:18), as in `screen_run_logs/server.log` |
| [`A4_recording/`](A4_recording/) | `PAUSE=6 ./scripts/demo_a4.sh` | `A4_demo.mp4` (32 s), `run_logs/` (weak and secure halves share one runtime), `terminal_output.txt`, `terminal_timeline.json` | Weak (`--weak no-nonce`): Mallory records M1's `LOGIN PROOF R=… z=…` through the A1 proxy; with M1 offline, her replay gives `login M1 noninteractive … g^z = R*X_M^e: OK`. Secure: same `(R,z)` against a fresh `N` gives `… FAILED`, `login proof rejected` |

**Two kinds of video.** The `.mov` files (`A1_wireshark_demo.mov`, `A5_screen.mov`, `A4_screen.mov`) are real screen recordings with Wireshark open; each sits next to the logs of the run it shows. `A5_recording/A5_walkthrough.mov` is an earlier walkthrough of saved logs, kept for reference. The `.mp4` files are backups made as follows: `scripts/record_terminal.py` ran each demo script once, stored every output line with the second it appeared (`terminal_timeline.json`) and rendered that timeline at real speed into the MP4. The logs in the same folder come from that same run: every log line shown in the video is in `weak_run_logs/` or `secure_run_logs/`. The scripts rewrite the log folders on every run, so re-record (below) instead of re-running a demo on its own.

```sh
pip install pillow imageio-ffmpeg   # only needed to make the videos
PAUSE=6 python scripts/record_terminal.py --title "PAUSE=6 ./scripts/demo_a1.sh" \
    --out evidence/A1_recording/A1_demo.mp4 --timeline evidence/A1_recording/terminal_timeline.json \n    bash ./scripts/demo_a1.sh
```

A5 needs no Wireshark capture: it happens inside the encrypted channel and is shown with the program logs.

## Other evidence already in the project

| Folder | Content |
|---|---|
| [`secure-demo/`](secure-demo/) | Milestone 1 four-request demo: M1 and M2, both login methods, ledger |
| [`milestone-2/`](milestone-2/) | Vault transcript (3-of-5 with both groups, 2-of-4, 4-of-5) and test output |
| [`milestone-3/`](milestone-3/) | Vote transcript (3–2 pass, 2–3 fail) and the matching `server.log` with no individual vote in it |
| [`tests.log`](tests.log) | Full test suite (39 tests, including the attack tests), all passing |

The Milestone 3 live checklist is in [`docs/Milestone-3-Demo-Checklist.md`](../docs/Milestone-3-Demo-Checklist.md).
