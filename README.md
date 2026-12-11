# Treasury Project

Secure channel, proof-of-knowledge login, signed requests, a threshold-encrypted vault, and private spending votes. This project extends the official Treasury Student Starter Project.

**GROUP** `16003169-16004383-16006439-16009475`

- Mohamed Shabrawy (16003169)
- Omar wael (16004383)
- Abdelrahman Ihab (16006439)
- Youssef Ashraf (16009475)

The four names above are the student team. The application roles are the founder, server, and five club members, M1 through M5.

## Install and test

Run commands at the project root. Use Python 3.10 or later.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

## Run the secure demo

```sh
./scripts/demo.sh
```

The script creates fresh role keys and certificates, starts the server, and sends four signed requests. M1 and M2 each use both login methods. It prints the ledger and reports the location of the run's logs.

For the live evaluation, activate the environment in each terminal and run the roles separately.

| Terminal | Setup command |
| --- | --- |
| Founder | `python -m treasury.founder init` |
| Server | `python -m treasury.server --generate-key` |
| M1 | `python -m treasury.member --name M1 --generate-key` |
| M2 | `python -m treasury.member --name M2 --generate-key` |
| M3 | `python -m treasury.member --name M3 --generate-key` |
| M4 | `python -m treasury.member --name M4 --generate-key` |
| M5 | `python -m treasury.member --name M5 --generate-key` |

After setup, run these two commands in the founder and server terminals, respectively.

```sh
python -m treasury.founder issue server M1 M2 M3 M4 M5
python -m treasury.server
```

Send each command from the corresponding member terminal.

```sh
python -m treasury.member --name M1 --register --login interactive --seq 1 --body '{"amount":50,"reason":"pizza"}'
python -m treasury.member --name M2 --register --login noninteractive --seq 1 --body '{"amount":35,"reason":"posters"}'
python -m treasury.member --name M1 --login noninteractive --seq 2 --body '{"amount":12,"reason":"printing"}'
python -m treasury.member --name M2 --login interactive --seq 2 --body '{"amount":20,"reason":"supplies"}'
```

Inspect the ledger in another terminal.

```sh
python -m treasury.server --ledger
```

Use a larger `--seq` for each subsequent request from the same member. Use `--register` when enrolling a member. A retry with the existing local secret is idempotent. Signing keys and login secrets live in each role’s own directory inside `runtime/data`. Logs appear in `runtime/logs`. Use the same fresh `TREASURY_RUNTIME` path in every terminal to rehearse from a clean state without deleting earlier runs. Issued certificates have the course expiry of 31 December 2026.

## Wireshark and validation

Start Wireshark on loopback (`lo0` on macOS or `lo` on Linux) before the M1 register/login command. Apply the display filter `tcp.port == 5050 || tcp.port == 6000` and use **Follow TCP Stream**. Open [the bundled secure capture](evidence/2_secure/2_secure.pcapng) and its [packet index](evidence/2_secure/packet-index.txt) to see the first three JSON messages and the per-direction nonce counters of the encrypted frames. The capture and its adjacent logs came from the same isolated Docker loopback run. The separate [four-request demo](evidence/secure-demo/README.md) includes both clients and their ledger.

The tests cover certificate acceptance and rejection, required handshake signatures, independent nonce counters, AES-GCM tag checks, group membership, challenge binding and uniqueness, and durable sequence checks. See [test output](evidence/tests.log).

## Run the secure Milestone 2 vault

After installing the requirements, run the vault demo from the project root.

```sh
./scripts/demo_vault.sh
./scripts/demo_vault.sh 2 4
./scripts/demo_vault.sh 4 5
```

The default 3-of-5 demo records a pending result at two approvals, then opens with M1, M3 and M5. It opens a separate request with M2, M4 and M5 and compares both files byte for byte. The demo saves input, outputs and logs under the runtime directory it prints. Set `TREASURY_PORT` if port 5050 is in use.

### Run individual vault commands

In every terminal, use the same fresh runtime and your active Python environment. The founder installs the signed bundle in the server's local incoming data directory and writes each share in only that member's directory. This models local distribution on one computer. Folder separation is by application role, so processes using the same OS account have that account's file access.

```sh
export TREASURY_RUNTIME="$PWD/runtime/milestone-2-live"
python -m treasury.founder init
python -m treasury.server --generate-key
for member in M1 M2 M3 M4 M5; do
    python -m treasury.member --name "$member" --generate-key
done
python -m treasury.founder issue server M1 M2 M3 M4 M5
printf 'Treasury vault demo file\n' > "$TREASURY_RUNTIME/example.txt"
python -m treasury.founder vault "$TREASURY_RUNTIME/example.txt" --t 3
python -m treasury.server
```

Run the following in another terminal with the same `TREASURY_RUNTIME`. Use the opening ID printed by the first command. Here it is `1` in a fresh ledger.

```sh
python -m treasury.member --name M1 --register --seq 1 --vault-open
python -m treasury.member --name M1 --seq 2 --vault-approve 1
python -m treasury.member --name M3 --register --seq 1 --vault-approve 1
python -m treasury.member --name M1 --seq 4 --vault-status 1 --output "$TREASURY_RUNTIME/opened.txt"
python -m treasury.member --name M5 --register --seq 1 --vault-approve 1
python -m treasury.member --name M1 --seq 5 --vault-status 1 --output "$TREASURY_RUNTIME/opened.txt"
cmp "$TREASURY_RUNTIME/example.txt" "$TREASURY_RUNTIME/opened.txt"
```

For a standalone share check, use `--vault-check`. Approve uses the supplied sequence for the signed manifest request and the following sequence for the signed approval or complaint. A failed share check records a signed complaint and stops that member from approving. Each opening counts each member once, survives a server restart, and releases the decrypted file only to its authenticated requester. Files up to 2 MiB are supported.

The secure vault uses Shamir shares and Feldman commitments. The server checks both Chaum–Pedersen equations before combining partial decryptions with Lagrange weights. The server recovers the per-file group element for HKDF and AES-GCM. The founder's polynomial coefficients and encryption exponents stay in process memory during setup, and the founder process exits after publication. The opening protocol reconstructs no polynomial scalar.

See the [four-page project design sheet](docs/Treasury-Design.pdf) and [observed demo results](evidence/milestone-2/secure-vault.txt). The secure tests cover a missing proof, duplicate approvals, rejection of retrieval by a non-requester, signed complaints, and recovery with another valid member.

## Run Milestone 3 private voting

From the project root, with the requirements installed:

```sh
./scripts/demo_vote.sh
```

The script runs two spending votes with a fresh 3-of-5 vault and synthetic ballots. It checks that the first proposal passes with 3 yes votes and the second is rejected with 2. Both results stay pending at two verified tally approvals. It prints the runtime directory containing the matching logs.

For a manual run, generate the identities, publish the vault and start the server using the Milestone 2 setup above. Use the same `TREASURY_RUNTIME` in every terminal. Here `1` is the vote identifier printed by the first request in a fresh ledger. Use the actual ID if the ledger already has entries.

```sh
python -m treasury.member --name M1 --register --seq 1 --vote-propose --body '{"amount":75,"reason":"club supplies"}'
python -m treasury.member --name M1 --seq 2 --ballot 1
python -m treasury.member --name M2 --register --seq 1 --ballot 1
python -m treasury.member --name M3 --register --seq 1 --ballot 1
python -m treasury.member --name M4 --register --seq 1 --ballot 1
python -m treasury.member --name M5 --register --seq 1 --ballot 1
python -m treasury.member --name M1 --seq 4 --vote-approve 1
python -m treasury.member --name M3 --seq 3 --vote-approve 1
python -m treasury.member --name M5 --seq 3 --vote-approve 1
python -m treasury.member --name M1 --seq 6 --vote-status 1
```

Enter `yes` or `no` at each private prompt. For scripted synthetic votes, `--choice` can supply the input. Casting a ballot and approving a tally both use two signed requests, so each consumes the given sequence number and its successor. Before sending a tally partial, the member checks all five founder-certified ballot signatures and recomputes the aggregate.

For the live demo, show the five encrypted ballot acknowledgements, the pending status after two tally approvals, then the public totals after the third. The server log contains member IDs, counts and the aggregate result, with individual choices kept in ciphertext. See the [Milestone 3 run transcript](evidence/milestone-3/secure-voting.txt) and [matching server log](evidence/milestone-3/server.log).

The member CLI accepts a bit. The course protocol's signatures and subgroup checks authenticate the ciphertext, while a malicious member's choice would require a zero-knowledge proof that it encrypts 0 or 1. A7 is an optional comparison. The secure ballot-signature check is included.

## Attacks A1, A4 and A5, and the Wireshark captures

Every weakness is switched on with `--weak <name>` on the server and the members. Without it the programs are the secure version. `treasury/mallory.py` is the attacker. She listens on port 6000 and forwards to the server on 5050.

| Attack | One command, all four steps | What stops Mallory in the secure version |
| --- | --- | --- |
| A1 unsigned handshake | `./scripts/demo_a1.sh` | M1 checks the server's signature on `["hs-server", GROUP, M1, X, Y]` (`treasury/channel.py`, `server handshake signature invalid`) |
| A4 replayed login | `./scripts/demo_a4.sh` | The server includes fresh `N` in `H("login", M1, X_M, R, N)`; the recorded `(R,z)` no longer verifies |
| A5 cheating member | `./scripts/demo_a5.sh` | The server checks the Chaum–Pedersen proof of every `d_i` (`treasury/vault_service.py` → `opening.verify_decryption_share`) |

For a recording of at most 3 minutes, slow the steps down with `PAUSE=6 ./scripts/demo_a1.sh`. Each run saves the logs of its weak and secure halves in `evidence/A1_recording/` or `evidence/A5_recording/`. The A1 screen recording with Wireshark is `evidence/A1_recording/A1_wireshark_demo.mov` (43 s). The recorded videos `A1_demo.mp4` (51 s), `A5_demo.mp4` (86 s) and the bonus `evidence/A4_recording/A4_demo.mp4` (32 s) are in their folders. `evidence/A5_recording/A5_screen.mov` (75 s) and `evidence/A4_recording/A4_screen.mov` (53 s) are real screen recordings of the A5 and A4 runs with Wireshark open, with each run's logs in `screen_run_logs/` next to the video. All are next to the logs of the run they show; `evidence/EVIDENCE_INDEX.md` explains how they were made.

To run A1 by hand, use separate terminals with the same `TREASURY_RUNTIME`:

```sh
python -m treasury.server --weak unsigned-handshake
python -m treasury.mallory --attack A1 --weak unsigned-handshake            # add --tamper to change the amount
python -m treasury.member --name M1 --weak unsigned-handshake --port 6000 --register --login noninteractive --seq 1
# secure: restart the server and Mallory without --weak, run M1 without --weak -> M1 refuses the handshake
```

To run A5 by hand, use the Milestone 2 vault setup above. Start the server with `--weak no-proof` and give the approving members `--weak no-proof`. The cheater uses `--cheat`, which sends `d_i * g`, for example `python -m treasury.member --name M3 --weak no-proof --cheat --seq 3 --vault-approve 1`. In the secure version the same `--cheat` member is rejected with `proof FAILED`, and another member completes the opening. `--cheat` works for any member, for example "make M4 cheat".

To run A4, use `PAUSE=0 ./scripts/demo_a4.sh` for a fast rehearsal. M1 first logs in through the A1 proxy with `--weak no-nonce`; Mallory saves only M1's public certificate and the observed `(R,z)`. M1 then exits. Mallory opens a new connection and replays that proof while the server has both `--weak unsigned-handshake` and `--weak no-nonce`. The script restarts the server without `no-nonce` and repeats the login; the fresh nonce is now bound into the hash and the replay is rejected. To save `evidence/5_A4_replay/5_A4_replay.pcapng`, set `TSHARK` and `CAPTURE_IFACE` as shown below before running the script. The login is accepted, but Mallory does not have M1's signing key, so she cannot create a signed ledger request.

The remaining captures come from one script. Each goes into its own folder with the logs of every program from the same run. The filter is `tcp port 5050 or tcp port 6000`.

```sh
TSHARK=/Applications/Wireshark.app/Contents/MacOS/tshark CAPTURE_IFACE=lo0 ./scripts/capture_evidence.sh   # macOS
TSHARK=tshark CAPTURE_IFACE=lo ./scripts/capture_evidence.sh                                              # Linux
```

It writes `evidence/1_plain` (`--weak no-encryption`), `evidence/3_A1_mitm` and `evidence/6_replayed_frame` (`python -m treasury.mallory --attack replay`). A4's dedicated demo saves `evidence/5_A4_replay/`. `python scripts/check_evidence.py evidence/*_*/` confirms that every capture matches its logs. See [the evidence index](evidence/EVIDENCE_INDEX.md) for what each file shows.

## Code map

| Module | Role |
| --- | --- |
| `config.py`, `encoding.py` | Course group and exact canonical encodings |
| `identity.py`, `founder.py`, `certificates.py` | Per-role keys and founder-signed certificates |
| `network.py`, `framing.py`, `channel.py` | TCP frames, the signed handshake and authenticated encryption |
| `login.py`, `server.py`, `member.py` | Registration and both proof-of-knowledge login flows |
| `requests.py`, `state.py` | Signed request validation and SQLite state |
| `sharing.py`, `opening.py` | Shamir math, public commitments, proofs, and combination |
| `vault.py`, `vault_service.py`, `vault_client.py` | Founder setup, durable openings, member commands |
| `voting.py`, `vote_service.py`, `vote_client.py` | Ballot encryption, signed storage, and aggregate tally |
| `mallory.py` | A1 man-in-the-middle proxy, A4 login replay, and encrypted-frame replay |
| `tests/` | Secure-path, rejection and attack tests |
| `scripts/record_terminal.py` | Records a demo script's terminal output with timing and renders it to MP4 |

## Course submission status

- **Milestone 1:** Secure code, run logs and the four required captures are included: 1_plain, 2_secure, 3_A1_mitm and 6_replayed_frame. Optional A4 is implemented with a matching offline-login replay capture and accepted/rejected logs.
- **Milestone 2:** Secure vault and threshold demo evidence are included. A5 runs in weak and secure modes with saved logs and an 86-second recording.
- **Milestone 3:** Required secure voting and demo evidence are included. A7 is optional and not implemented.
- **Tests and design sheet:** All 33 automated tests pass (`evidence/tests.log`). The four-page design sheet is `docs/Treasury-Design.pdf` (source `docs/Treasury-Design.html`).
- **Project:** Team contributions, the TA invitation, live evaluation and course submission remain pending. The Overview lists 12 December 2026 as the deadline.
