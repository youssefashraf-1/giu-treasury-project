# Treasury Project · Milestones 1 and 2

Secure channel, proof-of-knowledge login, signed requests, and a threshold-encrypted vault. This project extends the official Treasury Student Starter Project.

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

See the [design sheet](docs/Treasury-Design.pdf) and [observed demo results](evidence/milestone-2/secure-vault.txt). The secure tests cover a missing proof, duplicate approvals, rejection of retrieval by a non-requester, signed complaints, and recovery with another valid member.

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
| `tests/` | Secure-path and rejection tests |

## Course submission status

The secure Milestone 1 code, demo logs, secure capture and [Milestone 1 design sheet](docs/Milestone-1-Design.pdf) are included. The mandatory A1 live attack, attack recording, and captures `1_plain`, `3_A1_mitm`, and `6_replayed_frame` remain outstanding. This private repository contains the verified secure implementation. Team contributions, the TA invitation and course submission remain pending. The secure Milestone 2 vault and demo evidence are included. The mandatory live A5 comparison and its recording remain outstanding. Milestone 3 and bonus attacks are pending. The Overview lists 12 December 2026 as the project deadline.
