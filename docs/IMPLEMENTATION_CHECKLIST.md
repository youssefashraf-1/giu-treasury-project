# Implementation checklist

## First session — everyone
- [x] Set the same `GROUP` value in `treasury/config.py`.
- [x] Create and activate a virtual environment; install requirements.
- [x] Run the baseline server and member in two terminals.
- [x] Confirm `runtime/logs/server.log` and `runtime/logs/M1.log` are created.
- [x] Initialize a private GitHub repository and ensure every student commits their own work.

## Milestone 1 — secure channel and login
- [x] Founder and program P-256 key generation and private-key storage.
- [x] Founder-signed certificates; verify signature, group, expected name and expiry.
- [x] Signed ephemeral ECDH handshake; reject invalid/missing signatures.
- [x] HKDF-SHA256 directional keys and AES-256-GCM framing with monotonic counters.
- [x] Login-secret registration and interactive proof-of-knowledge login.
- [x] Signed requests with strictly increasing sequence numbers.
- [x] Mandatory A1: implement `--weak unsigned-handshake`; demonstrate the MITM proxy and secure rejection (`scripts/demo_a1.sh`).
- [x] Non-interactive login with a one-time challenge.
- [x] Optional bonus A4: replay a non-interactive login with `--weak no-nonce`; save the offline replay capture (`scripts/demo_a4.sh`).

## Milestone 2 — treasury key
- [x] General Shamir sharing for configurable `t` and `n`.
- [x] Signed public commitments and member-side share verification.
- [x] Encrypted vault file and erasure of founder's temporary secret values.
- [x] Decryption shares with equality-of-discrete-logs proofs.
- [x] Lagrange combination using any valid threshold-sized subset.
- [x] Mandatory A5: implement `--weak no-proof`; show invalid share damage and proof-based rejection (`scripts/demo_a5.sh`).
- [ ] Optional bonus A6: implement `--weak no-share-check`.

## Milestone 3 — private spending vote
- [x] Signed spending request and unique vote number.
- [x] Encrypted yes/no ballot and ballot signature.
- [x] Aggregate ciphertext without exposing individual votes.
- [x] Threshold decryption of the aggregate and recovery of total yes votes.
- [ ] Optional bonus A7: implement `--weak unsigned-ballots`.

## Evaluation and submission
- [x] Write test cases for normal behavior, invalid inputs and replay attempts.
- [x] Secure test expectations are in the tests and observed results are in evidence/tests.log.
- [x] Capture the Milestone 1 Wireshark traces listed in the handout (1_plain, 2_secure, 3_A1_mitm, 6_replayed_frame).
- [x] Keep matching logs with every capture (`scripts/check_evidence.py`).
- [x] A4 replay capture shows acceptance with `no-nonce` and rejection when nonce binding is restored.
- [x] README contains secure run commands. The project design sheet is four pages.
- [x] Complete the attack and later milestone run instructions.
- [x] Screen-record each required attack; keep each recording at or below three minutes (A1 43 s, A5 75 s, bonus A4 53 s), with Wireshark open.
