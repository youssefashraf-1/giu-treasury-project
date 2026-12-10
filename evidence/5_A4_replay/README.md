# A4 replay evidence

`5_A4_replay.pcapng` captures Mallory's direct connection to the server while
M1's program is offline. The weak replay is accepted; a second replay after
restoring nonce binding is rejected. `server.log` and `mallory.log` contain both
outcomes. The attack logs in M1 but sends no signed request, so it adds no ledger
entry.

The login proof is encrypted on the wire. Mallory's recording step in `mallory.log`
shows the `(R,z)` values she observed and saved from M1's earlier non-interactive
login through the A1 proxy.
