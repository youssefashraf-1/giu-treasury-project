# Secure M1 and M2 demo

The founder and server ran locally with the project group configured. Both members completed both login flows and each submitted two signed requests. The ledger lists the four accepted requests.

| Member | Sequence | Login mode | Accepted amount |
| --- | --- | --- | --- |
| M1 | 1 | Interactive | 50 |
| M2 | 1 | Non-interactive | 35 |
| M1 | 2 | Non-interactive | 12 |
| M2 | 2 | Interactive | 20 |

`founder.log`, `server.log`, and `M1.log` through `M5.log` came from this run. M3–M5 generated their signing keys during setup. The capture in the sibling `2_secure` folder has its own logs from a separate one-member run.
