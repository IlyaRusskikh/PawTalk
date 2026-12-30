# DM-03: original event freshness before a transfer offer

Status: a guard for the disabled stock poll and checklist transfer. This does not authorize enabling `enableOwnInteractiveAuthor` in an installed Client.

A transfer offer reveals the original event ID to another own device. Before the first encrypted send and each retry, the sender now requests current lifecycle evidence and verifies it in the SQLCipher transaction. The same held fence is checked before staging commits and before network handoff. When evidence is lost, the saved packet remains in the protected queue without transmission; its bytes are not replaced.

Verification: targeted Node tests and the isolated Electron/Signal/SQLCipher `--temporary-room` fixture passed. The latter checked that the saved offer is not sent after loss of the author fence and the previously staged offer reaches the local mailbox after recovery. The matching new `--temporary-relay-https` assertion **has not yet run** on this change. The real pinned Go Relay scenario substitutes the positive lifecycle response in its test; the installed Client, adversarial Relay and ordinary production activation are not qualified. The changed Go/Electron fixture, a real end-to-end lifecycle proof on two devices and installed acceptance are required before enabling the gate.
