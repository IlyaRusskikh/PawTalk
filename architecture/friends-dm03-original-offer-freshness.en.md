# DM-03: original event freshness before a transfer offer

Status: a guard for the disabled stock poll and checklist transfer. This does not authorize enabling `enableOwnInteractiveAuthor` in an installed Client.

A transfer offer reveals the original event ID to another own device. Before the first encrypted send and each retry, the sender now requests current lifecycle evidence and verifies it in the SQLCipher transaction. The same held fence is checked before staging commits and before network handoff. When evidence is lost, the saved packet remains in the protected queue without transmission; its bytes are not replaced.

Verification: targeted Node tests and the isolated Electron/Signal/SQLCipher `--temporary-room` fixture passed. The latter checked that the saved offer is not sent after loss of the author fence and the previously staged offer reaches the local mailbox after recovery.

On Windows x64, `TestTemporaryOwnDeviceSyncNativeElectronHTTPS` (116.22 s) and `TestTemporaryOwnDeviceInteractiveBatchesNativeElectronHTTPS` (113.21 s) passed from a cross-built Go 1.27.4 test binary. They used Electron 45.2.1, libsignal, native SQLCipher, two independent protected profiles, and a real pinned HTTPS Go Relay. The first case transferred one original event; the second transferred nine original events across two distinct consents and a SQLCipher restart without loss or duplicate application.

The fixture no longer returns an unconditional positive lifecycle fence. It records a signed peer roster and origin, starts a real `createLifecycleFreshness` challenge, persists a signed answer in SQLCipher, and checks denial before the answer, for a different episode, and after restart. The test itself signs that answer with its fixture peer key, however. A separate peer Client has not received the challenge over stock Signal/HTTPS or returned the answer. Installed Client, adversarial Relay, and ordinary production activation also remain unqualified. `enableOwnInteractiveAuthor` stays disabled until that end-to-end qualification.
