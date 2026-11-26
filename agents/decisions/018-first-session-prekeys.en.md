# 018 · One-time prekeys for a first DM session

[Русский](018-first-session-prekeys.ru.md) · [Implementation ledger](../../architecture/friends-dm-implementation.en.md)

Owner decision DEC-07 was accepted on 26 November 2026 for В56, В60–В61, В82 and В148. A new device-pair session requires a verified ordinary one-time EC and post-quantum prekey pair when qualifying libsignal. Authentication binds the pair and its classification to the recipient device and an authorized relay route. When the client cannot obtain an eligible pair, the initial message stays in the protected outbox. Display the waiting state and retry as other authorized routes or fresh keys become available.

Do not silently negotiate a last-resort key or start with missing ordinary key material. A relay may hide key availability or supply a replay. Waiting preserves the initial key agreement policy while allowing delays when all eligible pools are empty. Established sessions use their own ratchet and continue subject to the existing identity, device and authorization checks.

Separate relay pools and authenticated assignment remain an application contract. The receiver must serialize ordinary prekey consumption with inbox and session writes. Isolated tests established single successful consumption with distinct senders and a committed transactional store. They do not establish globally unique issuance by an untrusted relay, actual network availability or proof of an unknown newer directory. The production library and encrypted store remain separate qualifications.
