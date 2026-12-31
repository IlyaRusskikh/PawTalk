# DM-10: native two-holder qualification

`TestFriendRequestCommitmentNativeAllHolderOutcomesPinnedHostV6HTTPS` uses three
independent SQLCipher profiles, stock libsignal, a pinned HTTPS Go Relay and a
Host F6 decision head with signed transfer and requester ACK. The original
recipient and successor retain the same signed original request without copying
Signal state. Both addressed ciphertexts are queued before either recipient
polls. After sender restart, exact persisted bytes are retried; each recipient
returns its own signed E2EE application receipt.

Omitting either historical holder rejects staging before encryption. The first
receipt leaves `unconfirmed`; the second yields `addressed-closed-unverified`
or `addressed-shortened-unverified`. Neither is a global terminal decision.

The test compares the full HTTP sequence from fresh authentication through
final polls and session release for `shorten` and `withdraw`: operation,
request/response sizes, response schema and status, scope, credential class
and length, bearer length, TTL, Signal type and ciphertext size. The semantic
kind is absent from public JSON. Random IDs and credentials are normalized by
length for comparison.

Open gates:

- The Client Host attestation is signed by a fixture key, not an installed
  Manager.
- The successor fixture creates a verified pending pair manually; stock import
  must check the pending episode, block and tombstone in one protected write.
- No Host-verified finality establishes that the historical holder set cannot
  change before terminal outcome. Later handoff/acceptance, polling through
  original expiry and installed Client restart remain unqualified.
- F6 signed frames remain denied on protocol 7 pending an exact F7 Host and
  Client contract. Production remote withdrawal remains disabled.
