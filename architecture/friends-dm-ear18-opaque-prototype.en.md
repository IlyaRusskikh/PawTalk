# EAR-18 opaque first-contact prototype boundary

This is an isolated Go policy prototype, not an active PawTalk transport. `EnsureSchema` does not install its v2 tables, and no HTTP handler, capability issuer, Client sender, recipient reader, or Signal handler calls it. Existing first-contact clients continue to use their unchanged v1 code and inbox.

## Proposed integration contract

- A trusted issuer would verify the exact sender and recipient profile, device, grant, current roster, generation, and operator authority, then commit a narrow random 32-byte repeatable bearer digest to the host-protected writer. It must deliver the bearer only to the exact sender device. The recipient grant and original one-use invitation code are never sent to that sender.
- Both an original request and a withdrawal would submit the same versioned outer envelope: exact sender/recipient pair, opaque event ID, bearer, expiry, and bounded Signal ciphertext. The Relay never receives an operation-kind field. Ciphertext length remains visible and could distinguish the operations; a common padded size or reviewed bucket policy, equal observable metadata, and equal transport treatment must be qualified on the Client before kind privacy can be claimed.
- The protected writer reserves an immutable ciphertext digest, size, expiry, and exact pair under the current generation. A duplicate with identical bytes is idempotent. Changed bytes, pair, grant, generation, or bearer are rejected. The broker key is domain separated from v1; ambiguous PubAck is resolved by exact broker readback. A reservation remains charged when publication outcome is unknown.
- The sender must retain the exact ciphertext bytes for retry. The recipient must use a qualified Signal receive path that handles out-of-order request and withdrawal events, commit a durable pre-request tombstone, and issue a signed terminal proof to the sender and authorized sibling devices. Neither receipt nor terminal state is implemented here.
- A future server integration must hold the host authority and exact roster/admission fence across admission and broker publication, map failures to one indistinguishable outer response, enforce authenticated device identity over pinned TLS, and add version negotiation plus a separate v2 inbox/fetch/ack contract. The prototype rechecks grants after broker IO, but a concurrent revoke can leave broker bytes without a committed publication sequence. Its test proves the journal stays closed; cleanup/fencing remains an activation gate. No v2 event is exposed through the v1 fetch path.

## Stop conditions before activation

1. The current one-use invitation code and immutable v1 request slot cannot be reused for a withdrawal. The repeatable credential issuer, operator policy, 7/30-day lifetime and revocation behavior require architectural review. The prototype bounds its capability to active grant lifetime; it cannot claim a 30-day route when the grant expires earlier.
2. No recipient read/ack, Signal out-of-order receive, sibling terminal proof, two-profile consent, or mixed-version negotiation exists for this lane. No remote cancellation may be shown as successful.
3. There is no approved v2 schema migration, host recovery anchor integration, safe retained-event garbage collection, or durable broker cleanup. Prototype quota exhaustion fails closed.
4. No live two-Electron-profile or Go HTTPS test has been run for v2. Unit tests cover the isolated policy and broker simulation only; legacy-path isolation is checked at the policy inbox boundary.

The protocol must not be activated by adding a listener alone. The stock Client remains on v1 until the complete issuer, recipient, downgrade, privacy, and recovery gates pass.
