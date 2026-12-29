# V38: Host observation boundary

This contract describes a future production connection for V38. The public
route stays closed until Host runtime, a signed client artifact, and native
acceptance are complete.

The Server opens one SQLite transaction with an immediate writer lock. Before
mutation, it compares the full Community authority projection with the stored
head and the last verified head of its Host runtime session. When the
projection changes, the Host durably records
`PREPARE(predecessor,nextSequence,operationId)`. The Server writes the
successor head and the mutation in the same SQLite transaction. After commit,
it sends `FINALIZE(predecessor,successor)`. Any ambiguity closes V38 while an
ordinary Community operation may still succeed. A Relay generation reset or
wipe invalidates the old Host scope and closes V38.

To issue a proof, the Server holds that same SQLite writer transaction until
the response handoff. It recomputes the projection, verifies the exact head,
and sends the Host an `observe` request containing
`{scope,runtimeId,nonce,head,requestDigest,proofNonce,issuedAtMs,expiresAtMs,mac}`.
The Host checks the MAC, fresh nonce and TTL, the pinned Server process, its
OPEN runtime, and the head against its independent CLEAN anchor. The Host
does not open a second SQLite writer, which would wait for the transaction
already held by the Server. Before responding, the Server rechecks the proof
deadline, transaction state, and revocation.

The threat model explicitly trusts the **Server binary and pinned process**;
it does not cover a malicious Server or OS administrator. The Host accepts a
projection calculation only from that process in its authenticated runtime
session. A Server-signed head copied from a cache or another SQLite
transaction is not a live proof. The Host anchor is outside the Server backup.
A rollback of every local state without an independent witness, and cloning
the whole host, remain limits of the v1 model.

`observeCommunityDisclosureHeld` establishes the Server-side check inside
one transaction. Tests reject a mismatched projection, invalid nonce or TTL,
and Host refusal. This helper is not connected to the public HTTP response.
Activation still requires the signed client artifact and freshness checks,
complete writer and restore audits, installed Server and Manager tests, power
loss tests, and an external pinned HTTPS scenario. Synthetic Host callbacks
and unit tests do not replace those checks.
