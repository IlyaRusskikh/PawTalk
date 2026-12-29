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

A durable SQLite marker is advanced by triggers on the projection tables.
Its serial is bound into the SQLite head. At the start of a guarded writer,
the Server compares marker and head, so a skipped direct writer is detected
even if the next write restores the previous row bytes. The full digest is
recomputed after a transaction only when the marker advanced. If the marker
advanced but the digest did not change, only the SQLite head marker is updated;
no new Host transition is needed. Missing or altered trigger SQL definitions,
an old head format, or a
marker mismatch close V38. Activation and recovery still compare the full
digest with the independent Host head. Matching local marker values alone do
not prove backup freshness.

To issue a proof, the Server holds that same SQLite writer transaction until
the response handoff. It recomputes the projection, verifies the exact head,
and sends the Host an `observe` request containing
`{scope,runtimeId,nonce,head,requestDigest,proofNonce,issuedAtMs,expiresAtMs,mac}`.
The Host checks the MAC, fresh nonce and TTL, the pinned Server process, its
OPEN runtime, and the head against its independent CLEAN anchor. The Host
does not open a second SQLite writer, which would wait for the transaction
already held by the Server. Before responding, the Server rechecks the proof
deadline, transaction state, and revocation.

The Host signs the client artifact with Ed25519 using existing platform
capabilities. Its frame uses a four-byte big-endian length before every UTF-8
field: domain `pawtalk-community-disclosure-client-attestation-v1`, five scope
fields, three head fields (decimal sequence), `requestDigest`, `proofNonce`,
decimal `expiresAtMs`, and `issuerKeyId`, which is lowercase SHA-256 of the
32-byte public key. The 64-byte signature is unpadded base64url. The Server
and Client verify it against an **independently pinned** Host public key. A
key supplied in the same response does not authorize itself. Linux Manager
now has a read-only verifier call in the exact pinned container, explicit
create-only protected issuer provisioning, and a signer that requires that
key. Stock provisioning invocation, Server runtime and the Client pin are
still absent, so HTTP proof remains closed.

The Host signature is the linearization point for proof issuance. The client
artifact lives for at most five seconds; the Server checks it again before
HTTP handoff. If the Host closes immediately after signing, an already signed
proof can remain valid until that deadline. Instant global revocation during
a network partition is not claimed.

The threat model explicitly trusts the **Server binary and pinned process**;
it does not cover a malicious Server or OS administrator. The Host accepts a
projection calculation only through a read-only worker in that pinned
container and image while the Server process stays live in its authenticated
runtime session. A Server-signed head copied from a cache or another SQLite
transaction is not a live proof. The Host anchor is outside the Server backup.
A rollback of every local state without an independent witness, and cloning
the whole host, remain limits of the v1 model.

`observeCommunityDisclosureHeld` establishes the Server-side check inside
one transaction. Tests reject a mismatched projection, invalid nonce or TTL,
and Host refusal. A separate Server CLI recomputes the full projection in a
read-only SQLite snapshot and rejects a different head, scope, marker or trigger
definition. Linux Manager calls it only through the pinned process, image and
volume. Container identity, image, mount and process liveness are checked
again after the worker replies. A separate bounded Server client now verifies
the Host replies to begin/prepare/finalize/end. A guarded runtime helper holds
the SQLite writer lock from projection check through Host begin and guard
registration, then closes the Host under the same writer fence. The explicit
Linux genesis path first durably arms a Host intent; the main Server writer
registers its guard before committing the new head, and Host `activate`
independently verifies that committed projection while binding the exact
runtime. A crash or uncertain reply stays closed. This path is not connected
to the stock launcher yet. The Server still does not open a stock Host session or
populate the HTTP proof providers.
Activation still requires the signed client artifact and freshness checks,
complete writer and restore audits, installed Server and Manager tests, power
loss tests, and an external pinned HTTPS scenario. Synthetic Host callbacks
and unit tests do not replace those checks.

On a local Windows Go/SQLite fixture with 10,000 grants and 1,000 rosters,
10 full projections took 436.3 ms (43.6 ms each). With the marker, 100 guarded
transactions without authority changes took 31.8 ms (0.32 ms each). These are
warm-cache measurements. With exact SQL-definition checks for every trigger,
100 such transactions took 37.2 ms (0.37 ms each). The measurements exclude
Host IPC, network load, and power loss; they
are not a production performance guarantee.
