# DM-10: isolated pre-accept qualification

Base `ca0642c1`. **Remote withdrawal is mandatory but cannot be enabled under the current protocol.** This changes no production Client/Relay transport, v1 mailbox, or UI. `apps/client/windows/tests/friends-dm10-preaccept-qualification.test.mjs` models public rules, the full visible episode, and necessary authorization/delivery invariants. Its random ciphertext is not Signal or a network test.

**Integration decision after qualification:** the owner delegated the choice of direction; a genuine user action to shorten a pending request's expiry was selected. The sender can choose an earlier deadline visible to the recipient before a decision; name, avatar and card contents stay unchanged. Revision neither extends the request nor creates a new invitation, and is never sent automatically as cover traffic. Revision and withdrawal must share public admission conditions, endpoint, credential, rate limits, packet shape and responses. Server-visible TTL must not disclose the shortened deadline. This authorizes design and implementation, **not a privacy pass or activation of remote withdrawal**. The full transcript still needs checking, including device reactions, errors, episode closure and near-expiry cases.

## Genuine events before acceptance

| Event | Utility | Same sender to same recipient device after the original request? |
| --- | --- | --- |
| Signed original request | Creates the pending request | No. Current `submitDeviceFriend` occupies an immutable slot; exact retry retains ID and bytes. |
| Withdrawal | Cancels a pending request | Yes, but currently the only new sender event in this position. Production route is disabled. |
| Acceptance/decline | Recipient decision | No: reverse direction and separate resolution queue. |
| Retry, other device, prekey, roster | Reliability, fanout, keys | Retry is not a new kind; others change address, initiator, endpoint, or have an observable trigger. |
| **Shorten the pending request's expiry** | Lets the recipient decide against the current deadline | Potentially yes, but no such action, signature, or state transition exists in the product. This is a proposed feature, not existing capability. |

Ordinary text, files, typing, presence, profile, and DM control events require established pair consent. Allowing them pre-accept would expand permission. Cosmetic updates or repeated identical packets are not useful alternative kinds.

## Full Relay-visible transcript

For each addressed device the Relay sees credential issuance, identities and grant/roster authority, admission scope, TLS session, operation, event ID, ciphertext size and wire type, expiry, broker key/sequence/queue, responses, list/fetch and transport acknowledgements. Current v1 exposes `submitDeviceFriend`, a one-use friend code and a separate `submitFriendResolution` route. The isolated v2 Go ledger hides `kind`, but a separate endpoint/credential does not hide the public rule that the second new sender event can only be withdrawal.

| Step | Request then withdrawal | Request then proposed expiry revision |
| --- | --- | --- |
| 0 | Same narrow A→B/device episode credential, scope, expiry | Same issuance distribution |
| 1 | Request `submit`, opaque ID, common size/Signal class; ACK and queue=1 | Same |
| 2 | New opaque ID on same credential, common size/class/TTL; ACK and queue=2 | Same |
| 3 | Device list, fetch 1/2, ACK 1/2; separate identical episode per other addressed device | Same |
| **Current public rules** | Second ID certainly means withdrawal | Invalid transition; equal packet shape cannot cure this |
| **After a genuine revision feature** | Second ID can mean withdrawal or voluntary expiry revision | Second ID can mean revision or withdrawal; kind stays in E2EE |

The last row is conditional. Revision must be independently available without a publicly observable trigger and have identical authority, lifetime, errors, receipt, ordering and packet-size distributions. Actual libsignal wire types, multi-device effects, retries, blocks and accepted-state transitions need comparison. The synthetic test only compares whole-episode structure; it does not establish cryptographic or installed Relay equality. Probabilistic timing/volume analysis is outside the strict deterministic criterion. No cover traffic is proposed.

The structural comparison stops at transport ACK. In the current Client, acceptance later uses visible `submitFriendResolution`; there is no corresponding same-shaped irreversible no-accept application response after withdrawal. The regression test exhibits this unequal ordinary continuation for a sole recipient device. Acceptance races may produce other traces, so this is a failed equality proof rather than a claim that every trace identifies the kind. A live route must define the paired response and continued polling before its transcript can pass.

## Exact later integration contract, after DM-01

1. Implement the approved user action that monotonically shortens expiry and changes recipient display and decision. Bind original request ID/digest, revision, new expiry and recipient. Do not extend expiry or mint a new invitation. Public rules must allow revision in exactly the state where withdrawal is allowed, without a visible prerequisite. Even with this decision, the privacy gate stays closed until end-to-end verification.
2. Issue a repeatable random capability only to the exact sender and each addressed device, bound to episode/roster/generation, current grants and verified contact policy. Check Host projection, revocation, both parties' blocks, quota and deadlines before reservation, after writer waits and before delivery. Revocation stops new events but cannot retract delivered bytes. This is never general DM permission.
3. Use one endpoint and envelope for request/revision/withdraw, no public kind or ordinal, and indistinguishable errors/receipts. Use independent random event IDs. Exact retry retains ciphertext, ID, TTL and address; changed bytes conflict. Qualify equal padding/buckets and Signal class on real libsignal. No compulsory second packet.
4. Validate E2EE kind, signature and state in the recipient's protected transaction. Only original request, bounded revision and withdrawal are admissible. Reject text, attachments, typing, presence and controls lacking pair consent. Unknown, expired, substituted and replayed events create no visible request. Withdrawal-before-request staging survives restart; acceptance dominates withdrawal. Replay horizon and garbage collection remain unproven.
5. Bind the roster version and every device that could accept. Offline ciphertext remains available per device until transport/expiry; transport ACK does not mean application. Only verified signed `accepted` or irreversible `no-accept` from **every** such device settles the sender: accepted dominates, unresolved means unknown, all no-accept means withdrawn. Sender siblings close consistently without erasing accepted friendship.
6. After DM-01, wire the issuer, Host authority projection/restore, opt-in narrow pre-accept scope on the common E2EE mailbox, protected receiver and signed terminal aggregator. Negotiate versions and reject unsupported Client/Relay. Require live pinned-HTTPS, two-profile, multi-device offline/restart, accept/withdraw race, block, rollback/restore and mixed-version tests before UI activation.

## Cost and open decisions

| Option | Cost | Current outcome |
| --- | --- | --- |
| Narrow common E2EE mailbox scope plus genuine revision | High: new product semantics/signatures, Host/Client/Relay authorization, migration, fanout, padding, terminal proofs, integration | Plausible path; privacy unproven |
| Dedicated episode lane plus same revision | Higher: independent queue, HTTP, recovery and maintenance in addition to the same proofs | Does not itself fix semantic inference |
| Local cancellation before packet preparation | Already available | Fails mandatory remote withdrawal |

Open questions: races with already delivered, expired or accepted requests; equal admissibility of revision and withdrawal near expiry and quota limits; proof of the historic device set and irreversible no-accept; actual equal Signal frame distribution; Host authority migration and bounded tombstone retention. Do not activate the old withdraw-only path.
