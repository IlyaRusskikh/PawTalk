# F7: opaque pre-accept event evidence

Status: disabled qualification contract. This format neither enables remote cancellation nor permits ordinary DMs.

`evidence_json` is canonical compact UTF-8 JSON, at most 32,768 bytes, ordered `version,requesterCommitment,decisionChain,holders` with `version=1`. Host wire carries no event kind, text, or original E2EE proof. The commitment fields are `version,scopeDigest,eventDigest,audienceDigest,decisionHeadDigest,requesterDeviceId,issuedAtMs,expiresAtMs,signature` in that order. The first eight fields are Ed25519-signed with the key from the previously verified original request, never a self-declared key. The length-prefixed UTF-8 signature frame is:

```
"pawtalk-friends-preaccept-event-fence-requester-v1",
"1", scopeDigest, eventDigest, audienceDigest, decisionHeadDigest,
requesterDeviceId, decimal(issuedAtMs), decimal(expiresAtMs)
```

The current `opaqueFenceScopeDigest` binds exact Relay/generation, profiles/devices, original request ID/digest, decision epoch/head, event and audience digests. Clients derive `eventDigest` from the signed E2EE event; Host verifies commitments and receipts without knowing event semantics. Times are positive safe integers with `issuedAtMs < expiresAtMs`.

`decisionChain` retains original signed `{version,scope,genesis,transfers,pending,closure}` proofs. Go verifies genesis, every handoff and requester ACK, exact predecessors, and the current Host head. Historical F6 origin is typed; new edges after CLEAN7 require their separate v7 frame. An F6 signature cannot be interpreted as v7. There are at most 16 handoffs, epochs 1–17; this differs from the 17-device audience bound. Epoch 18 fails closed unless a reviewed migration changes the contract.

`holders` is an ascending `deviceId` array of 1–17 `{deviceId,deviceKey,receipt}` entries. A receipt is null or a signed opaque v1 receipt. Device ID is SHA-256 of the decoded Ed25519 public key. Go compares the complete historical device/key set against protected roster/grant evidence; JSON and its hash are not authority. `audienceDigest` covers exactly that set. Every receipt uses its holder key and exact `scopeDigest`; event/receipt IDs are unique, and receipt lifetime lies within the commitment.

`receiptsRoot = SHA256("pawtalk-friends-preaccept-event-fence-partial-receipts-v1\0" || JSON.stringify(non-null receipts in holder order))`. An empty set is allowed in `PENDING`. Host CAS binds the old root, phase, and decision head and permits only adding missing verified receipts. `COMPLETE` requires all historical holders. `CLOSED` is a separate monotonic tombstone, not proof of delivery. Exact replay is idempotent; replacing a receipt or returning to `PENDING` is forbidden. Handoff retains the original event/audience/head commitments and receipts with a verified predecessor; a new holder cannot replace the old audience. If that cannot be proven, Host closes the fence.

After expiry, `PENDING/COMPLETE` reject new operations. `CLOSED` remains historically verifiable after expiry, including signatures, original chain, and exact holders; it accepts only exact replay and never renews authority. Protected Host CAS must enforce this as well as the Client codec.

Node↔Go vector: requester seed `0x11` × 32, public key `0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc`; `scopeDigest=2df83cec9a3d84655a42e16e0a680e8f1d032084916c54638c7e0bb049b34323`; frame SHA-256 `01ca1f10d374c2a391c411e1a58745b54042673f9d82059938205dc16b0ac86a`; signature `ROu5DaWq4S24VUDw8KItSoYQ6PoNyXn5KXD7YiIjXKL8nkXRPJm8UrnicDhXQGoYcBLLDbULefmEhDIv-v2PCA`; empty `receiptsRoot=829ec6561a66699a9de963798973e143f8431afb42df5c98f631bf941f4c5a3b`. Client/Go tests cover the full vector and changed-audience refusal.

Production Go parser, read-only Host worker, independent issuer, guarded CAS, historical audience reconciliation, real Signal/HTTPS transcript for both events, and installed Client acceptance remain gates. The route stays OFF.
