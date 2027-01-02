# F7: historical decision holders and current routes

Status: follow-on contract; production F7 is disabled. A signed list of historical holders is **not** delivery authorization.

## Complete audience proof

The Client retains the original signed genesis and every confirmed transfer. A signed Host schema-3 observation pins the current epoch and head. The Client checks the continuous chain to that head; the Server independently checks the signatures against immutable Host-projected lineage and retained signed rosters. A missing edge, unconfirmed genesis, different head, epoch, or device key denies the operation. There are at most 17 epochs; the unique `deviceId` and signed keys are sorted. F6 history before lineage installation requires a separate Host-reviewed import of the original signed evidence. Missing history cannot be inferred.

## Locator versus permission

On each confirmed transfer, the Client may retain in SQLCipher the exact `(requestId, deviceId)` pair, verified device key, Signal identity from the signed one-time prekey proof, Relay identity/generation, and original proof digest. The ledger is bounded to 17 devices. This is a historical contact locator, not a bearer, grant, active Signal session, or proof of current membership. Signal identity changes require fresh explicit verification; old prekeys and packets are not reused.

Before each send and retry, a separate short-lived F7 capability is needed **for the exact historical device**: current Host CLEAN, original submit device and its grant, active recipient grant, current signed roster containing the same device key, verified current Signal identity/route, Relay generation, and original request lifetime. An unavailable or revoked holder receives no capability; the event remains pending and delivery unconfirmed. Retries reuse persisted ciphertext only within the still-valid transport context.

F7 reuses the existing durable opaque capability and queue ledger. Host signs an exact-audience budget: 1–17 devices, `MaxCapabilitiesPerRequest = 3 + 2 × audienceCount` (at most 37), 16–64 events per capability, 3,072–65,536 bytes per envelope, at most 1 GiB reserved, and at most 15 minutes per capability. Server also checks that previously approved Host capacity covers this budget and applies a copy of the limits only to that F7 issue. The legacy `MaxCapabilitiesPerRequest=3` limit remains unchanged. Expired and revoked capabilities keep their slots until protected cleanup. One shared bearer for every holder is forbidden. `deadline` and `withdraw` stay inside E2EE; observable fields, quotas, responses, and polling must be equivalent.

Issuance itself advances the protected authority head. The signed lease's `head` therefore pins the state **before issuance** and cannot be treated as current afterward. On every send and retry, Server separately checks the fresh Host head, grant, roster, and route. Client checks the exact decision head/epoch and does not infer a current authority head from the issued lease.

F7 capabilities use a separate stopped policy schema 5 → 6 and recovery protocol 7 → 8 transition with Host PREPARED/FINALIZE. A strict marker table retains the exact signed lease and original genesis by bearer digest and is part of the Host authority projection. An older protocol-7 Server rejects the new schema. Generic opaque submit rejects an F7-marked bearer; the dedicated F7 send path must recheck the current decision and route. This table does not activate F7 by itself.

## Terminal status

A Relay ACK, queued ciphertext, or one device response does not complete cancellation for all. Terminal status needs a Host-frozen audience for the event and verified signed terminal receipts from every device in that audience. The Client must check exact receipt digests against signed Host completion state; the internal Server↔Host MAC cannot be presented as a Client signature. Until that artifact and native full HTTPS/Signal transcript are verified, the status remains “Delivery unconfirmed.”

Current code derives the complete signed F7 genesis/lineage audience, provides the next holder's prekey/control route, and contains internal exact per-holder issue and send paths. Host, session, grant, roster, Signal, complete chain, and budget are rechecked before recording and sending; generic submit rejects an F7 marker. Schema 6 and protocol 8 have guarded plan/commit/verify workers, but Host floor 8, qualified stock capacity policy, public HTTP routes, all-holder receive, and the Client-verifiable signed final artifact are not yet wired. The internal paths remain unreachable in stock launch. The F7 flag remains off.
