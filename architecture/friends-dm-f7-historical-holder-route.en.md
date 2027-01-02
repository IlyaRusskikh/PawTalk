# F7: historical decision holders and current routes

Status: follow-on contract; production F7 is disabled. A signed list of historical holders is **not** delivery authorization.

## Complete audience proof

The Client retains the original signed genesis and every confirmed transfer. A signed Host schema-3 observation pins the current epoch and head. The Client checks the continuous chain to that head; the Server independently checks the signatures against immutable Host-projected lineage and retained signed rosters. A missing edge, unconfirmed genesis, different head, epoch, or device key denies the operation. There are at most 17 epochs; the unique `deviceId` and signed keys are sorted. F6 history before lineage installation requires a separate Host-reviewed import of the original signed evidence. Missing history cannot be inferred.

## Locator versus permission

On each confirmed transfer, the Client may retain in SQLCipher the exact `(requestId, deviceId)` pair, verified device key, Signal identity from the signed one-time prekey proof, Relay identity/generation, and original proof digest. The ledger is bounded to 17 devices. This is a historical contact locator, not a bearer, grant, active Signal session, or proof of current membership. Signal identity changes require fresh explicit verification; old prekeys and packets are not reused.

Before each send and retry, a separate short-lived F7 capability is needed **for the exact historical device**: current Host CLEAN, original submit device and its grant, active recipient grant, current signed roster containing the same device key, verified current Signal identity/route, Relay generation, and original request lifetime. An unavailable or revoked holder receives no capability; the event remains pending and delivery unconfirmed. Retries reuse persisted ciphertext only within the still-valid transport context.

A separate F7 capability table and Host-approved limits are required: exact device count (up to 17), bytes, rate, and TTL. The legacy `MaxCapabilitiesPerRequest=3` limit must not be changed: it cannot cover the full history and has a different scope. One shared bearer for every holder is forbidden. `deadline` and `withdraw` stay inside E2EE; observable fields, quotas, responses, and polling must be equivalent.

## Terminal status

A Relay ACK, queued ciphertext, or one device response does not complete cancellation for all. Terminal status needs a Host-frozen audience for the event and verified signed terminal receipts from every device in that audience. The Client must check exact receipt digests against signed Host completion state; the internal Server↔Host MAC cannot be presented as a Client signature. Until that artifact and native full HTTPS/Signal transcript are verified, the status remains “Delivery unconfirmed.”

Current code derives the complete signed list for F7 genesis/lineage and provides the next holder's prekey/control route during transfer. It does not yet provide current per-holder capabilities or a Client-verifiable signed final artifact. The F7 flag remains off.
