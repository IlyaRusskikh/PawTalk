# F7: new-generation baseline after reset

Status: proposed contract; it **does not enable production reset or Relay startup**. Server and Manager must agree on it and pass native verification. The current code retains `minimumProtocol=7` on `CommitReset` and keeps the new generation closed because earlier F4–F7 markers refer to the old generation.

## Transition

1. The operator uses the existing protected `StageReset → AuthorizeReset → CommitReset` flow. The Host journal records the exact old head, new random `relayId` and `generation`, revision-1 head, and operation ID. The minimum protocol remains 7. Relay stays closed throughout; Community may start only under a compatible Server.
2. Old migration markers, capacity approval, broker checkpoint, queue, grants, credentials, and issuer key ID remain historical. No record with an old `relayId` or `generation` authorizes the new generation or is copied into it.
3. A new Host-MAC `generation-baseline-v7` binds the version/domain, project, new relay/generation, reset operation and old head for lineage, new committed head, exact compatible Server image SHA-256, new issuer key ID, digest of the new generation's signed capacity/deny policy, digest of the empty physical v1/v2 configuration, and nonce. It is written only after verifying the new SQL head/schema5, empty new broker streams, and signed policy. A durable Host write precedes startup authorization.
4. Startup matches the baseline against the Host journal, SQL, new policy, and read-only physical broker verification. The live Host issuer also requires this baseline, CLEAN7, pinned Server/runtime, and fresh broker status. Missing or ambiguous evidence keeps Relay quarantined.
5. Exact retry of the same reset operation verifies and returns the same record; a different reset cannot overwrite the baseline. A crash before baseline keeps Relay closed. Old ciphertext and grants never migrate automatically; users reauthorize.

The current F7 broker migration marker proves F6→F7 **within one generation**. It is not a baseline after `CommitReset`. Implementation requires a shared Server reset projection, separate MAC domain, agreed exact fields and order, crash/retry tests, and Windows SCM/Compose native gates. Until then no new baseline is issued and production reset after F7 remains disabled.
