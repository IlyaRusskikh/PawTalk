# EAR-15 automatic route gate

Status on this source tree: **blocked before production activation**. The owner accepted a local, opt-in, preferred-primary policy for new one-pair text only. Existing manual Relay selection and explicit standby text send remain available. No automatic route change was added.

The ordinary send path receives a profile pair, not a certified device pair (`friends-history-service.cjs`, `sendConversation`). With complete-roster mode, `friends-native-direct-outbox.cjs` saves a pending text intent before `strictStage`; `withTextRecipients` then checks every device in the current signed roster and prepares its packet set in one protected transaction. Its recipient count can exceed one. The explicit standby provider checks one exact B pair (`friends-relay-standby-text.cjs`, `listSendTarget` and `stage`), including its own consent and capability, but does not attest that this pair equals the complete ordinary audience. A fallback that substitutes B at the UI or history-service level could omit another required recipient.

The manual Relay diagnostic compares B with **one probed primary device**. Its `pairMatch: same-device` is advisory, not a complete-audience proof. The regression test supplies a two-device primary roster and an authorized standby for only the probed device; the diagnostic still reports `same-device`. Reachability probing is currently initiated only by the explicit manual diagnostic action. Neither this snapshot nor elapsed time supplies the fresh, operation-specific primary failure and recovery observations needed for automatic failover and return hysteresis.

Before enabling auto route selection, a protected API must, for one logical text intent under a single serialization fence:

1. Establish that no pending intent, outgoing packet, or ambiguous commit exists for that intent, including after a lost response.
2. Resolve and verify the full signed ordinary recipient roster and all required own-device obligations. Allow B only if the *entire* authorized audience is exactly the one B pair; never shrink the audience to make B eligible.
3. Classify a fresh primary failure as technical **before** any pending intent or ratchet write. Keep denials, revoked consent, pin or generation mismatch, and unknown outcomes outside the failover trigger.
4. Verify B's exact identity, generation, pin, current bilateral consent, signed text capability, and admission for the same operation. Recheck all authority in the staging transaction and at network handoff.
5. Commit an immutable prepared-route binding with the packet and cryptographic state. Serialize competing prepares of the same logical intent so A and B cannot both be chosen. Keep saved preference and its revision unchanged.
6. Expose bounded, authenticated ordinary observations for the two-success/30-second return policy, with generation-scoped freshness and no new background probe.

Reproducible focused check: `node --test apps/client/windows/tests/friends-relay-diagnostics.test.mjs` — 6 passed, including `one primary device probe cannot prove the complete text audience matches standby`. This is a local synthetic regression of the diagnostic boundary, not a Go Relay, installed Electron, or end-to-end automatic failover result. EAR-12 packet binding and unknown-delivery rules remain unchanged. No production dependency or wire format changed.
