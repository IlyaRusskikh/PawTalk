# DM-03: temporary-room consent after friendship acceptance

## Verified boundary

Go Relay `issueDirectConsent` derives participants from `ReadFriendResolutionRoute` and requires an acknowledged `ReadFriendResolutionRecord` in the **same** Relay scope (`membership_relay_direct_consent_issue.go`). A friendship accepted on another Relay has no such records in a newly selected temporary room. The existing client `friends-temp-accepted-consent` entry is created only in the acceptance transaction with a temporary first-contact locator. It cannot be recreated by copying state or trusting a sibling assertion.

The native `TestRelayFriendsOriginalProofStagingElectronNativeHTTPS` test verifies that the new room rejects `issueDirectConsent` with the old `requestId`, then transfers the original signed friendship evidence to a sibling over the authorized own-device transport. Staged evidence does not activate a pair.

## Minimum new contract

1. After acceptance, each exact device independently selects the same temporary room and exact peer device. The client verifies the current pair, accepted episode fingerprint, original signatures, block state, local roster, and current peer roster. It atomically persists consent and context in protected storage; retries and revocation bind to that entry.
2. Reuse the existing `joinRouteCandidateConsent`: both devices submit one random `rendezvousId`, the exact peer, and a bounded expiry. Server already binds Relay scope, grants, rosters, and the addressed pair without reading friendship. The client shares `rendezvousId` only after E2EE coordination within the current conversation and a signed room selection. Relay receives no friendship proof, episode fingerprint, history, or operation content. Transport authorization does not assert friendship.
3. Relay opens no route and accepts no ordinary DM before two fresh authenticated joins and two `confirmDirectConsent` votes by the exact devices. Each confirmation checks current grants, rosters, room admissions, and policy. Changes to any of these authorities or explicit revocation close the route; replayed old confirmations cannot reopen it.
4. Before sending, retrying, receiving, or installing a sibling pair, the client rechecks its selected room, exact pair/episode, signatures, and current authorities. Expiry does not end friendship. A first-contact resolution from another room is never copied or treated as Host authority.
5. Preserve `issueDirectConsent` semantics and never copy a first-contact resolution between Relays. Use current candidate-consent quotas, bounded TTL, idempotency, and restore handling. Verify that the temporary room advertises `PawTalk-Route-Candidate-Consent` and test restart and restore for that configuration.

After the client room-selection and E2EE coordination land, a three-SQLCipher-profile native test must cover genuine first contact and acceptance, two selections, two Host confirmations, original evidence on the sibling, exact reply/closure, and refusal after revocation or an old snapshot. `seedPair` and `seedConsent` do not satisfy this gate.
