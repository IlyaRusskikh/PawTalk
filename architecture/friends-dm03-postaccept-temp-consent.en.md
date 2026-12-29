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

## Verified next step

`TestRelayFriendsPostAcceptSiblingElectronNativeHTTPS` uses three independent SQLCipher profiles and two Relays. The original request author signs a separate `friends-temporary-route-rendezvous` for the exact device pair, current accepted episode, old route authorization and selected private-room identity. The packet crosses the old Relay as a Signal Whisper. The recipient checks its signature, episode and selected room before writing it to SQLCipher. Public `friends-relay-route-proposal-v2` still rejects LAN and loopback origins. The private packet carries neither origin nor TLS pin; each device gets those from its own current Community and room admission. Thus the signature does not establish a new source of trust for an address or Host admission.

After both candidate confirmations, the new Relay accepts `requestSiblingConsent` for an active `candidate:<64 hex>` anchor only while candidate policy is enabled. Its existing `readDirectConsentStatus` check still requires current grants, roster heads, exact permissions and revisions. The native test transfers original friendship signatures over own-device Signal, obtains separate sender and sibling consent, and installs the same episode on the sibling. Candidate revocation denies a new sibling request while preserving the local friendship.

A stock protected adapter now persists the candidate. Route acquisition rechecks the room choice, old route, episode, both confirmations and current Host authority. The signer and recipient each have a local `authorityId` for the same room: the signature binds the shared `serverId`, `relayId` and `generationId`, while each local admission is verified separately. The native scenario also checks the returned lease after acquisition and refusal after revocation. The prepared ordinary-send path requires routes to **every** device in the current signed roster: a candidate for only one of two devices yields `temporary-devices-unavailable` before packet creation.

After a separate sibling permission is installed, the native scenario assembles the full roster from the candidate for the original recipient and the sibling route for the second device. Both routes are checked in one transaction against the original episode and current roster. The sibling route alone cannot replace a revoked candidate for the original device.

This does **not complete DM-03**: the native fixture still drives initial candidate creation and outbound staging. Stock Main and UX, end-to-end ordinary delivery to the full roster on the new pair, crash recovery, all old-snapshot negative cases, and reply and closure still require implementation and qualification.
