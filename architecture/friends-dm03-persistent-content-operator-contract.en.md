# DM-03: issuing permanent transport for content transfer

Status: the contract is partially implemented and the production gate is off. Transport permission does not grant consent for any content category or conversation.

## Operator review packet

The operator creates compact JSON without whitespace or duplicate keys containing:

`relayId`, `generationId`, `profileId`, `deviceIds` (two IDs in ascending order), `category: "content-transfer"`, `rosterHead`, `grantId`, `nonce`, `permissionRevisions`, `expiresAtMs`, `confirmUntilMs`.

For initial issue, `permissionRevisions` are `[1125899906842624,1125899906842624]` (2^50). Renewal needs a separate contract for reading current revisions; the initial packet cannot renew a live permission.

Each device first selects the same admitted Relay. In own-device management, the user pastes the **same** packet on both devices. The Client checks the exact pair against the current signed roster, selected Relay, local grant, deadline and current window. Native confirmation shows both device IDs, the selected Relay origin and pinned TLS fingerprint, generation, digest and deadline. On approval, each Client returns JSON:

`{"version":1,"terms":{...},"vote":{"deviceId":"...","digest":"...","signature":"..."}}`

The digest uses `pawtalk-permanent-own-device-content-transfer-v1`. The device signs `pawtalk-permanent-own-device-content-confirm-v1`, the digest and its exact device ID. Content category, contact and friendship episode are absent from this packet: they belong to separate E2EE consent and remain hidden from Relay.

## Operator action

The future Manager issuer must accept two codes and check identical original `terms` and digest, distinct IDs from the current roster, both signatures and deadline. After reading the current Host head, the operator calls the existing protected `changeProtectedRelayOwnDevicePair` contract with `kind: "issue"`, the original `terms`, `reviewedDigest` and two `confirmations` ordered by `deviceIds`. The method selects `own-device-content-pairs/issue` and a separate operator signing domain. Server repeats both signature, roster, grant and revision CAS checks; both directed rows enter one Host authority mutation. Revocation uses `own-device-content-pairs/revoke`, its separate domain and both exact revisions.

Manager must reject a vote for shared-unpin, another pair or Relay, or a stale revision. Issued transport alone opens no data transfer: both devices must separately approve the exact category, contact and friendship episode. The Client protected store already has separate consent records; production vote exchange and the transfer worker still need wiring.

Current evidence: targeted Node and Go tests pass. Installed two-device transfer, Manager issuer, and text, thumbnail, poll and checklist transfer are not accepted; production activation remains off.
