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

## Next block contract: one E2EE receive dispatcher

After the 64/128 pair is issued, the Client can establish a separate Signal session for content transfer. The current `createDMOwnDeviceSync.receive` expects one operation binding. The content transport queue is shared by several consents and later text/file packets. The receiver cannot select a consent from the outer `envelopeId` or try operation-specific handlers before decryption: a mismatched binding rolls back the transaction and can starve other packets.

The disabled internal lane now has one protected content receiver: it decrypts once in the current Signal session, validates version, kind and digest inside E2EE, and passes the object to a trusted handler in the same protected transaction. Data packets also require an in-transaction consent check. The sender retains exact bytes and rechecks authority on each retry. The stock handler that finds the local consent and applies a specific operation is not yet connected; the synthetic two-digest control/data interleaving test is not end-to-end acceptance.

Required focused cases: two simultaneous digests for distinct conversations/categories; control/data interleaving; lost reply after commit; retry after restart; Relay, roster, grant and revision changes; revocation before send and import. The path remains disabled until two independent SQLCipher profiles and a pinned Go Relay pass native verification.
