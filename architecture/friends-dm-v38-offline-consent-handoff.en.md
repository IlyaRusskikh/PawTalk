# B38 offline consent: internal handoff

Status: **internal Server/Host block**. No public endpoint, Client verification, installed scenario, or production activation is implemented. A SQLite-only response must not open the card.

## Signed action

`relaySharedCommunityConsentAction` in `membership_relay_common_community_consent.go` has JSON fields `version`, `serverId`, `cutoverDigest`, `relayId`, `generationId`, `ownerFriendsProfileId`, `peerFriendsProfileId`, `friendsDeviceId`, `friendsRosterHead`, `communityProfileId`, `communityDeviceId`, `grantId`, `purpose`, `state`, `revision`, `issuedAtMs`, `expiresAtMs`, `friendsSignature`, `communitySignature`. Version is 1, purpose is `shared-community-card-v1`, state is `active` or `revoked`. Activation requires both current Friends and Community device signatures. Revocation requires only the current Friends device signature and empty Community device, grant and signature. The consent is directional and revision starts at 1 and increases monotonically.

The canonical frame is `SignatureFrame` from `internal/access/wire.go`: each UTF-8 field has a 4-byte big-endian length prefix. Fields are ordered as the domain `pawtalk-shared-community-consent-v1` followed by the JSON fields from `version` through `expiresAtMs`, excluding signatures. Integers are decimal ASCII without leading zeroes. Ed25519 signatures are over those exact bytes, base64url without padding. `actionDigest = SHA-256(SignatureFrame("pawtalk-shared-community-consent-action-v1", frame-as-bytes, friendsSignature, communitySignature))` as lowercase hex.

`TestSharedCommunityConsentWireVectors` contains deterministic keys and fields. For `active`, frame SHA-256 is `72d9b40c4ad4747687e9990003b0704aad898a89d47259a9e0115bc3758d671f`, action digest is `c7bde41c376a0d7ef2111ce7154bfa4ebd004f50626da3584d5f2d1b09cbfad7`. For `revoked`, they are `46232dbb26de7929ce686dfb771f60e0f61435a24257ebe28aeaa99f10b4ce0c` and `8387e6c5aaee163ab94c4df955ce7ef529e1af133ecdf09468bfd280fadbda40`.

The ledger key includes `relay_id` and `generation_id`: a new generation requires fresh signatures and revision 1. Old-generation consent cannot apply even if other identifiers recur.

## Offline request and proof

`relayCommonCommunityStoredRequest` has `version=3`, `request` in the existing v2 `relayCommonCommunityRequest` shape, and `firstRevision`, `secondRevision`. Both `request.first.signature` and `request.second.signature` are empty; authorization is held in separate consent rows. `requestDigest = SHA-256(SignatureFrame("pawtalk-common-community-stored-request-v3", "3", v2-request-frame-as-bytes, firstRevision-as-decimal, secondRevision-as-decimal))`. `relayCommonCommunityStoredProof` has `version`, `requestDigest`, `nonce`, `first`, `second`, `firstRevision`, `secondRevision`, `expiresAtMs`, `authorityHead`. Both rows must be active, at exact revisions and exact Friends device/roster, Community device and grant. Current roster, grant, Community membership and policy are checked again.

Before disclosure, the calling route must independently obtain the Host head and Community policy floor, verify the clean guard, bilateral route and requester authentication. The stock HTTP handler does not call v3. Public endpoint, signed Host attestation, refusal codes, protected response format and Client checks still need implementation. Internal refusal is intentionally `common Community disclosure denied`; this document does not define a wire endpoint.

The consent ledger is included in the Host authority projection and mutation marker. Ordinary Community availability survives a Host failure. The strict writer rolls back the entire consent action if Host PREPARE fails. If SQLite commits but Host FINALIZE fails, the row is ambiguous, the guard closes and no positive response is issued. Consent is acknowledged only after FINALIZE and a fresh clean-guard check. A database rolled back before a revocation cannot issue v3 proof against a retained newer Host head.
