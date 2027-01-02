# F7: signed decision edges for a pending friend request

Status: implementation and verification contract; the production route remains disabled. F5/F6 verification and its signed bytes do not change.

## Origin and signature frames

A stored F6 edge carries `originProtocol=6` in the outer typed record and is verified only with the original F6 frame. Under CLEAN7, each new edge has JSON `version:2,originProtocol:7` and uses only the v7 frame. Every non-genesis edge signs `predecessorProtocol:6|7` and the exact predecessor digest. F6→F7 requires proven Host ancestry and the current head; verifiers must never try several signature domains for one proof.

The shared `signatureFrame` length-prefixes UTF-8 fields. For `genesis`, `transfer`, `confirm`, `close`, and `accept`, the prefix is:

```
"pawtalk-friends-preaccept-decision-v2", kind, "2", "7",
genesis ? "0" : decimal(predecessorProtocol),
JSON.stringify([localProfileId,peerProfileId,requestId,requestDigest])
```

It is followed by the former F6 fields in their existing order:

| Kind | Signed fields after prefix |
| --- | --- |
| `genesis` | `holderDeviceId,holderDeviceKey,rosterHead,issuedAtMs,expiresAtMs` |
| `transfer` | `fromEpoch,toEpoch,fromDeviceId,toDeviceId,toDeviceKey,rosterHead,predecessor,issuedAtMs,expiresAtMs` |
| `confirm` | `transferDigest,requesterAckDigest,deviceId,issuedAtMs` |
| `close` | `epoch,deviceId,predecessor,issuedAtMs` |
| `accept` | `epoch,deviceId,decisionHead,resolutionDigest,issuedAtMs` |

The requester ACK uses its own frame:

```
"pawtalk-friends-preaccept-decision-ack-v2", "2", "7",
decimal(predecessorProtocol), requestId, requestDigest, intentDigest,
fromEpoch, toEpoch, fromDeviceId, toDeviceId, predecessor, issuedAtMs
```

Its JSON `kind:"handoff-ack"` identifies a chain edge, not the hidden `shorten/withdraw` event type. Relay event IDs, credential, TTL, Signal wire type, and responses must have the same externally visible rules for those two events. Their semantic type remains inside E2EE.

Strict v7 JSON order: `genesis={version,originProtocol,scope,holderDeviceId,holderDeviceKey,rosterHead,issuedAtMs,expiresAtMs,signature}`. Other proofs start `version,originProtocol,predecessorProtocol,scope`, then the corresponding table fields and `signature`. ACK starts `version,originProtocol,predecessorProtocol,kind`, then its fields and `signature`. Each proof is at most 2,048 bytes. The signer is authorized by the protected original request or a proven roster/prior holder; a key declared in the JSON cannot authorize itself.

The chain allows at most 16 transfers, epochs 1–17. A new edge requires current grant, roster, Host head, exact predecessor, bounded lifetime, and quota. Historical closed-chain signatures remain verifiable after expiry without restoring permission.

## Durable roster proof

`relay_session_roster_history` retains only 16 revisions, which is insufficient for a long-lived `CLOSED` chain. On first use of each referenced `rosterHead`, Server pins the original signed roster/holder proof in a protected record covered by the Host authority projection. A new head pins its exact proof. The pin needs independent verification; `evidence_json` alone cannot supply it. Pins contain no private keys and survive until generation reset, including closed events. Missing pins, device-key mismatches, or unproven ancestry fail closed. When the bounded pin budget is exhausted, new transitions wait for a safe reset; old evidence is retained.

## Vector and remaining gates

Deterministic Client `transfer` from a typed F6 predecessor (`predecessorProtocol=6`): signer seed `0x33` × 32, public key `F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4`. SHA-256 of the signed frame is `b8bd029a9ca36463b96061acf13baabb979aa348f30a4f8f72342ed5d549ac33`; Ed25519 signature is `4onwFQay2-1WTmZNtRjlqB4Moy9GUkozy1LEIOnxQ4Rp8ce00VQjetvUEMX6YwHHyfrsbG42BUl6RjwvQgN4BA`. Node/Go tests contain the exact scope/fields and reject a changed predecessor protocol.

The codec alone does not enable F7. Server parsing/verification and Host projection/issuer, pinned-roster budget and rollback/reset, protected Client lifecycle, the complete historical device audience, native Signal/HTTPS privacy transcript, and installed Client acceptance must be qualified together.
