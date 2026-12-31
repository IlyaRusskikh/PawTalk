# F7: friend-request decision compatibility boundary

Status: **protocol 7 routes are closed**. This document records the transition
contract and the checks required before activation. F6→F7 capacity migration
alone does not authorize decision proofs or pre-accept delivery.

## Preserve pending F6 requests

Signed F6 genesis, transfer, confirmation, and requester ACK proofs retain their
original bytes. Adding `originProtocol` inside an old signed object would change
those bytes. A new typed container must store `originProtocol=6` separately and
bind it to the exact digest of the original chain, its current head, and a
signed Host checkpoint. A label supplied by a Relay or another Client grants
no authority.

After confirmed Host CLEAN7, a new edge uses a distinct v7 signature domain
and an explicit version. Its `predecessor` identifies the exact digest of the
last verified F6 or v7 edge. The verifier selects one algorithm from the
protected origin of the edge; it never tries an F6 signature and then falls
back to F7. An old F6 object is valid only as a historical edge of an existing
episode and cannot become a new F7 operation.

## Independent Host proof

Before opening routes, Manager must establish one v7 issuer with:

- Distinct request, response, and attestation domains ending in `-v3`, proof
  schema 3, and operation `friend-decision-observe-v7`. The Host floor remains
  schema 2 with `minimumProtocol=7`.
- Exact `relayId`, `generationId`, Server/Community identity, current
  committed F7 head, decision head, requester/request digest, addressed
  device, Client nonce, and expiry.
- Signed lineage `{predecessorHead,transitionHead,approvalDigest}`: the F6
  head before migration, the stopped transition's F7 head, and the digest of
  a separate signed Host approval. Before signing, Host verifies the entire
  authentic path from `predecessorHead` through `transitionHead` to the
  current CLEAN7 head.
- Issuance only with durable CLEAN7, a completed broker transition, no
  PREPARED/quarantine state, and a verified schema 5 projection.
- Independent Server and Client verification that never accepts v5/v6 proof
  as v7 proof.

The v3 MAC/signature frame uses the ordinary F6 fields through the current
Host head, then seven lineage fields (revision, operation, and digest for
both heads, followed by approvalDigest), then the existing request or decision
proof fields. Missing lineage and old domains are rejected. Testing this
frame's parser alone does not authorize calling the issuer.

The v7 issuer must not sign until the broker's durable Host checkpoint, its
read-only prelaunch check, and authenticated live status from the already
pinned Server are qualified. A stopped-transition broker receipt does not
prove the current payload. The new checkpoint binds the exact v1/v2
configuration digest, rather than a changing queue.

## Negative acceptance before activation

1. F6 genesis and its signed current head survive stopped F7 migration
   byte-for-byte; the new v7 transfer names that exact predecessor.
2. Client rejects an F6 signature presented as a new v7 edge and a v7
   signature presented as a historical F6 edge. An arbitrary
   `originProtocol=6` without a Host-bound digest is rejected.
3. An old v5/v6 Host proof or a different F7 head, generation, decision head,
   requester, device, nonce, or expired time cannot open a route.
4. PREPARED, lost Host key/nonce, schema or authority rollback, grant
   revocation, roster change, and episode closure or block stop issuance,
   retry, and application.
5. An ambiguous HTTPS response retries the same bearer, envelope ID, and
   ciphertext; Signal does not re-encrypt those pages.
6. An old Server/Manager cannot open Relay on schema 5; Community continues
   under its own rules.
7. Linux Manager, Windows SCM, two installed Windows Clients, restore from an
   older backup, and the exact combined CI SHA each need separate checks.

`TestFriendDecisionF7RequiresQualifiedHostAndClientContract` keeps the route
closed until the full contract exists. Positive and negative tests will
replace it after implementation, while rejection of old proofs and
signatures must remain.
