# F7: Host-verifiable lineage after authority handoff

Status: disabled qualification contract. The current `relay_friend_decision_heads` row alone does not establish that an older pending event head is an ancestor of the new head.

For each completed handoff, Server atomically appends a protected immutable lineage row with the current-head change. Its JSON has this exact field order:

```
{version:1,
 scope:{relayId,generationId,requesterId,recipientId,requestId,requestDigest},
 predecessorProtocol,originProtocol,fromEpoch,toEpoch,
 predecessorHead,successorHead,rosterHead,
 intent,requesterAck,confirmation}
```

`intent`, `requesterAck`, and `confirmation` contain original canonical signed proof bytes. `predecessorHead=intent.predecessor`, `successorHead=SHA256(confirmation)`, `requesterAck.intentDigest=SHA256(intent)`, `confirmation.transferDigest=SHA256(intent)`, and `confirmation.requesterAckDigest=SHA256(requesterAck)`. Hashes cover exact canonical original proof JSON, not a restatement. New edges use `originProtocol=7` and signed `predecessorProtocol=6|7`; F6 cannot follow F7. Historical F6 proof uses only its original domain. Limits: 16 handoffs, epochs 1–17, 8,192 bytes per row.

The Host read worker starts at the current protected head and follows unique predecessor/successor edges back to the older fence head. It verifies every original signature, requester ACK, successor confirmation, protocol origin, pinned signed roster/holder proof, exact request/scope, grant, phase, and continuous epochs. Rows belong to the authority projection and survive through generation reset, including after `CLOSED`. A missing edge, fork, rolled-back head, unconfirmed successor, changed request, block, or revoke fails closed. A Client-supplied wrapper is never Host lineage authority.

A pending fence keeps its original event/audience/head commitments and old signed receipts across handoff. The lineage row proves ancestry; it does not replace any historical holder receipt. If handoff and lineage cannot commit atomically, handoff does not complete and the old event cannot be reported delivered. The semantic `shorten/withdraw` type is absent from Host rows and stays inside E2EE. The external Relay transcript still needs separate acceptance.

The structural Client vector for an F6→F7 handoff uses synthetic signatures and has canonical-row SHA-256 `bd69915215c42e42fb266f9bbd3ab8572f581ea4f2d3914cd9cdba189d9bebb0`. It checks field order and digest linkage, not authenticity. Go must reproduce the vector and separately verify real Ed25519 signatures and Host projection. Production routing remains OFF until then.
