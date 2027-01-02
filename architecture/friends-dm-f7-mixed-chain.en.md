# F7: canonical mixed F6→F7 decision chain

Status: qualification format; Host issuer and the production route remain disabled.

The protected historical Client F6 record is `{version:1,scope,genesis,transfers,pending,closure}`. Its original signed proof JSON bytes are preserved. F7 Host evidence uses a new container with exact field order:

```
{version:2,scope,genesis,transfers,pending,closure}
genesis = {originProtocol,proof}
transfers[] = {originProtocol,intent,requesterAck,confirmation}
pending = null | {originProtocol,intent,requesterAck}
closure = null | {originProtocol,proof}
```

Historical F6 `pending` may be a bare `intent` or `{intent,requesterAck}`. The wrapper maps it to `{originProtocol:6,intent,requesterAck:null|proof}`. It wraps an old closure as `{originProtocol:6,proof}`. No signed proof is rewritten or signed again.

An F6 edge has outer `originProtocol=6` and inner JSON `version:1` without a new field; only its original F6 domain verifies it. A new edge has outer `originProtocol=7` and inner proof `version:2,originProtocol:7,predecessorProtocol:6|7` signed in the F7 domain. F6 edges cannot follow an F7 edge. The signed `predecessorProtocol` on new transfer/ACK/confirmation matches the origin of the previous confirmed edge. A predecessor digest covers the original canonical signed proof, not its wrapper. Verified Host lineage/head must establish the type and digest of every transition; an outer JSON `originProtocol` grants no authority by itself.

Scope and transfer order do not change. `pending` cannot coexist with `closure`. The limit is 16 transfers and 32,768 bytes for the record. Closed historical proofs remain verifiable after expiry but cannot open a new permission. Authentic keys and signed roster snapshots come from protected Host-pinned records; wrapper data cannot authorize a holder.

The structural Node vector F6 genesis → F7 transfer uses synthetic signatures and is not cryptographic proof. SHA-256 of canonical wrapper JSON is `317e9ec7a679b8176ce2497c4035fd2dc5c3c5edd5db7dc1c3fdb63f5e1e483c`. The Client test checks unchanged old proof JSON, null pending, closed state, field order, and predecessor-type rejection. A Server test must reproduce the exact digest and separately verify real signatures and Host ancestry.
