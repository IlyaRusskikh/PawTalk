# EAR-18 live withdrawal qualification gate

Status at `098b358480d08ade4994939376c5e75f250117ea`: **blocked before live E2E**. This is a test plan and contract gap, not evidence of remote withdrawal. Keep the v2 lane disabled.

## Current boundary

The isolated Client v2 writer can settle a signed request and signed withdrawal in either order using protected Signal and SQLCipher state. Its native fixture covers both orders and reopen, but has no Relay. The ordinary native first-contact worker and receiver call the v1 mailbox operations and request inbox writer. The Go `submitDeviceFriend` operation calls `submitFriendRequest`, which reserves one immutable `(relay, generation, requester, request ID)` packet using a friend code and an initial PreKey claim. A retry must match the stored ciphertext digest and address. The recipient fetches and acknowledges that one request slot. These contracts cannot deliver a separate withdrawal event for the same request, and routing the v2 withdrawal through the v1 inbox would permit premature visible publication.

## Minimal contract needed before a live harness

1. An opt-in, versioned opaque first-contact event lane must issue authority for the exact authenticated sender profile/device, recipient profile/device, Relay generation, original request ID and event ID. It must carry the original request and subsequent withdrawal as distinct bounded ciphertext records, with idempotent exact-byte retries and independent broker sequence/acknowledgment. A friend code or the old immutable request slot cannot be reused as withdrawal authority.
2. The issuer must validate current Host-projected grant, signed device roster, recipient consent and revocation fence at issuance **and** submit/fetch/ack handoffs. The recipient must obtain an independently pinned sender root and current signed roster. Revoked authority must deny new events and reads without removing previously delivered protected state. The Host authority digest and default schema installation must stay unchanged until separately reviewed.
3. The Client dispatcher must route v2 request and withdrawal events only to the guarded v2 receive writers. Request-first admission must use the shared transaction-safe guard before visible publication; withdrawal-first staging must not create a visible row or application receipt. The sender must keep the prepared packet and cancellation state durable across restart. A broker accept is not a recipient terminal receipt.
4. Define bounded retention and a replay horizon for the protected per-event receipts and broker records. Without this, an accepted event may be replayed after local receipt collection. Define terminal authenticated device and sibling closure evidence separately from local tombstones.

## Opt-in two-process acceptance matrix

Use two independent Windows Electron processes and disposable SQLCipher profiles with the qualified native libsignal binding, one actual Go Relay over pinned HTTPS and embedded JetStream, and test-only Host authority. Enable only by an explicit test flag. Never add a production v2 route or default schema for this fixture.

| Scenario | Required observation |
| --- | --- |
| Withdrawal before request | Relay publishes two distinct records; recipient stages opaque withdrawal, then atomically consumes both Signal packets and writes tombstone and exact replay receipts; no pending request or notification appears. |
| Request before withdrawal | Recipient commits the guarded request, closes and reopens, then commits the signed withdrawal; pending request disappears, accepted friendship remains dominant. |
| Lost response and replay | Sender reopens and retries identical ciphertext; broker preserves record identity and sequence; recipient reopens and rejects exact replay before Signal decryption without changing protected state. |
| Revocation | Revoke the exact issuer authority between preparation and submit, and between publication and fetch; both network handoffs deny without granting new delivery. Previously committed local state remains readable. |
| Fault and isolation | Kill recipient before protected commit, reopen and deliver again; verify transaction rollback and no partial visible row. Verify wrong sender root, roster head, event ID, ciphertext digest and Relay generation fail closed. |

The existing native v2 fixture proves local crypto and storage behavior only. The existing pinned Relay harness proves v1 first-contact delivery only. Neither result may be reported as this live EAR-18 qualification.
