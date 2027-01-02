# DM-03: installed Client and synchronization boundaries

## Additional installed scenario

`TestStockInstalledFriendsRelayWindows` accepts an optional third, initially
empty user-data directory via `PAWTALK_DM03_INSTALLED_SIBLING_PROFILE`. The
script launches a third instance of the same installed `PawTalk.exe`, executes
the regular `issue → respond → approve → adopt` protected IPC flow with two
native confirmations, and compares the common Friends profile ID, distinct
device IDs, and equal signed `rosterHead`. It then publishes the new roster,
obtains a separate admission for the second device, and selects the same
pinned Relay on both. Its separate result marker is
`FRIENDS_INSTALLED_SIBLING_ROUTE_PASS`. The ordinary two-profile path and result
marker stay unchanged.

This scenario **does not complete DM-03**. It checks installed linking and
persistent Relay selection across three processes. Full acceptance still
needs admission of both devices to the exact temporary Relay, separate category approvals, an
original peer event, Signal transfer between protected databases, deletion,
conflict, retry, and restart. Go and installed Electron are unavailable in
this worktree, so the new path has not run yet.

## Persistent Relay boundary

The “My Paw devices” UI already selects a persistent Relay through
`FriendsOwnDeviceRelay` and the protected `own-device-relay-choice` record.
Selection checks the signed current roster and local admission; it is **not
consent to transfer data**. The ordinary own-device runtime checks two
directional transport permissions.

Only temporary Relays currently issue category approvals for `nickname`,
`friendship`, `text-history`, `thumbnail`, `poll`, and `checklist`. The
`own-device-temporary-choice` record binds a specific `serverId`,
`authorityId`, `relayId`, and `generationId`; transfer dispatch reads that
record. A persistent Relay has Signal bootstrap but no production issuer for
the two category decisions. Neither route choice nor a temporary record can
stand in for that issuer.

Persistent Relay support needs a separate two-approval protocol binding the
exact profile and devices, current roster head, Relay identity/generation and
pin, both admission revisions, category, exact conversation and accepted
episode, a random nonce, expiry, and revocation. A protected record must bind
the addressed E2EE context and be rechecked when each operation is created,
sent, retried, and imported. Transfer remains closed until both decisions are
verified. This is mandatory v1 work under EAR-08, not a release exclusion.
