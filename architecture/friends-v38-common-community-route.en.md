# B38: addressed shared Community proof

`proveCommonCommunity` accepts a request signed by two exact Community devices
over the existing HTTPS mailbox. The Relay checks current membership, grants,
rosters, the bilateral route, and the caller's TLS-bound credential in one
transaction under the Host fence. It hands off the reply before releasing the
fence. Unknown and duplicate fields are rejected; denial reveals no membership.

The Relay proves only a shared Community and two consents. Friendship episode
identifiers, fingerprints, and original friendship evidence never enter the
Relay request or response. The Client must verify the original signed evidence
and current episode closure before displaying a shared Community. A Relay reply
alone does not establish friendship.

The stock Relay has no Community-policy freshness Host witness installed, so
the route fails closed. The Linux Manager module stores a floor outside the
Server backup and models `prepare/finalize/close`, but it is not yet attached
to every Community authority mutation or Host IPC. Copying `protected_policy`
once would not detect a later mutation and rollback. A matching policy head
also cannot establish membership/admission freshness because those can change
without a new policy revision. An authority change must close disclosure until
the independent full authority projection is updated.

Activation requires the full Host transition, Client friendship and consent
checks, revoke/restore/rollback denials, installed Server and Manager tests,
and end-to-end external pinned HTTPS. Positive tests with injected providers
do not establish stock availability.
