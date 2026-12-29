# B38: addressed shared Community proof

The owner's 29 December 2026 decision supersedes the earlier EAR-22 deferral:
B38 is required for the first release. The route stays closed until independent
Community authority freshness, Client verification, and native acceptance are
proven; this decision does not relax those requirements.

`proveCommonCommunity` accepts a request signed by two exact Community devices
over the existing HTTPS mailbox. The Relay checks current membership, grants,
rosters, the bilateral route, and the caller's TLS-bound credential in one
transaction under the Host fence. It hands off the reply before releasing the
fence. Unknown and duplicate fields are rejected; denial reveals no membership.

This is a closed qualification route, not the final EAR-13 contract. It requires
two simultaneously available devices and lacks durable monotonic addressed
consents/revocations. The first release needs a separate Community API 3
authority path: current revisions for both Friends roots, revocation without
old Community credentials, and a fresh exact-pair proof while the peer is
offline. The proof must carry provenance for each Community device public key
and current membership, without exposing a bulk roster. Public B38 remains
closed until that path passes end-to-end verification.

The Relay proves only a shared Community and two consents. Friendship episode
identifiers, fingerprints, and original friendship evidence never enter the
Relay request or response. The Client must verify the original signed evidence
and current episode closure before displaying a shared Community. A Relay reply
alone does not establish friendship.

The Client `friends-common-community-host-proof.cjs` module verifies the exact
short-lived Host artifact signature against an independently pinned key and
binds the full two-consent request to the reply, Relay generation and expiry. Its format matches the
fixed Go Server and Linux Manager vector. The qualification path now verifies
both Community-device signatures and the accepted friendship episode through
trusted callbacks. Stock callback sources, the Community card, Host key pinning
and installed Client verification remain open.

The stock public route still fails closed. Linux Manager passes only an
existing clean Host scope or a previously armed first-activation intent into
the exact launched container. Server checks the protected identity and opens
the writer guard or commits genesis with the guard registered before commit.
Host independently checks a read-only projection in the pinned Server process,
image, and volume. A failure of this lane leaves ordinary Community available.
The operator explicitly creates a non-replaceable Host key and arms genesis
once while the registered Relay is stopped. After a clean runtime close,
Manager can export a strict public bundle for manual Client pinning. This does
not open the public route. Recovery after ambiguous crashes and the public
Host issuer are still disconnected. Copying `protected_policy`
once would not detect a later mutation and rollback. A matching policy head
also cannot establish membership/admission freshness because those can change
without a new policy revision. An authority change must close disclosure until
the independent full authority projection is updated.

Windows Manager has a bounded read-only invocation of the installed Server
worker through the pinned image, volume path, and live SCM process. A separate
protected Host journal accepts only sequential records; the handler on that
same pinned local channel checks the exact MAC, runtime, expiry, and projection
before transitions. The stock Windows Relay now attempts to register the
Server writer guard only for an existing clean Host record and the exact
protected projection; failure quarantines the independent B38 lane. Windows
Manager now accepts an explicit authorized operator action: it checks the
virgin installed SQLite scope through the pinned read-only Server worker,
creates a protected issuer and durable one-use genesis intent. The next exact
SCM process receives the intent through its pinned Host bootstrap; Server
registers the guard before first commit and requires Host activation after it.
Windows Manager also exports the strict public bundle only for a clean journal,
the exact live runtime and a reverified projection; it never learns the key
from a Relay reply. Restore checks and installed SCM acceptance are still
missing. Windows Host can now
sign a short-lived proof only after validating the clean journal, exact
runtime, and independent projection, if the operator has provisioned its
protected issuer key; ordinary startup never generates a key. The Windows public B38 route remains
closed.

Activation requires the full Host transition, Client friendship and consent
checks, revoke/restore/rollback denials, installed Server and Manager tests,
and end-to-end external pinned HTTPS. Positive tests with injected providers
do not establish stock availability.

## Authority writer audit

The focused `TestCommonCommunityTwoCurrentMembersAndRevocation` confirms that
`RedeemInvite` admits an eligible guest without advancing the signed policy
head. A policy-only floor therefore cannot witness every B38 authority basis.

A complete Host projection must cover at least these writer paths:

| State | Writer path |
| --- | --- |
| Policy and signatures | `internal/access/store.go` (`installInitialState`, `change/persistChange`); `policy_proofs.go` (`commitPolicyInTransaction` and all three public CommitPolicy variants) |
| Invited members and keys | `internal/access/invites.go` (`CreateInvite`, `RevokeInvite`); `invite_admissions.go` (`RedeemInvite`) |
| Identity and departure | `internal/access/member_departure.go`, `device_binding.go`, `owner_transfer.go`, `profile_linking.go`, `recovery_device.go`, `recovery_policy.go`; also writes to `devices` and imported bindings outside `internal/access` |
| Derived Relay authority | `internal/relaypolicy/community.go` (issue/end membership), `grants.go` (issue/revoke), `profile_ban.go`, `grant_expiry.go`, `membership_relay_roster.go` |

`epoch_store.go`, `messages.go`, and `poll_results.go` also change the
`protected_policy` snapshot without necessarily advancing its revision. Their
B38 relevance needs explicit classification and projection tests. There are
currently 45 direct `tx.Commit` sites in `internal/access`; wrapping the HTTP
policy endpoint alone would miss other transitions.

The shared `access.Store` and `membershipStore` commit adapters now issue Host
`PREPARE` before SQLite commit and `FINALIZE` afterward. Triggers over all
authority tables track a direct write that skipped Host, even if a later writer
restores the original bytes. Focused tests cover invite creation, guest
admission under an unchanged policy head, Relay bans, and a missed direct
writer. The remaining audit must cover exceptional migrations, restore, and
both platforms; an unfinished runtime cannot be trusted merely because an old
policy head matches. The common effect fence stays held through reply handoff.
Stock `proveCommonCommunity` remains closed.
