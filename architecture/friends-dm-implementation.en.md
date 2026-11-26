# Friends and DM Relay implementation ledger

[Русский](friends-dm-implementation.ru.md) · [Specification](friends-dm-spec.en.md) · [Historical backlog](../docs/future-ideas.en.md)

Community baseline is public main `8c8427ec3bf459a8139a4e67f99871a81d663e67`. The implementation branch starts from the existing engineering bootstrap `762dc7ce774d399b1821056e79983d198781222b`, which adds workflow rules above that baseline. The initial status is development in progress.

| Task | Requirement IDs | Prerequisites | Owner and files | State and evidence |
| --- | --- | --- | --- | --- |
| A0 | В15, В64, В98, В100, В137–В142, В150–В155, В156–В161 | None | Lead, UX, QA; architecture, plans | Baseline audit in progress. Historical backlog restored. Preserve both message-delete paths, API 2/3, Community access, linking, voice and screen sharing. |
| A1 | В12, В17, В26, В56–В74, В145, В148–В149 | A0 source baseline | Security; threat model; future Client main storage and crypto | Threat model complete as a draft. Separate root approved and protected credential round-trip verified in native Electron. Recovery, roster and E2EE are still gated. |
| A2 | В6, В49–В52, В81, В84, В131–В133, В146–В147 | A0 source baseline | Lead; isolated JetStream experiment; future Server broker and files | Isolated JetStream passed Windows amd64, Linux container amd64 and emulated arm64. Power-loss, production dependency and Server integration gates remain. |
| A3 | В5, В37, В39–В47, В54–В55, В75–В78, В116–В127, В130, В136 | A0, A1 identity contract; A2 for broker wiring | Backend; future Server relay and grant store | SQLite grant provenance, one active member binding, and API 2/3 revocation hooks have tests. Internal dual-consent enrollment ran through migrated API 3. Public session auth, Friends proof, host policy and compatibility remain pending. |
| A4 | В1–В4, В7–В9, В13, В16, В18–В38, В43–В48, В53–В55, В79–В80, В87–В88, В129–В130, В143–В144 | A1 and A3 contracts for transport and trust | Client domain; future platform-independent friendship and routes | Route selection, bounded retry and checked TLS dial implemented with focused evidence. Contact trust, address policy integration, presence and pooling are pending. |
| A5 | В6, В10–В13, В23–В25, В48, В51–В52, В56–В74, В81–В94, В111–В113, В147 | A1, A2, A3, A4 contracts | Client/Backend; future durable delivery, media and sync | An isolated Windows Electron and JetStream round trip verified transactional outbox and inbox, an authenticated receipt and cross-relay retry without duplicate delivery. Production integration and release qualification remain pending. |
| A6 | В14–В16, В21, В31–В33, В53, В95–В115, В128–В129, В140, В150 | A0 UX baseline; A3–A5 contracts | Frontend; future ServerApp integration and DM UI | The dialog model and Electron identity IPC have tests. Existing native chat and synthetic voice/sharing regression passed. Friends profile creation on Home was verified in the built Windows client. Conversation navigation and real messaging UI acceptance remain pending. |
| A7 | В40, В115–В125, В131–В135, В139, В141–В142, В147 | A2–A3 lifecycle contract | Manager; future Linux and Windows host surfaces | Manager snapshot decoder verified. EAR-03 recovery advisory reviewed. Host authentication, durability, lifecycle and resource measurements remain open. |
| A8 | В136–В155, В162–В167, В180 | Working blocks and final candidate | Lead, independent Security/Regression Reviewer and QA; tests and RU/EN docs | Pending T0–T4, real integration, release-peers, native/container/hardware/external checks and review. |
| A9 | В168–В179, EAR-01–05 | Ongoing | Lead; branch, ledger, assignment and owner decision records | Branch and first separate Security, UX and QA assignments created. |

Initial contract revision is draft 0. No wire format, cryptographic suite, database seam, Manager host API or production dependencies have cleared their gates. The dependency path to encrypted delivery runs through A1 and A2, then A3–A5; A6 and A7 can proceed when their respective contracts are fixed. Preserve single-writer ownership and record accepted decisions and environment-specific evidence before advancing each gate.

### First implementation block

- A0 has separate baseline and acceptance artifacts. Plain and protected Community renderer fixtures passed in RU/EN with the added normal/Shift-delete assertions. These renderer fixtures use synthetic server data. Real voice, screen sharing and mixed-version integration remain open.
- A1 has a bilingual threat model. EAR-01 is awaiting owner-mediated advice on the global root, recovery, library and prekeys. A2 has owner authorization for a separate JetStream experiment under DEC-02.
- A3 has a draft authorization contract and a tested capacity rule for distinct active profiles and member reserves. The rule expects trusted counts and a surrounding transaction. Grant persistence, membership coupling and concurrency are still open.
- A4 has an independently reviewed and tested local route selector, with immediate revocation fallback, a manual preference, and sticky switching. The initial automatic policy uses a 15-second observation window and dual RTT thresholds of 35 ms and 20 percent. It still requires trusted route snapshots and real integration.

### Second implementation block

DEC-03 and DEC-05 set the shared SQLite metadata boundary and capacity rule after Community access ends. See [the accepted decision](../agents/decisions/017-relay-membership-metadata.en.md). A targeted Go suite verified concurrent final-slot admission, inherited revocation and independent paths, migration rollback and an indexed profile lookup. The Community identity binding and actual call sites remain pending.

DEC-01 adopts a separate Friends root. The Client core creates it only on explicit invocation, in its own OS-protected slot. Two separate Windows Electron invocations verified creation and reopening. Public profile fields are the only return values. Roster authorization, rendering and identity-only recovery require further work.

The EAR-01 and EAR-02 replies were checked against the local code and upstream sources. DEC-06 and DEC-08 authorize isolated experiments. DEC-07 requires waiting for ordinary one-time keys without automatic fallback. Production library and encrypted DB approval, atomic ratchet persistence, freshness, and restore gates remain open.

Container integration used actual TLS sockets with simulated DNS in an isolated network. It verified checked-address fallback and pin rejection. The isolated JetStream also verified stable subject lookup after its duplicate window, with reuse after cleanup requiring PawTalk journal tombstones. Neither test covers external-network operation. The existing native Community suite stopped at a presence hover assertion before its voice branch. Separate real API 3 lifecycle and deafen/rejoin tests passed.

### Community lifecycle and qualification

API 2 and API 3 departures, disconnections that remove the membership basis, and Community profile links that retire an authority revoke the corresponding relay enrollment in the same SQLite transaction. A verified API 2 to API 3 cutover retires old Community-backed grants. Independent bases remain valid under DEC-03. A foreign key and live enrollment check prevent counting a grant with missing or inconsistent membership metadata. The signed dual-proof enrollment and restore quarantine still need implementation before a relay trust surface can be exposed.

The roster checkpoint rejects observed rollback and commits a sticky quarantine on authenticated conflicts. The device directory, persistent checkpoint and freshness policy are still open. The guarded native identity fixture rejects directories with existing data.

The isolated libsignal 0.108.7 package ran in Windows Electron 45.2.1. An actual protocol exchange with a test SQLite adapter demonstrated rollback and reuse of the same ciphertext, committed ratchet and prekey changes, and retained duplicate handling. Vodozemac 0.11.2 passed the Olm single-use and state restore tests in a Linux container. DEC-09 permits continuing libsignal qualification with a PawTalk-maintained adapter. Production dependency approval, the required vectors and combined encrypted-store verification remain open.

SQLCipher CE 4.20.0 with OpenSSL 3.5.9 passed its Linux engine run for key rejection, Unicode FTS, database and WAL encryption checks, and process-restart consistency. This is environment-specific evidence. Windows Electron packaging, the protected DB key lifecycle, encrypted-file reconciliation and real ratchet persistence still require verification.

### Admission budgets and combined Windows qualification

The grant store enforces explicit active-per-profile, delegated-per-issuer, lifetime and retained-record budgets. Expected admission denials leave no partial enrollment even when a surrounding transaction commits other work. Revocation can still run when capacity is exhausted. Production requires safe retention with restore freshness so expiration and ordinary churn can release retained metadata.

The local relay scheduler bounds handed-out leases and rotates among ready relay work. A shortened in-flight authorization cannot later regain time. The initial session policy follows [DEC-07](../agents/decisions/018-first-session-prekeys.en.md). Eligible one-time keys are required for new sessions; exhaustion leaves the message in the outbox without automatic last-resort negotiation. Runtime scope checks, authenticated route state, protected outbox and UX remain to be connected.

Exact SQLCipher/OpenSSL passed standalone Windows x64 validation. A separate Windows Electron probe connected the exact libsignal package to that SQLCipher engine in a test helper. Its protocol transaction rolled back under a real SQL constraint error. The same ciphertext then committed authentication, ratchet, prekeys, inbox and receipt together; a subsequent normal reply decrypted. The test helper is not the intended installer integration. Native addon packaging, DPAPI handling for the database key, power loss, vector coverage and production dependency approvals remain separate.

A Windows x64 offline round trip used separate Electron processes, independent SQLCipher databases and two loopback HTTPS relays backed by separate embedded JetStream processes. The recipient was offline during initial submission. After it committed and the fixture dropped its receipt upload, the sender retried identical ciphertext on the second relay. The reopened recipient kept one inbox row and returned its original encrypted receipt. The sender rejected a modified receipt before accepting the authentic one. The scenario uses isolated test endpoints and fixture provisioned device pins. Production admission, roster freshness, installer integration and route selection remain separate verification gates.

### Roster authority and private Manager snapshot

DEC-10 approves a single roster writer for the prototype. A transfer approved by the Friends root names the current accepted revision and digest. The prototype tests valid transfer, an old writer after transfer, and quarantine for authenticated forks in either arrival order. Production distribution, durable checkpoints, validity periods and recovery without the latest roster still need decisions and evidence.

The Linux Manager has a decoder for a bounded host snapshot. It checks the designated server, policy and runtime state, and aggregate limits, including external-profile and retained-grant usage. A versioned authenticated host channel, freshness checks, controls and UI still need integration.

A Windows x64 experimental Node-API module loaded the exact SQLCipher and OpenSSL versions in Electron 45.2.1 and exited cleanly with explicit cleanup. The intended MSVC build and NSIS installer remain unverified. The upstream libsignal classical chain-key derivation test passed in an isolated Linux amd64 container. Coverage of the combined deterministic protocol transcript remains open.

### Community-backed relay enrollment

An internal enrollment coordinator verifies Community consent over the exact enrollment intent and requires separate Friends device consent. The active API, server, cutover and Community session remain bound to the same request. The existing SQLite writer serializes membership validation, capacity checks and grant issuance. Concurrent attempts using one nonce can commit one grant. The API 3 fixture exercises this boundary after actual Community migration, using synthetic Friends and relay policy inputs.

Public enrollment, the production Friends verifier, authenticated intent issuance, per-Community issuer limits and restore freshness are still required before activation. Linked profiles with different original and effective authorities are outside the current enrollment boundary.

The DM conversation list projects locally openable dialogs. It restores the prior dialog when available, otherwise opens Friends, ranks favorites before recent messages, and filters unread rows independently of the open dialog. Six model tests passed. Renderer navigation and durable query wiring remain open.

DEC-11 limits membership-backed admission to one active Friends binding per Community authority at each relay. Concurrent requests for different profiles share the existing SQLite writer. The Windows Client's authorized Electron IPC now exposes the Friends profile ID and explicit identity creation. The native fixture covered read without writes, rejection from another window and a single encrypted credential after concurrent create calls. Renderer onboarding and identity recovery remain open.

The existing native Windows Community suite passed after the test brought its window into focus before sending mouse input. Both theme color assertions still run. The suite exercised chat, real loopback LiveKit, bidirectional audio, PTT and screen track continuity with synthetic media devices.

[DEC-12 and DEC-13](../agents/decisions/019-relay-recovery-authority.en.md) adopt a host-local recovery record outside Server backups, quarantine on unverifiable restoration, a new generation with fresh authorization, and a managed downgrade floor. Host IPC, durable writes and platform restoration tests are implementation gates.

The private Linux Manager reset action requires the exact previous and next Relay scopes and explicit operator confirmation. It records the operation before stopping Community, and sends the per-run proof key to the offline worker over its private pipe. A retry checks the same selected room and checkpoint. It removes a stranded worker only after verifying container ownership, image, command and mounted volume against the saved operation. If Community was running, Manager resumes it after checking that the worker has exited and been removed. After a Manager interruption, the Linux health check can remove a stranded helper and resume a previously running Community using the durable operation. Automatic attempts use the watchdog backoff. An explicit start can retry the recovery, while an explicit stop cancels automatic resumption. Relay admission still requires completion of the exact reset and fresh authorization. Release artifact qualification and installed host recovery checks are still required before enabling Relay.

When a qualified Linux Manager restores a backup into a fresh room volume, it records the import outside Server backups. The record binds the backup digest, selected volume and previous host Relay generation. After a completed import, the reset worker can discard a different archived generation. It reads the local SQLite scope only to select old state for removal and moves the whole imported Relay payload directory out of use. The host's current quarantine remains the source of reset authorization. After interruption, Manager verifies the same operation before retrying. The new generation requires fresh admission.

On Home, the Windows Client can read or explicitly create a Friends profile through the existing protected credential storage. The built Electron renderer test verified no credential on initial read, one credential on explicit creation, and the same public ID after reload. RU/EN loading, error, retry and controls were also tested with simulated IPC.

### Managed Server compatibility and protected roster state

The Manager checks an independent local compatibility floor before managed start, restart, update and restore. A selected release must match an exact qualified artifact, and Compose start or restart must also match the existing container image. The Windows SCM child rechecks the floor and prior activation before spawning Server. Existing Community installations without Relay activation can start without a floor. The floor is outside Server backup data.

The test catalog uses synthetic qualified artifacts. Production artifact qualification, host provisioning, old Manager pointer recovery, Docker daemon restart and real SCM recovery remain separate gates. The current guard does not authorize any Relay traffic.

The Windows Client has main-process storage for the last verified roster checkpoint, scoped to the local Friends profile and pinned remote root. It serializes updates and preserves quarantine following an observed fork. A native two-process fixture using protected credentials verified quarantine on reopen and rejection of corrupt data. Verification of the roster, freshness and whole-device rollback remains outside this storage layer.

### Relay authority checkpoints and Friends navigation

Manager persistence now writes a local provisioning marker before creating the first authority record. A missing record after provisioning blocks managed startup. Under the existing host operation lock, preparation binds one pending successor to the installed project and generation. Finalization requires the exact observed revision, operation and digest. The process-interruption fixture preserves pending state across restart. Compatibility checks remain separate from Relay admission, which still requires a live authenticated Server observation and payload evidence.

The Windows Client verifies signed roster observations against its durable checkpoint before recording progress or quarantine. Expiry is evaluated separately from freshness. The Paw workspace has an accessible shortcut to the personal profile. Native fixtures verified that voice remained connected and the same synthetic screen publication resumed displaying frames after returning to Community.

### Private Friends request and acceptance

The private Client prototype verifies signatures for requests and their exact responses, then updates pair state using a comparison against its previous revision. Two separate ordinary SQLite databases on Windows held the two profiles' states across reopen. In these fixtures, concurrent copies produce one change, a failed write leaves the request pending, and the first admitted deadline remains in force on a replay through a different route. Remove, block and unblock carry the revision that the user acted on.

The prototype saves the first observed peer root and admitted request in one exact-state write. It takes the candidate root from the verified contact card for the exact scoped Friends ID, records it as trust on first use (TOFU), and uses the saved root after reopening. A conflicting or corrupt pin stops processing. Connecting contact card publication, independent fingerprint confirmation, live relay and device authority, the encrypted store and one transaction with outbox, inbox and receipts remains open. The prototype demonstrates local application of two valid crossed requests. Conflicting signed resolutions observed in different orders still need a consistent device-to-device rule before the feature is connected to relay delivery.

### Signed contact card verification

The private prototype binds the advertised Friends root and ID, limited purpose, validity and ordered route declarations with an Ed25519 signature. Each route carries a canonical public HTTPS origin, relay ID, generation and SHA-256 fingerprint of the TLS leaf certificate. The first-contact service requires the verified card for a new pin and independently requires current request admission for the exact sender and recipient. It can subsequently use the saved pin without the card.

Card verification performs no network access and establishes no grant. The private issuer uses the existing protected Friends root and requires an explicit selected tuple for each included relay. It checks current disclosure and use permissions for the exact local profile and every selected tuple through the card expiry. Windows Electron verified signing and reopening the same identity with a synthetic policy snapshot. Route use still requires checked DNS and TLS, authenticated relay identity and generation, live broker and grant checks and route-update freshness. Home supports copying an identity-only card with a 24-hour validity window and inspecting a pasted card in the versioned clipboard format. Inspection confirms the signature and presents the full profile ID for independent comparison. It performs no network or contact writes. Route publication, trusted disclosure settings and the request flow remain open.

### Server-side friend request capability

The internal Server writer stores the digest of a random bearer code scoped to one Relay generation, recipient and exact backing grant. It checks that grant at issuance and admission. The default code lifetime is seven days, capped by the backing grant and runtime limits. Each exact request records its authenticated requester, ID and ciphertext digest in the writer transaction. An identical active retry returns its original admission without charging the code again. A request admission expiry is limited by the queue, validated request and grant deadlines and the 30-day ceiling.

The runtime adapter still needs to resolve authenticated isolated sessions and an active host generation. It must commit the use and request queue reservation together, keep delivery and conversation authorization separate, and apply recovery fencing and retention. The code path is internal and has no public ingress.

The request reservation now uses the same SQLite writer as code consumption. It stores the recipient, byte count and request identity. The digest remains in the matching use record. Validate the code and immutable request before exposing a reservation. A full queue or write error requires rollback, while an exact admitted retry keeps its original reservation and expiry. Expired records remain charged until broker reconciliation can prove cleanup. Reservation alone conveys no broker acceptance.

The private publication path reads only committed reservations and derives a stable broker key from the Relay identity, generation, requester and request ID. It verifies the stored size, digest, deadline and sequence before recording broker acceptance in SQLite. An uncertain publish or lost journal write can be reconciled from the broker record on retry. A recorded publication with missing broker bytes remains an error and cannot be republished through this path. The caller still owns the live generation and policy gate and per-request serialization. Broker bytes remain staged until the publication is committed and delivery rechecks the current grant and generation. The broker adapter must enforce each absolute deadline. Broker acceptance remains separate from recipient delivery.

The private dispatch path checks the authenticated recipient device and current Relay scope before the broker read. It accepts only a committed publication and verifies the exact sequence, digest, byte count and deadline before handoff. The handoff guard encloses a second check of the device, grant and generation. It releases the SQLite writer before transport, while the runtime gate must order handoff against revocation and generation changes. A successful handoff retains the queue charge and creates no device receipt.

The Server's private adapter derives the receiving profile and device from a roster-authorized TLS session and checks that the session grant matches the grant recorded for the request. It authenticates the host checkpoint before reading the broker and again before handing off bytes. The transport writes on the same TLS connection under the earliest applicable deadline for the request, session and host proof. The room shares one fence between the Relay handoff, shutdown, local Relay authority changes, and the Community transactions that revoke Relay grants. A revocation committed first is visible to the next authority check. A handoff already holding the fence finishes or times out before the revocation commits. Reconciliation of the host checkpoint after a Community-only change remains required before exposing this path. The current friend request queue addresses a profile. Durable receipts for direct messages require exact device addressing and an independent recipient commit.

The private device mailbox now reserves an immutable address for each encrypted packet. The Relay database stores the grant pair, recipient device, expiry, size, digest and committed broker sequence. Submission and receive use distinct direct-message scopes. The live path checks both signed rosters, an explicit route authorization and a trusted queue lifetime limit. Before transport it repeats the authorization under the room fence and uses the earliest deadline. Address checks precede broker reads. The packet remains queued after transport pending a device receipt or expiry cleanup. Generation reset clears mailbox metadata alongside the old grants.

The addressed device can now acknowledge the packet digest through its current Relay session. SQLite records that acknowledgment once and subsequent dispatch stops even if the broker still holds the packet. The reservation remains charged until broker removal is reconciled. Sender-visible delivery still requires the end-to-end authenticated receipt after the recipient's inbox commit.

The private Electron delivery code now checks the authenticated device pair and envelope ID inside the decrypted text. In one transaction it persists the incoming message, ratchet changes, deduplication and a prepared encrypted receipt. It publishes the receipt after commit, then acknowledges the Relay copy. An exact duplicate reuses the saved receipt. The receipt outbox can also retry without retrieving the original packet. The sender updates delivery only after validating the receipt against its own prepared ciphertext. The native integration exercises this code with the isolated crypto, SQLCipher and Relay adapters. The installed Client still needs its qualified adapters and connection to the Server mailbox.

### Isolated Relay device sessions

The private Server runtime creates a short-lived one-time challenge bound to the Relay identity, generation, runtime, Friends profile, device, roster head, requested scopes and exact TLS connection. The client must derive the TLS exporter independently. The Server verifies Ed25519 proof of the current device key and issues a connection-bound random session credential. Challenges and credential digests live only in bounded runtime memory. Stop, restart, expiry and an observed clock rollback cannot revive a session.

Each resolution uses a SQLite writer snapshot to ask the trusted authority adapter for the current device key, generation and requested permission. The result exposes only the permission checked for that operation. Public ingress still requires actual signed-roster and host authority adapters, request-specific authorization and transport throttling. The session itself allocates no Relay grant and no delivery approval.

### Signed device roster for Relay sessions

The private roster v2 signs ordered device ID/key pairs. Each 64-character device ID is derived from the exact Ed25519 public key. The roster writer remains separately root-authorized, with a transfer signed against the current checkpoint. Go and Electron use the same framed fields. Electron retains v1 inspection and refuses to downgrade a v2 checkpoint to a roster that carries only IDs.

Relay verifies a signed v2 genesis or consecutive successor in a single authorized writer transaction. Authenticated conflicts in the comparable history quarantine its committed head, even if the conflicting record expired for use. Session authority requires the independently verified current head for the live generation and the device's exact key in the stored roster. Receiving requires the exact live grant, and the session expires no later than its policy, grant and roster deadlines. The host and current-directory providers and network provisioning remain separate gates. This bootstrap accepts v2 genesis through the authenticated observation path and requires explicit continuity for existing histories.

### Manager observation of the Relay authority checkpoint

The private Server and Manager exchange authenticates a fresh challenge and response with separate HMAC domains. Both bind the exact project, Relay, generation, Server runtime, authority revision, operation and digest. Manager checks its independent record and compatible Server artifact under its host lock. A pending transition or mismatch with the committed checkpoint is refused. Both sides bound the exchange by a five-second prototype window and retain a process-local monotonic deadline. Server matches a verified result against the current runtime and host checkpoint.

This is an authenticated observation of the committed checkpoint. A production adapter needs a private local channel, secure in-memory key handoff and a separate fence for operations overlapping a later transition. No key is stored in the Server volume or backup by the observation path.

### Checkpoint of Server authority data

The private Server writer recomputes a bounded, ordered digest over the Relay schema, grants, membership bindings and revocations, scoped friend codes and uses, and signed roster records. A stored revision alone cannot pass when its underlying authority data differs. A new genesis can only be anchored on empty authority state under an explicit host provisioning decision.

To prepare a successor, Server computes the proposed digest in a writer transaction and rolls it back. Once the exact successor is confirmed by Manager, Server reruns the deterministic mutation and commits the changes and checkpoint together. A live host observation is compared with the data again using the same writer snapshot as the Relay operation. Queue publications, broker data and cleanup have their own reconciliation path. Before enabling Relay, the runtime still needs an authenticated prepare/finalize transport and a reconciliation path for Community changes made while Manager is unavailable.
