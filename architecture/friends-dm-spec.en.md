# PawTalk Friends and DM Relay specification

[Русский — canonical specification](friends-dm-spec.ru.md) · [Implementation ledger](friends-dm-implementation.en.md) · [Historical backlog](../docs/future-ideas.en.md)

The owner approved product requirements В1–В155, including later clarifications. Implementation continues; the [delivery plan](friends-dm-delivery-plan.en.md) tracks current acceptance. The working name PawTalk Relay Network (PRN) is optional in the UI. The historical starting point is ideas 001–002 in the November 15, 2026 snapshot. Keep IDEA-003 and the IDEA-002 research on strengthening keys with server secrets in the backlog. [PawTalk repository](https://github.com/IlyaRusskikh/PawTalk) · [Historical FUTURE-IDEAS.md](https://github.com/IlyaRusskikh/PawTalk/blob/a1e1688cec443363825ba0988951d545fcf380ce/docs/FUTURE-IDEAS.md)

## How to use this specification

The В numbers are stable identifiers for approved requirements. The original option letters are retained for traceability. В39–В48 supersede the shared-community restriction in В1, В4 and В22. В40 clarifies В5, В75–В78 clarify limits and inactivity, and В136–В155 define technical acceptance. All sections are required apart from explicitly deferred features and provisional values. Claims of implemented guarantees require evidence. Preserve the Community API and existing UX, apply the companion DEVELOPMENT-STANDARD, and preserve published releases. Refer material conflicts to the owner for a decision.

## A. Foundations (В1–В16)

- **В1 А.** Use relay servers with transport separated from data formats and E2EE. Defer P2P, exchange of user IP addresses, federation and server-to-server mesh. Support authorized external relays under В39.
- **В2 Б.** Allow friend requests from a member profile, by public ID when a route is known, or from a signed card. Keep discovery free of global nickname search and a central directory.
- **В3 А.** Require mutual consent. Before friendship, permit only limited requests and necessary protocol control information.
- **В4 Б (clarified by В39).** Friendship and history are independent of community membership. Outgoing packets wait for recovery if all authorized routes are unavailable. Independent relays are permitted.
- **В5 Б.** The administrator's policy controls relay access. Default to members only and enable external access separately under В40.
- **В6 Б.** A temporary self-host supports a RAM relay. Prefer persistent storage when otherwise equivalent. Stopping a temporary host loses its queue. The Client retains its outgoing data.
- **В7 В.** Select an available relay automatically, with manual preference and per-route blocking.
- **В8 В.** Use one route by default, bounded retries and fallback on failure or a long acknowledgment delay, and deduplication.
- **В9 В.** Bound the background connection pool and reuse authorized streams where safe. Avoid a WebSocket per friend.
- **В10 Б.** Devices own the history. The relay holds a temporary queue.
- **В11 Д.** Operators configure TTL, with a 30-day default. Expiry preserves the sender's local history.
- **В12 Б.** Use verified client-side E2EE, independently of community keys. Endpoint devices generate the secrets.
- **В13 Б.** Trusted devices share one friend list and synchronize conversations. The contract must be portable to future platforms.
- **В14 В.** Implement the full applicable feature set of the existing text chat (В100–В101), including features beyond text messages.
- **В15 Б.** Defer private calls and screen sharing in DMs. Preserve existing community calls and screen sharing.
- **В16 Б.** Support one-to-one conversations. Group DMs are deferred.

## B. Friends and global profiles (В17–В38)

- **В17 Б.** Use one cryptographic identity without login, phone or central account. Audit the suitability of the existing root key. A server-side profile merge is insufficient proof of global ownership. Require an explicit basis for importing trust.
- **В18 Б.** Global names and avatars are independent of server names and avatars. Renaming a server profile leaves the global name unchanged.
- **В19.** Provide a nickname, avatar, description, user status, public ID and friend code. Respect field optionality.
- **В20 В.** Display an abbreviated ID and copy the full unique cryptographic ID or code. Use the full identity for security decisions.
- **В21 Б.** Add friends from visible member lists, profile cards, messages, the voice roster or a dedicated form. Keep hidden members private.
- **В22 Б (clarified by В43–В46).** A signed contact card contains its version, public identity, selected relay addresses, IDs and verifiable TLS identities, and limited friend-request permissions. Exclude channel secrets and private keys. The card can be shared outside PawTalk. Keep bearer codes out of logs. The revocable code is distinct from the stable ID.
- **В23.** Deliver offline requests through an authorized intermediary's encrypted queue.
- **В24 В.** A request lasts up to 30 days, bounded by queue and grant expiry. Code expiry preserves any friendship already established.
- **В25 Б.** Verified crossed requests establish friendship idempotently. Reject replay and stale events.
- **В26 Б.** Pin identity on first contact and offer fingerprint or safety-code verification. Explain TOFU and the risk of first-contact substitution without independent verification. Surface unfamiliar key changes and require verification.
- **В27.** Provide online, away, do not disturb, invisible, offline, and status unavailable. Show invisible users to others as offline or unavailable according to policy, without revealing that they chose to hide.
- **В28 Б.** Aggregate verifiable, fresh activity from trusted devices over authorized routes. Manual invisible and DND take priority. Distinguish missing data from offline.
- **В29 Г.** Current-community visibility is configurable and defaults to a shared community when permissions allow. Keep hidden channels and other users' servers private.
- **В30 Г.** Last activity visibility is configurable. By default, share it with friends when supported by reliable data. Respect invisible mode.
- **В31.** Provide Online, All, Pending (incoming and outgoing), and Blocked tabs, with search.
- **В32 Б.** Pin favorites. Defer user-defined groups.
- **В33.** Local aliases are visible only to the user's own trusted devices.
- **В34 Б.** Removing a friend ends authorization for new DMs and preserves history. A new request is permitted unless blocked.
- **В35.** Blocking ends friendship, requests and new DMs, and hides global status. Enforce it by global ID across relays. Preserve old history and server roles. Avoid promising that blocked people disappear from shared channels.
- **В36 В.** Request policy offers visible members of shared communities, by code, or nobody. The first is the default. An explicitly shared code also permits requests under В39–В45. Resolve conflicting interpretations with the owner and keep public ingress closed.
- **В37 В.** Keep the friend list private and off the relay. Operators can see necessary interaction metadata, so avoid anonymity claims.
- **В38 Б.** With consent and permission, the card shows only verified shared communities. Exclude mutual friends and full server lists.

## C. DM Relay and broker (В39–В53)

- **В39 Б.** Support shared servers and authorized relays from either participant without requiring community membership. Two users without a shared community can communicate without server-to-server forwarding.
- **В40.** Offer disabled, members only, and members plus authorized external users. Default to members only. Expose controls in Manager and the administrative Client UI with host privileges kept separate.
- **В41 В.** Allow messenger-only usage without membership through a friend's authorization or a dedicated administrator relay invitation.
- **В42.** Use an isolated DM Relay principal and session, proof of key possession and separate scopes. Exclude channels, roles, member lists, community keys and roster enrollment. Enforce request and DM limits on the server.
- **В43 В.** Include only user-selected, policy-authorized relays in a card. Provide a separate per-server setting for disclosure and use. Keep the full membership list private.
- **В44 В.** Friend codes are revocable, limited by TTL and use count, and default to seven days. Distinguish them from the permanent ID and 30-day requests. The server-bounded capability cannot authorize messages to arbitrary profiles.
- **В45 Б.** When friendship is accepted and relay policy permits, grant both friends send and receive access. Check quota and issuer authority. One relay is sufficient.
- **В46 Б.** Sign, encrypt end-to-end and version route updates. Verify the server and access. If every route is lost, exchange a new card outside PawTalk. Guard against unsafe network addresses and hidden requests.
- **В47 Б.** Leaving or being banned revokes membership-based access and dependent grants. Independent administrator authorization may remain valid.
- **В48 Б.** If all relays are lost, retain a durable local queue, retry on recovery, and show the state. Keep P2P disabled.
- **В49 В.** Choose in-process NATS JetStream in Go subject to a successful prototype. Use one internal broker interface and implementation. A failed gate blocks the dependent work and requires a decision before changing brokers.
- **В50 Б.** Isolate broker failure from community features. Report degraded state accurately and switch routes or queue locally. Keep message bodies out of SQLite fallback storage.
- **В51 Б.** When capacity is exhausted, reject new packets with an explicit error and backpressure. Preserve already accepted packets.
- **В52 Б.** Store large attachments as ciphertext in separate temporary file storage. Keep broker references and packets bounded. Verify authorization and integrity and cover resume, TTL, quotas, cleanup and safe coordination of lifecycles.
- **В53 Б.** Keep per-message routes out of the ordinary chat. Conversation diagnostics show availability, current and fallback relays, latency to the relay itself, queue state and errors.

## D. Network expansion, E2EE and devices (В54–В74)

- **В54 Б.** Share acquired relay access with another friend only when it explicitly permits delegation. Further delegation defaults off. Use separate grants, with depth, quota and TTL limits checked atomically. Avoid transitive bearer access.
- **В55 Б.** Exchange routes on friendship, changes and periodic reconciliation. Send signed versions or deltas and avoid sending the full list with each message. Resilience depends on permissions at both endpoints and independent, reachable relays. Avoid claims of mesh or unbounded growth.
- **В56 В.** Use a verified asynchronous ratchet with distinct message keys, guided by Double Ratchet and Sesame. Limit forward-secrecy and post-compromise-security claims to the chosen, verified protocol.
- **В57.** Generate private keys and secrets on endpoints. IDEA-002 server secrets remain research backlog.
- **В58.** Apply E2EE to text, attachments, media, reactions, quotes, edits, deletions, polls, checklists, profile exchange, presence, typing and read events, routes, and synchronization. Exceptions are minimal external metadata and explicitly exported contact cards or reports. A signature alone provides no confidentiality.
- **В59 Б.** An unexpected change to a pinned identity blocks sending until verified. Routine signed enrollment of a new device preserves the identity.
- **В60 Б.** Sign and version device lists and checkpoints, reject known rollback and forks, and reconcile across independent relays. A previously unknown newer version may be withheld undetectably. Describe the limits of freshness and revocation.
- **В61 Б.** Fail closed on signing or encryption errors and retain drafts or queued items. Plaintext fallback is forbidden.
- **В62 Б.** Give each device distinct keys and verifiable global identity membership. Keep device private keys unique and separate key purposes and contexts.
- **В63 Б.** Use QR or code linking with trusted-device confirmation, mutual authentication and replay protection. Recovery is a separate flow.
- **В64 Б.** Keep global linking separate from existing server linking. Preserve its behavior and trust boundaries.
- **В65.** Synchronize friends, blocks, requests, history, read state, profile, favorites, aliases, privacy and relays through a separate E2EE path between the user's devices.
- **В66 В.** Choose whether to transfer older history during linking, enabled by default. Exclude active ratchet sessions from the transfer. Verify trust and export integrity separately.
- **В67 В.** Atomically enforce at most 10 active devices per global profile and bound fanout.
- **В68.** List device names, activity, linking and revocation globally. After verified revocation, stop creating packets for the device and close its sessions and access. Prior copies remain with the recipient and notification can be delayed by network isolation.
- **В69 Б.** Give the user control of a strong global identity recovery code. Specify the root key, compromise and recovery model and protect the code in storage and display, including keeping it out of logs.
- **В70.** The code recovers the identity. Recover history and friends from a trusted device or encrypted backup.
- **В71 Б.** Support import and export of a local encrypted backup. Defer automatic server archives. Import excludes live session state and preserves device and grant revocations.
- **В72 Б.** Encrypt the local database and protect its key in the OS keystore. Cover history, outbox, attachments, thumbnails, search index, ratchet state, temporary files and backups. Keep plaintext out of renderer storage and logs. Unlocked or compromised devices can read data.
- **В73 Б.** Offer an optional PawTalk lock through Windows Hello, off by default: the OS-configured system PIN, biometrics, or another supported OS method. EAR-16, reaffirmed by the owner, excludes a separate PawTalk PIN; the system PIN is not a database key. Verify actual platform support and make capability claims accordingly.
- **В74 Б.** Losing all devices and recovery material requires a new identity and adding friends again. Root compromise requires explicit identity replacement and re-establishing trust.

## E. Quotas, delivery and synchronization (В75–В94)

- **В75 Б.** Enforce a hard limit on unique global profiles with active access. Each profile uses one slot regardless of devices. Limit connections separately. Count atomically at grant issuance and activation, including concurrent grants.
- **В76 Б.** Set a total limit and reserve slots for community members. External access cannot consume the reserve.
- **В77 Б.** Expire inactive access automatically after a configurable period, defaulting to 90 days. Record issuance, latest successful authorized connection or heartbeat, send and receive activity, authorization basis, expiry and usage. Avoid pinging user IP addresses. Inbound traffic from third parties cannot renew a slot indefinitely. Allow bounded processing of accepted items before releasing the slot. Keep a limited revocation-reason log. Preserve friendship and history.
- **В78.** Bound total profiles, grants per issuer, delegation depth and TTL. Support disabling delegation. Handle issuance, expiry and revocation races atomically. Enforce resource quotas separately from the profile limit.
- **В79.** Select routes using preference and valid authorization, health, known recipient reachability, queue durability, available resources, RTT and delivery history. A ping alone is insufficient.
- **В80 Б.** Keep the selected route sticky with hysteresis. Switch on failure or significant degradation and avoid flapping.
- **В81.** Show queued, sending, sent (broker or relay acknowledgment), delivered (at least one trusted device confirmed durable storage), read, and undelivered. Distinguish in-memory acceptance from durable acceptance. Broker acknowledgment cannot establish delivery.
- **В82 Б.** Use stable unique IDs for logical messages and device envelopes. Deduplicate at the relay and on the Client across routes. Retry the same prepared ciphertext without advancing the ratchet again. Persist outbox and ratchet state transactionally, and persist inbox, deduplication and receipt state transactionally. Bound skipped keys and the replay window.
- **В83 Б.** Send separate packets to all active recipient devices with bounded fanout. Report delivery in the UI once one device confirms. Track the others independently.
- **В84 Б.** Remove a packet after a verified durable-storage acknowledgment from its addressed device, or on TTL expiry. A socket write is insufficient. Clean up copies on other relays after a valid receipt or expiry. Never manufacture an acknowledgment.
- **В85 Б.** After TTL expiry, keep the local message and allow manual retry. Bound server retention. Recheck current devices before retrying after revocation or key change. Exclude revoked devices when retrying old envelopes.
- **В86 Б.** Use logical sequences, causal links and deterministic tie-breaking. Timestamps alone are insufficient, and a global total order would require coordination. Process later messages despite gaps and bound the event buffer.
- **В87 Б.** Bound the active connection pool and schedule fair checks of other queues with TTL in mind. Avoid per-friend connections.
- **В88 Б.** Use backoff with jitter, bounded retries and reconnect-storm protection.
- **В89 Б.** Configure read receipts globally and by conversation, on by default. When disabled, report delivery only.
- **В90 Б.** Make typing indicators configurable and enabled by default. Use short-lived E2EE events outside the durable queue.
- **В91 Б.** Use signed or authenticated E2EE edit and delete events. Verify authorship and permitted semantics. Bound processing for events that precede their original message. A remote copy may survive deletion.
- **В92 Б.** Synchronize the user's devices over relays with a separate protected protocol and without a central server.
- **В93 Б.** Version events, resolve conflicts deterministically and use tombstones. Prevent stale devices from resurrecting blocks, revocations or deletions. Local-clock last-write-wins is insufficient for security decisions.
- **В94 Б.** Synchronize text and thumbnails and fetch originals on demand. After TTL expiry, request the original from a trusted device that holds it. Mark it unavailable if no copy remains.

## F. UI and chat (В95–В114)

- **В95 Б.** Place the main PawTalk button above the server list and use it to open personal space outside communities.
- **В96 Б.** Open the last conversation if available. Show the friend list on the first visit.
- **В97 Б.** Sort by latest message, put favorites first and offer an unread filter.
- **В98.** Preserve voice, screen sharing and existing controls during navigation. Keep the shared voice connection panel available.
- **В99 Б.** Use the existing text channel design and reuse its components. Exclude a new bubble UI and preserve unrelated screens.
- **В100.** Cover applicable existing chat features from the baseline, including text and Markdown, photos, video, galleries, files, voice messages, GIFs and emoji, quotes and replies, edits and deletion with the existing Shift shortcut where applicable, polls, checklists and attachment uploads. Keep server roles out of DMs. Treat React and the renderer as untrusted for cryptographic operations.
- **В101 Б.** Represent polls and checklists as E2EE events and Client state. Relays cannot decrypt them. Define conflict and timing semantics. Server-guaranteed closure would require trusted coordination. Anonymous polling has no meaningful semantics in a one-to-one conversation. Obtain owner approval for material semantic changes.
- **В102 Б.** Search locally within a conversation and across DMs. Keep plaintext queries off relays.
- **В103.** Filter by sender, date, text, images, video, files and links.
- **В104 Б.** Let both friends manage shared pins and maintain private bookmarks.
- **В105 Б.** Hide a conversation while preserving history. A new message returns it to the list unless the contact is blocked or removed.
- **В106 Б.** Support deleting individual messages and clearing local history, with an option to synchronize the clear across the user's devices. Preserve the other person's history. Tombstones prevent cleared data from reappearing.
- **В107.** Deduplicate unread counts on the main button, conversation, and taskbar and tray where supported. Synchronize read state.
- **В108.** Offer all notifications, silent, disabled and temporary mute, globally and per conversation. Respect DND and OS settings.
- **В109 Б.** Offer full previews, name-only previews and generic new-message alerts. When PawTalk is locked, hide contents, including in OS previews.
- **В110 Б.** Use available OS APIs for open, mark read and quick reply. Respect the app lock and E2EE. Show unavailable actions explicitly.
- **В111 Б.** Fetch thumbnails automatically and originals as needed, subject to settings and limits.
- **В112 Б.** Generate optional link previews on the sender and transmit them through E2EE. The recipient must not automatically contact the site. Protect against SSRF, unsafe content, redirects and IP disclosure through remote media. Avoid loading arbitrary URLs from messages.
- **В113 В.** Encrypt local drafts and offer optional synchronization.
- **В114.** Integrate global profile, friends and privacy, relay, devices, security, data and storage, and notification controls into existing settings. Follow repository guidance for RU/EN, both themes, sizes, keyboard and focus, and reduced motion.

## G. Administration and operations (В115–В135)

- **В115 Б.** Support Windows and Linux Manager and the Client administrative UI. Keep system quotas, paths and files host-only. Preserve current CLI, TUI and Desktop contracts.
- **В116.** Separate rights to view the relay and users, manage grants, invitations and policy, and view audit. Provisional names are `dm.relay.view`, `dm.relay.users.view/manage`, `dm.relay.invites.manage`, `dm.relay.policy.manage` and `dm.relay.audit.view`. Align with API 3 and check rights in the backend and UI.
- **В117.** Provide operational metadata covering profile counts, IDs, devices and connections, last activity, resource usage, grant provenance and TTL, pending items and errors. Keep DMs, friend lists and other users' keys private. Host operators can observe network metadata.
- **В118.** Support changing expiry, revocation that allows a new grant, and relay bans that prevent recurrence until lifted. Close sessions as applicable and check authorization on every access.
- **В119 Б.** Community and relay bans are independent. Revoke membership grants on a Community ban and offer a separate relay ban in the UI. Independent grants remain subject to policy.
- **В120 Б.** Cascade revocation through dependent grants unless there is an independent valid basis. Record provenance, reject cycles, enforce the parent's TTL and rights, and handle multiple bases transactionally.
- **В121.** Provide Home, Standard and Extended presets plus manual configuration. Provisional values are 50/200/1,000 profiles, 25/100/500 connections, 2/10/50 GB of attachments, 128/512/2,048 MB of queue space and TTLs of 14/30/30 days. Confirm capacity with load tests and record safe defaults and the reasons for changes.
- **В122.** Set global and individual quotas for profiles, connections, queue and packet sizes, attachments, bandwidth, request rates, concurrent uploads, invitations, prekeys and cryptographic fanout. Protect RAM, CPU and disk. Enforce authorization independently of rate limits.
- **В123 Б.** Prioritize Community features. Restrict relay uploads and new grants before Community voice or chat degrades. Preserve bounded processing of acknowledgments and small packets where safe.
- **В124 Б.** Set fixed ceilings and adaptively tighten limits under RAM, CPU or disk pressure with hysteresis. Stay within manually configured caps. State the limits of DoS protection.
- **В125 Б.** Preserve existing grants when a limit drops and withhold new ones until usage is below the threshold. Support manual cleanup by activity and display over-limit status.
- **В126.** Rate-limit new requests by profile, device, IP and relay. Account for NAT and avoid IP-only limits.
- **В127 Б.** Limit bulk identity creation through verifiable grants, issuer quotas and authentication attempt limits. Use no central registration.
- **В128 Б.** Offer local blocking and voluntary reporting to a specific relay operator, with user-selected data. Require explicit consent to disclose conversation data and leave handling to the selected relay operator.
- **В129.** Offer a local relay denylist, route removal and an option to disable automatic additions. Preserve friendship when these controls are used.
- **В130 Б.** Automatically accept valid authorized relays from trusted friends, with an option to disable this. Verify the signature, TLS identity and ID, capability and network address safety before sending secrets. Block automatic access to loopback, private, link-local and metadata endpoints and guard against DNS rebinding. Design an explicit user-initiated LAN flow separately while preserving pinning.
- **В131 Б.** Embed the broker without a public NATS port and use only the existing HTTPS and WebSocket API. Keep broker credentials off the Client.
- **В132 Б.** Manager coordinates backups of the queue, SQLite and attachments. On restore, verify TTL, integrity, grants and revocations, and deduplication state. Fail closed or quarantine if rollback cannot prove that authorizations are current. Document the freshness limits of old backups.
- **В133.** Support pausing ingress while delivering accepted packets, stopping while preserving persistent queues, and wiping and disabling with explicit confirmation. Report state and fallback accurately.
- **В134.** Rotate and expire logs for starts, failures, quotas, grants, authentication abuse, aggregates and adaptive measures. Exclude bodies, keys, codes and unnecessary conversation correlation.
- **В135.** Warn in Manager and the administrative UI about user quotas, disk, load and broker failure. Offer configurable thresholds and notification coalescing. Chart measured values only.

## H. Implementation, compatibility and acceptance (В136–В155)

- **В136 Б.** Use an independent, versioned DM Relay API and capabilities, with separate endpoints from Community chat. Replacing API 3 with API 4 requires owner approval.
- **В137.** A new Client with an older supported Server retains ordinary functionality and excludes incompatible relays from selection.
- **В138.** An older supported Client with a new Server retains ordinary functionality. Existing unsupported combinations remain unsupported.
- **В139 Б.** Make migrations and storage additive. Preserve profiles, roles, channels, messages, keys and configuration. Cover crash recovery and rollback.
- **В140.** Preserve settings and servers. Derive global identity from the current root only after audit. Offer name, avatar and recovery setup. Leave friend additions to the user and preserve memberships without requiring rejoin.
- **В141.** Preserve transactional Manager update, backup and rollback. Rollback must preserve revocations and must never resurrect superseded cryptographic state or deleted packages. If safe recovery cannot be proved, explicitly fail or quarantine and refer the decision to the owner.
- **В142 А.** Implement Windows Client, Go Server and Windows and Linux Manager. Defer PWA, iOS and Android.
- **В143.** Keep formats, protocol, friendship, synchronization and route selection platform independent. Use adapters for storage, cryptography, transport, notifications and background activity. Keep Electron IPC outside the wire protocol.
- **В144.** Future Trusted Web can use multiple relays. The self-hosted web Client is limited by its own server policy. Assess browser TLS, identity, storage and background constraints separately. Browser implementation is deferred.
- **В145 Б.** Choose a supported cryptographic library after reviewing its license for AGPL compatibility, API and update path, official test vectors, supply chain, size and target platforms. If no library qualifies, block dependent work and avoid a custom protocol. Production dependencies require agreement under AGENTS.md. NATS is conditionally selected, with exact versions and additional dependencies to be presented.
- **В146.** Before production integration, prototype in-process NATS with no public listener, RAM and disk modes, TTL, acknowledgments, quota rejection, crash restart, binary size and RAM use on Windows and Linux x64 or arm64 as supported. Verify durability, including fsync and power-loss limits. A failed or unverifiable critical guarantee blocks integration.
- **В147.** Across SQLite, JetStream and files, use idempotent operations, a journal or transition states, post-crash reconciliation and orphan cleanup. Check grants on every delivery. Acknowledge only after the required state is committed and avoid double charging quotas. Design a failure matrix and make no assumption of distributed atomicity.
- **В148.** For the multi-relay prekey and device directory, ensure consistency, signed versions and expiry. Reserve and consume one-time keys across independent relays without unsafe reuse. Choose a verifiable design that preserves the protocol's guarantees without assuming synchrony. Require security review before proceeding.
- **В149.** Threat-model malicious relays, key substitution and concealment, rollback and forks, replay and acknowledgment forgery, reordering and dropping, false presence, malicious addresses, oversized and malformed data, revoked devices, crashes, collusion and metadata leakage. E2EE leaves availability, anonymity and compromised-endpoint protection outside its guarantees. Verify the model before production.
- **В150 Б.** Share chat components with separate history, authorization and delivery adapters. Keep refactoring targeted and preserve existing UX and Community semantics.
- **В151.** Track nine milestones and their acceptance criteria. (1) Audit the baseline, historical backlog, contracts and threats. (2) Validate NATS, cryptography and the local database. (3) Implement global identity, devices and recovery. (4) Implement relay, grants and quota. (5) Implement friendship, routes and presence. (6) Implement E2EE delivery, queues and synchronization. (7) Implement UI, chat and notifications. (8) Integrate Manager, backup and observability. (9) Conduct integration, security, regression and load checks and update documentation. Use a dependency DAG and parallelize independent work after the relevant contracts are agreed. Each block has acceptance criteria and tests.
- **В152 Б.** Make reversible engineering decisions independently. Refer product, security, compatibility and dependency decisions and material tradeoffs to the owner. Apply previously approved requirements.
- **В153.** Work on a separate branch under AGENTS.md, fetch main, preserve the worktree and make meaningful commits. Preserve published artifacts. Obtain explicit approval before a PR, merge, tag or publication. Push only within repository rules and authorization.
- **В154.** Maintain a durable implementation plan in the repository covering every identifier В1–В155, its status, owner, dependencies, files, test and result, plus decisions and blockers. Keep RU and EN versions separate and update them at each milestone. Keep `CONTINUE.md`, personal data and raw logs out of Git.
- **В155.** Complete the acceptance matrix below. Distinguish mock and local evidence from native and external results. Leave the Goal open while mandatory checks are outstanding. Mark unavailable checks blocked and record concrete manual verification instructions.

## Acceptance matrix (В155)

| Group | Minimum scenarios and evidence |
| --- | --- |
| Identity/friends | First-contact trust and verification, offline and crossed requests, decline, revocation and blocking, expiry and replay. Verify that there is no central registration and hidden profiles stay private. |
| Relay auth | Two clients without shared membership and a relay-only client. Deny Community access. Verify scoped grants, invitation quotas, concurrent claims for the last slot, delegation depth and cycles, cascade and independent authorization, bans and leaving, inactivity and slot release, and handling of stale grants on restore. |
| E2EE | Official library vectors, key substitution, known rollback and forks, multi-relay prekey races, device revocation, malformed packets, forged acknowledgments and fail-closed behavior. Verify absence of plaintext and keys in relays and logs. Explain why an unknown newer version being withheld may be undetectable. |
| Devices | QR and code linking, ten-device limit, concurrent changes, revoked devices, device loss, backup and import, optional history transfer, no live-session copying, sync conflicts and prevention of resurrection. |
| Delivery | Two independent relays, offline delivery, crashes before and after publish or acknowledgment, failover, duplicate, out-of-order and replayed packets, per-device acknowledgments, TTL and retry, expiry and quota errors, no-route state, RAM self-host loss and queue cleanup. |
| Media | Encryption, sizes and quotas, interrupted and resumed uploads, integrity, orphan cleanup, expiry, on-demand sync, missing copies and link previews without receiver requests. |
| UI | All applicable baseline chat features and DM features. Preserve Shift-delete, menus, shortcuts, voice and screen sharing. Verify notifications, read state, drafts, lock, RU/EN and both themes, keyboard and focus, and actual Electron and native behavior. |
| Load | Measure RAM, CPU, disk and network, broker and queue growth, concurrency, reconnect storms, rate limits and resource priority during voice and screen sharing. Validate presets and agree on material adjustments with the owner. |
| Operations | Native Windows, Linux Compose x64 and arm64 where supported, temporary hosts, Manager GUI, TUI and CLI, backup, restore, restart and rollback, absence of extra public ports, health and metrics, and broker failure isolation. |
| Compatibility | Supported old and new combinations, additive migration without rejoin, exclusion of older incompatible Servers as relays, full existing Community regression and release integrity. |
| External network | At least two physically independent clients on independent networks and several independent relays. Verify offline scenarios, failover, attachments and concurrent voice. Report physical hardware, actual VPS and container, CI and mock evidence separately. Record manual checks as pending if unavailable. |

Open technical decisions include the exact cryptographic library and adapter, safe multi-relay prekeys, the global root, recovery and revocation, local database and backup protection, scope, freshness and restore, measured limits, and NATS retention and acknowledgment mapping. Material tradeoffs require an owner decision, with External Architecture Review as described in the companion standard. Research must preserve the approved scope. A failed gate blocks the dependent production work. Report the gate and continue independent work.
