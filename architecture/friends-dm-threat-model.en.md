# Friends and DM Relay threat model

[Русский](friends-dm-threat-model.ru.md)

The source audit describes baseline `762dc7c`. The evidence review covers the working branch through `27c1628`. Production qualification and independent review remain open.

## Existing identity and recovery

| Source evidence | Consequence for Friends and DM Relay |
| --- | --- |
| [MembershipClient.identity](../apps/client/windows/electron/membership-client.cjs#L398) generates separate 32-byte Ed25519 seeds for the profile root and device and stores both in one installation-wide credential. The full profile ID is the SHA-256 digest of the raw root public key. The root certifies the community device. | The existing signing root can identify this installation, subject to proof of possession. Its certificate has no global device roster, revocation or recovery state. A community device certificate cannot enroll a DM device. |
| [API 2 signed requests](../apps/client/windows/electron/membership-client.cjs#L525) disclose the profile public key and device certificate. [API 3 invitation redemption](../apps/client/windows/electron/membership-client.cjs#L1028) discloses the same profile public key and signs the invitation frame with the root. | Publishing that key or its digest in a contact card would let community operators correlate it deterministically. A DM recovery design that copies or makes the community root user-exportable would also extend the exposure of community signing authority. |
| [API 2 linking](../apps/client/windows/electron/membership-links.cjs#L100) transfers the server's encrypted shared content secret and uses signed community linking. [API 3 device binding](../apps/client/windows/electron/membership-client.cjs#L1157) binds its challenge to the server, cutover, profile and approver. | Linked profiles and devices express community-scoped authority. They are insufficient evidence to migrate Friends trust or disclose contacts. |
| [Existing recovery derivation](../apps/client/windows/electron/protected-migration-recovery.cjs#L22) binds recovery keys to the server, profile and purpose. [Protected recovery](../apps/client/windows/electron/membership-client.cjs#L1672) verifies server trust and enrolls the current device against that server's policy. | Existing recovery codes restore an authorized path into a specific community. They cannot reconstruct the installation-wide signing root or establish global recovery. |
| The [legacy credential store](../apps/client/windows/electron/credentials.cjs#L6) uses [Electron OS encryption](../apps/client/windows/electron/main.cjs#L323). Its queue serializes operations in its process. Its `required` read option distinguishes unavailable secure storage from a missing credential. | Use fail-closed storage behavior for DM. This source inspection establishes neither multi-process transactions nor a durable encrypted database. Verify native storage binding, key custody and crash behavior separately. |

**Approved direction for В17, В62–В74 and В140.** Friends has a separate root and independent device credentials. A recovery code restores the Friends identity. Local authority is established separately from verified device and roster evidence. The verified recovery path introduces a fresh device and store after an existing trusted writer authorizes the successor. Recovery with no verifiable writer or current roster remains open. See [EAR decisions and acceptance](friends-dm-acceptance.en.md).

Preserve current community credentials, effective profile IDs, membership
linking and recovery, voice, screen sharing and text behavior across upgrade
and downgrade. Device revocation and identity changes act in the trust
domain that authorizes them. A user-confirmed, scoped association may help
start a friend request from an eligible community profile once its authority
and disclosure rules are verified. Community membership never establishes
friendship or grants DM history access by itself.

## Trust boundaries and abuse cases

Assets include the identity root, per-device secrets, recovery material,
ratchet state, decrypted history and search artifacts, pending outbox and
authorization state. Assume untrusted contact cards, relays, other users and
their devices. An unlocked compromised local endpoint can read data available
to that device. Community operators and relay hosts can observe metadata
needed to operate their own services, including timing and connection data.

| Boundary | Required controls and evidence |
| --- | --- |
| Contact card, identity, route — В22, В26, В43–В46, В59–В61, В129–В130 | Verify the signed scope and selected endpoint's identity before sending proofs or credentials. Bound untrusted inputs. For automatic routes, enforce address policy on actual connection targets and across resolution or redirect changes. Explicit LAN flows require their own user consent and pin checks. Verify first-use fingerprint comparison, unexpected key changes, known rollback and address rejection. |
| Admission, friendship and grants — В3, В25, В35–В37, В42, В44–В47, В54, В75–В78, В116–В120, В126–В127 | Use distinct relay principals, credentials and scopes. Bind invitations and grants to recipient, action, expiry and allowed delegation. Check authority, friendship or request eligibility, provenance, bans and quotas at the relevant state transition and current access. Check that leave and ban affect derived rights and preserve independently valid rights where policy permits. Verify that a relay credential cannot act on Community resources and that concurrent issuance cannot oversubscribe a slot. |
| Device changes and recovery — В60, В62–В74, В92–В93 | Authenticate both endpoints, bind confirmation to the enrollment, reject reused or stale operations and enforce the ten-device limit atomically. Persist verified device heads and tombstones. Compare independent views and reject known regression or equivocation. Recovery restores identity under the approved model. History transfer requires its own authenticated path. Imports must preserve revocations and create fresh sessions for the new device. Verify lost-all-devices, compromised-device, compromised-root and stale-backup cases. |
| Encryption, delivery and queue — В49–В52, В56–В61, В81–В85, В91 | Require a maintained, approved E2EE dependency with primary-source specifications and official vectors, plus evidence for safe concurrent prekey use across relays. Verify device-addressed receipts against durable inbox commits. Keep ratchet state and outbox or inbox records transactionally consistent under retries and crashes. Prove rejection of malformed or unexpected content without plaintext fallback. Broker acceptance indicates only its measured persistence class. |
| Local data and UI — В58, В65–В73, В134, В150 | Keep keys and signing actions within the trusted client service. Use purpose-scoped IPC with sender and argument checks. Verify encrypted database, journals, search artifacts, thumbnails, temporary files, backup and key storage on the target OS. Review clipboard, notifications, diagnostics and lock handling for unintended disclosure. Verify the optional PIN or OS biometric lock on the target platform and keep database key strength independent of the PIN. Verify that secrets, capabilities and message bodies are absent from logs and the relay receives ciphertext. |
| Relay operations and restore — В50–В52, В115–В125, В131–В135, В141 | Keep the broker private to the Go process. Bound CPU, memory, storage and attachment work, and confirm that Community voice and chat continue under relay overload and broker loss. Bind temporary encrypted attachments and cleanup to verified queue state. Exercise Manager restore against a revoked grant or device, with quarantine when authorization freshness cannot be established. |

## Evidence on the working branch

| Threat | Exercised control and remaining limit |
| --- | --- |
| Identity substitution, forged device trust and old device reactivation | E-417, E-421, E-424 and E-427 cover independent DPAPI credentials, signed enrollment, recovery and writer transfer in Windows fixtures. E-433 covers a verified offline revocation and reopen in the local device view. A relay can hide a newer roster, and locally unknown revocations may take effect later. The installed setup and no-trusted-writer recovery remain open. |
| Replay, forged receipts, missing or reordered delivery | E-124 and E-139 exercised exact packet replay, receipt authentication and durable storage with two local Relay fixtures. E-441 exercised an expired, never-submitted copy, an explicit retry and acknowledgements from two devices. A lost submission result remains uncertain. Independent hostile infrastructure and arbitrary reordering remain outside this evidence. [Prekey policy](../agents/decisions/018-first-session-prekeys.en.md) |
| Restored grants, duplicated hosts and unauthorized operators | E-444 exercises confirmed Linux generation reset in signed isolated Compose. E-449 exercises read-only Windows proposal verification against a stopped, pinned room. Windows payload retirement and installed service privileges remain open. A complete rollback or clone including every local trust record can require an independent freshness or fencing source. [Recovery policy](../agents/decisions/019-relay-recovery-authority.en.md) |
| Cleartext outside the protected Client | E-436 exercises gated clipboard and attachments with simulated Windows lock. E-450 observes only generic strings leaving the application through the Win32 notification interface. Native package and media fixtures do not establish complete cache, crash-dump, Action Center or backup coverage. Approved production binaries, runtime dependency provenance and actual installation remain open. |
| Resource exhaustion and hidden telemetry | E-447 verifies limited bulk attachment ingress and continued short requests on local pinned HTTPS. E-448 uses fresh authenticated capacity observations in Manager and suppresses warnings for stale or missing values. Production load, disk failure, adaptive limits and application-wide telemetry review remain open. |
| False presence, correlation and untrusted routes | Separate roots remove obligatory public-key reuse. Relay hosts still see metadata needed for delivery. Colluding hosts can correlate timing, connection and repeated ciphertext where identical bytes are retried. Remote device activity remains unavailable until its publication authority is verified. Full installed address-policy coverage and independent-network privacy review remain open. |

## Guarantees and production gates

A malicious or isolated relay can withhold a newer device list, revocation or
route update. Agreement among reachable relays cannot prove the absence of a
withheld update. Verify revocation enforcement after the client obtains trusted
revocation evidence. Previously delivered data remains with recipients.
Metadata minimization, freshness indicators and measured resource bounds
define the supported claims.

Before enabling production behavior, review the identity and recovery
decision, library licensing and provenance, official and negative vectors,
multi-relay consistency, native local-storage evidence, embedded JetStream
durability and resource tests, compatibility and migrations. Exercise the
[repository verification routing](../agents/testing/README.md) with the В155
matrix, recording synthetic, integration, native and independent-network
evidence separately. Submit the resulting implementation and evidence for
independent security and regression review.
