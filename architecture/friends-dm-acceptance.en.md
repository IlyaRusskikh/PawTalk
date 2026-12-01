# Friends and DM Relay acceptance plan

[Русский](friends-dm-acceptance.ru.md) · [Approved specification](friends-dm-spec.en.md) · [Implementation ledger](friends-dm-implementation.en.md) · [Numbered requirements](friends-dm-requirements.tsv)

The requirement index covers В1–В180. Its baseline is the checked working tree through `34844aa5`. It links each requirement to an accountable work area and references local evidence where the verification ledger identifies it. Consult the bilingual implementation ledger for the environment and limits of a result. EAR is tracked below in addition to the numbered requirements.

| Index status | Meaning |
| --- | --- |
| `open` | Acceptance is open and this index has no proof for that requirement yet. |
| `partial` | There is scoped implementation or evidence. The requirement has outstanding conditions. |
| `implemented-local` | The local feature is implemented and verified within its recorded scope. Installed and cross-component acceptance can still be open. |

## Work ownership

The DAG below maps the index to the working roadmap. Ownership follows the component. Each worker reserves the production and test paths it changes. Check/test routing and the final candidate procedure follow the repository rules. [Verification levels and routing](../agents/testing/README.md)

| DAG | Roadmap | Accountable area and code | Prerequisites |
| --- | --- | --- | --- |
| A0 | V1 | Lead and compatibility review. Community, public APIs and existing behavior across Client, Server and Manager. | Each baseline scenario should be run on the relevant reference and candidate. |
| A1 | C1 | Client security. `apps/client/windows/electron`, protected native storage, identity, device roster and recovery. | Approved dependencies, independently authenticated identity and current device trust. |
| A2 | R1 | Server Relay. `apps/server` and `internal/relaypolicy` broker, quotas and queues. | Selected dependencies, compatible schemas and confirmed Host authority. |
| A3 | R1 | Server and access policy. `apps/server` admissions, invitations, access and revocations. | A1 device proofs, A2 storage boundaries and explicit authorized policy. |
| A4 | C1 and R1 | Client relationship state and route selection, plus the guarded Server transport. | Current admitted permissions, same pinned peer and verified Relay identity. |
| A5 | C1 | Client transport and protected persistence with Server Relay. Text, media, receipts and own-device sync. | A1–A4 contracts and participant authorization. |
| A6 | C2 | Windows Client UI. `apps/client/windows/src`, guarded Electron operations and `shared/en.json`. | Use the C1 contracts and existing Community controls. |
| A7 | R2 | Windows and Linux Manager. `apps/manager` and Server Host integration, recovery and operations. | A2 and A3 schema/authorization, local host trust and compatible release surfaces. |
| A8 | V1 | Independent verification and release boundaries. Component test suites, installers and bilingual docs. | Integrated R1/R2 and C1/C2 candidates and approval of the remaining gates. |
| A9 | All | Lead. Keep decisions, work ownership, evidence and unresolved gates current. | The working branch and applicable repository rules. |

## Acceptance by product path

| Path | Evidence at this revision | Outstanding acceptance |
| --- | --- | --- |
| R1 Relay | Real pinned HTTPS, JetStream, admission, revocation, retries and receipts on Windows and Linux. Independent same-profile directions, ordinary EC/PQ pool claims and the native Signal handshake are verified in the harness. | Owner authorization for dependency adoption and independent user permissions, clean installed activation, limits under load, power loss and delivery with independent hostile Relay nodes. |
| R2 Manager | Staged native Windows Manager and Server, signed Linux Compose, archive/checkpoint and detached restore with quarantine. Linux TUI checked in RU and EN. The isolated Windows Supervisor verified live Server counters over a private named pipe, and both Windows interfaces display the verified projection. The exact generation reset passed in signed isolated Compose and in the standalone Windows fixtures. The installed SCM reset remains open. | Real elevated Windows SCM and Linux systemd, supported action paths, power loss and fail-closed recovery. |
| C1 Windows delivery | Real native Signal and SQLCipher using HTTP/TLS Relay, including exact retry, protected receipts and previous text/archive import. Authenticated device linking and reopens were tested. The Windows Client now saves an explicit Relay choice for a verified Paw device and starts the qualified Signal worker after both transport permissions are available. | Ordinary Client composition, production dependency and updater qualification, all required payloads, user-visible pending states, full own-device sync and eligible multi-Relay paths. |
| C2 Windows UI | Protected Paw routes, linked-device names and revocation, search across pages, conversation and attachment views are covered by scoped checks. | Verify the supplied Windows design against the final implementation, complete remaining message actions and privacy settings, and run metadata, keyboard, notification and installed-window checks. |
| V1 release candidate verification | On `b4b8c35`, the Windows build passed. All 1,663 workspace tests passed with the two test-fixture corrections from `119719f` and the native test paths enabled. The full Linux Server suite and 420 Linux Manager tests passed on `b4b8c35`, with 26 Manager environment skips. Separate native Relay scenarios ran on their recorded revisions. On `ee96683c`, the stock Windows NSIS payload was extracted and its Client passed the API 3 Community smoke with the bundled Go Server and LiveKit. Extracted executables and resources matched the unpacked build. The setup executable was left unrun and the stock manifest still omitted both qualified Friends dependencies. The stock Windows Electron baseline kept E2EE voice connected and resumed frames from the same LiveKit publication after Paw navigation. The capture source was a disposable window with synthetic content. The UI fixtures verified its keyboard controls and Community Shift-delete. On `ee96683c`, all Linux Server Go packages passed. On `920f1a3`, the Linux Manager suite had 419 passes and 26 skips, and the Windows-target Manager passed vet. Linux Server passed the full Go race suite on bf97a958, including both formerly timed-out cases at their original deadlines. The later resource-pressure changes passed native focused Windows tests and focused Linux race tests. The Linux Manager suite on 213ad491 retained 419 passes and 26 platform skips. On 788dcf76 the pinned published API 1 peer was refused before identity, and a real TLS migration retained the saved Community identity and readable legacy and protected text. Ordinary and protected Shift-delete passed in both languages. In the native API 2 media fixture, Paw navigation preserved the voice join and the same LiveKit screen publication with decoded frames. An older local archived Client separately passed protected API 3 voice and text using the same new core. A separate two-client protected API 3 fixture on 788dcf76 used the same Client bytes and a loopback-only Server binding. The authorized receiving client decoded changing WGC frames before, during and after Paw navigation. Both ends retained the same LiveKit publication SID and their original media tracks. The publishing client made no new voice join or leave request. The results describe working-branch candidates. | Security and regression review on the exact final candidate. Verify installed clean/upgrade paths and Community API 2/3, regular and Shift-delete, voice and sharing, external networks, real OS privileges, restart and power loss. Record every unavailable target explicitly. |

The supplied Manager and Paw HTML handoffs specify their layouts and interactions. R2 compares the terminal actions against the Manager handoff. C2 compares Paw navigation, dialogs and delivery states against the Client handoff. T3 preserves existing behavior and T4 runs on the complete candidate. The owner will test the delivered branch before a separate release decision.

## Private acceptance

The Windows x64 QA package built from `a38c17df` was extracted and opened with its packaged Electron entry point. Paw read a synthetic archived message from a DPAPI-protected SQLCipher store. A copied profile missing Chromium Local State was withheld and its database bytes were preserved. Private test resources were present in the package. Fresh profiles still require a qualified provider for setup and Relay enrollment.

Two windows of the same extracted package joined a local API 2 Community as owner and member. They received encrypted text and edits over WebSocket and synchronized Shift-delete. The separate test Server used the same archived source with loopback-only binding.

On `870bb337`, the qualified development build ran the two Paw windows against independently pinned local Relay endpoints with a bounded test broker. After the primary expired and became unavailable, the sender chose the reserve through the visible confirmation. Retry preserved the Signal ciphertext, the recipient opened the new text, and the sender showed the authenticated device receipt after reopening. The setup fixture prepared the signed offer and both device approvals.

On `8d936294`, the Paw sender verified a signed contact card, selected a pinned Relay and supplied a separate contact code. The fixture chose Cancel and verified that it left no request or Relay lookup. It then chose Confirm and verified one authenticated lookup and one durable request. After reopening the same database, the qualified transport exchanged acceptance and a later text through the real embedded broker. The fixture enrolled the test devices beforehand and performed recipient acceptance through the native backend.

On `639e2f14`, a real Paw window saved a draft and reopened it after restarting Electron. When the fixture supplied the Electron lock event, Paw cleared the private view and rejected the previous draft token. After unlock, the old token was still rejected and reopening the conversation restored the original draft with a fresh token. This run used a disposable desktop and a synthetic lock event.

On `639e2f14`, one-minute bounded runs on Windows and Linux processed 616 and 376 packets respectively through the real embedded broker. Both verified quota denial, exact retry, acknowledgement and release, and stale bearer rejection after reconnect. The shared protected Community handler passed 71 pairs of authenticated state and health checks on each platform during Relay traffic. Voice and screen sharing under sustained load require a separate run.

The embedded JetStream adapter has a bounded memory mode with a fresh generation for each instance. Windows and Linux tests verified live fetch, exact retry and cleanup, rejection at byte and record limits, refusal to snapshot, and loss of outstanding packets when the instance closes. After terminating a native Windows publisher process, the former scratch directory contained no files and the new generation could not fetch the old packet. The durable mode passed its checkpoint and retirement regressions. Temporary rooms still require a qualified host authority and Relay admission before using the memory mode.

The isolated Windows Manager passed the checkpoint and generation reset for both the current and detached volumes. Signed Linux Compose passed the managed API 3 restore and reset with actual JetStream. The current Manager also checks Windows archive names on Ubuntu 24.04 with Python 3.12. Community API 2→3, Shift-delete, voice and screen sharing were exercised on the same baseline in separate fixtures. The video viewer passed separately on the same baseline after two earlier poster-pixel failures.

On `9cb32933`, the ordinary Windows Paw window created a poll, displayed an authenticated incoming vote, and verified cancel and confirm for closing it. The recipient voted through the native history service. Both encrypted histories reopened with matching outcomes and authenticated receipts. In a separate window test, Paw kept the original attachment pending until the user asked for it. The Main save path wrote the exact original bytes to a destination supplied by the test picker. Both scenarios used local TLS and private test providers.

The Windows Manager Desktop confirmation tests exercised Russian and English. The default Enter action cancelled restore and deletion of the selected backup, and Escape also cancelled deletion. The quarantined Relay offered read-only status and diagnostics. The fixture supplied Manager state and rejected any mutation request.

On `d202a4f2`, two separate Windows Paw profiles completed first-contact confirmation in the ordinary interface. The recipient accepted the visible request and opened the conversation. Real Go TLS, embedded JetStream, Signal and SQLCipher completed the reverse acceptance, exact retry after a lost response and first text delivery. The sender used the protected history service for that text. A separate recipient process displayed the exact message once and the sender obtained an authenticated device receipt.

On the same revision, an isolated Windows Manager run captured and published the managed Relay checkpoint, imported it, and selected the exact verified copy through a separate authenticated Win32 operator action. The recovered Community launched through the ordinary CLI with the previous TLS identity and API 3 state. Relay routes stayed unavailable and the external Host Anchor stayed quarantined. The run used current-account processes, a loopback listener and fixture authority for recovery. Installed SCM and LocalSystem admission are still open.

Private local bookmarks now cover incoming and outgoing history. Bookmark identity includes message direction, and deleting the local message removes its marker within the same encrypted transaction. The native Windows tests exercised reopen, rollback, exact cleanup and reopening with the older addon, which still supports its existing incoming bookmarks. A Chromium run tested opening and unmarking same-ID rows without crossing directions.

Run the remaining scenarios on a disposable installed candidate with the approved providers and service policies:

1. Start two Windows profiles, connect the selected Relay and accept a friendship. Send a message and attachment while the peer is offline. Reopen Paw and verify the inbox, history, receipt and exact retry after a lost response.
2. Connect an independent reserve Relay. Confirm the same pair on both sides, take the primary offline, and explicitly send through the reserve. Check the recipient, receipt and unchanged primary selection after restart.
3. On supported Windows SCM and Linux systemd hosts, create and restore a Relay checkpoint. Verify quarantine, explicit new generation, old permission denial and Community access. Repeat the service restart and test durability separately under power loss.
4. Upgrade a disposable installation with Community credentials. Repeat Shift-delete, voice and screen sharing while opening Paw. Check physical notification actions and routing from independent networks.

## External architecture reviews and decisions

| Review | Applied boundary and remaining gate |
| --- | --- |
| EAR-01 | Separate Friends root and device keys. libsignal may continue qualification. Exact production adoption, verified dependency supply chain, and ordinary-only asynchronous sessions across independent Relay nodes remain gated. [Prekey decision](../agents/decisions/018-first-session-prekeys.en.md) |
| EAR-02 | Isolated SQLCipher qualification and an encrypted transactional store. Confirm approved production build and distribution, installed upgrade/restore and the selected lock/background policy. |
| EAR-03 | Local Host authority, quarantine, explicit generation reset. Verify on supported installed service accounts, including recovery durability. [Recovery decision](../agents/decisions/019-relay-recovery-authority.en.md) |
| EAR-04 | Automatic bilateral consent on the already selected authorized Relay and distinct removal/block behavior. Finish ordinary product activation and revocation acceptance. |
| EAR-05 | Mutable per-profile vote, designated closing device, deterministic conflict state and author-controlled checklist structure. Validate the installed flow and multi-device state. |
| EAR-06 | Whole-file AES-256-GCM with authenticated complete verification and identical ciphertext retry. Finish installed delivery and large file behavior. |
| EAR-07 | Verified existing pair may refresh consent. A new pair requires separate confirmation. Verify stock receipt recovery on renewal, replacing a device and revoked authority. |

The exact libsignal v0.108.7 Rust source produced two byte-identical copies of a deterministic synthetic Signal v4 exchange. The archived Windows x64 binding replayed those bytes through the PawTalk transaction adapter in Electron 45.2.1 and SQLCipher. The run covered the first prekey message, a reverse reply, an injected transaction rollback, ordinary EC and PQ key consumption, delivery out of order across a database reopen, and rejection of an unexpected identity, tampered ciphertext, and replays. The corpus was generated from the same upstream implementation as the binding. The official vectors requirement and shipped dependency approval remain open.

After the synthetic Windows profile had saved its DPAPI protection, forcibly stopping Electron before commit preserved both one-time keys and left the prekey message retryable. Stopping it after commit preserved the session and both spent markers. A separate fresh-profile test stopped Electron before it wrote Chromium Local State. The following process denied access and retained the encrypted database and key container byte for byte. First-setup recovery and system power-loss durability still require qualification.

An isolated prototype using current-user Windows DPAPI directly reopened the same Friends root and SQLCipher store after both forced exits, including the first exit before Chromium saved its key. The prototype also rejected use in a different profile context and corruption of the protected container.

The native x64 prototype repeated the fresh-start process-kill test with direct Windows API calls. Separate Electron launches opened a legacy Friends root and database through the dual reader and verified the encrypted Community credential, Friends credential and database key container were byte-identical. Recognized native containers with an unknown version, wrong scope or corrupt payload were refused without invoking the legacy reader. The production integration and its normal Windows build remain open.

Independent own-device grant issuance still requires an approved rule. Production dependencies, PR, merge, tags and publication each retain their existing approval boundary. Test artifacts and raw logs stay in local work records.
