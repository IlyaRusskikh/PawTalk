# Windows messenger storage addon

This opt-in node-gyp target builds `pawtalk_dm_storage.node` separately from the
existing PawTalk native module. It is for the trusted Electron main process.

Use MSVC and the headers and Windows import library for the matching Electron
release. Supply these absolute paths through the node-gyp/GYP configuration:

- `sqlcipher_include_dir` points to the SQLCipher 4.20.0 Community Edition
  headers generated for the Windows build.
- `sqlcipher_library` points to the matching MSVC-compatible SQLCipher static
  library with codec support, the OpenSSL provider, `SQLITE_TEMP_STORE=3` and
  `SQLITE_STMTJRNL_SPILL=-1`.
- `sqlcipher_crypto_library` points to the matching MSVC-compatible OpenSSL
  3.5.9 static crypto library.

The gyp target uses node-gyp's Windows Electron delay-load hook. The isolated
MinGW qualification objects are separate from the MSVC inputs. This target is
independent of packaging and supplies neither an installer nor prebuilt assets.

Run the existing `check.yml` workflow manually with `component=client` on the
working branch to build the pinned source archives on official Windows MSVC/WinSDK
runners. It verifies source SHA-256, builds static OpenSSL and SQLCipher,
rebuilds this Node-API target against the checked-in Electron version, checks
native dependencies, and exercises keyed reopen, wrong-key rejection,
transaction rollback and a physical plaintext scan in Electron. The workflow
does not upload a production artifact or activate Friends in the normal Client.
Its success does not replace installed NSIS, upgrade/downgrade, power-loss or
two-client delivery qualification.

With `component=client` and `friends_signal_link_qa=true`, the manual Windows
2022 job also records `friends-source-candidate-unpublished`. This artifact
contains the exact ordinary installer tested with source-built Friends natives,
its checksum and license archive, a same-run native-stage receipt, and source
qualification receipts. It is not the normal `pawtalk-windows` release input:
that artifact is still built on Windows 2025 without Friends. The unpublished
candidate receipt explicitly marks release eligibility false. Release Candidate
Preflight has a separate `friends_native_candidate` option: it rebuilds and tests
source-qualified bytes on the exact `main` SHA, rejects PR artifact reuse, embeds
the native receipt in the Client license archive and checks it before signing.
The unpublished artifact is not promoted directly. Installed upgrade/downgrade,
interactive Hello and final dependency/notices review remain separate gates.

For a source and notice audit without MSVC, run
`pwsh -NoProfile -File apps/client/windows/native/dm-storage/tests/qualify-msvc.ps1 -WorkRoot <absolute-disposable-path> -VerifySourcesOnly`
after `npm ci`. This checks the pinned OpenSSL, SQLCipher and libsignal source
archives, byte-for-byte copies of their primary licenses, the installed
libsignal acknowledgments and both npm package manifests against the lockfile.
It also verifies the exact Win32 x64 libsignal prebuild against Signal's signed
GitHub Actions provenance for `v0.108.7`, pins the source commit and release
workflow, and checks its PE import table. `gh` and access to GitHub's public
attestation API are required; no GitHub token is needed. The attestation is a
signed build claim, not an independent reproducible build or a complete native
dependency SBOM. The normal MSVC qualification runs the same audit before
compiling the storage addon. Installed Client qualification remains separate.

Call `open(absolutePath, key, mode)` with a 32-byte Node Buffer. Explicit
`initialize` creates an absent database and writes schema version 1. `open`
requires an existing keyed version-1 database. `verify` opens the existing
database read-only, checks the provider and schema, closes it and returns
`undefined`. It uses normal SQLite read-only WAL handling. Use a trusted local
profile directory under single-process ownership. The addon refuses non-fixed
drives, UNC and Win32 device paths. SQLite's Windows no-follow flag does not
provide full path defense through directory components.

The addon uses SQLite's Windows long-path VFS so WAL and journal files can be
opened when their paths exceed the legacy Windows limit. Supply the same
ordinary drive path for every open mode. The addon adds any required Win32
namespace prefix internally after validating the path.

Use `begin()`, `commit()` and `rollback()` around the record methods. `get(key)`
returns a copy or `null`. `put(key, value, insertOnly)` accepts Buffers up to
1 MiB and rejects a duplicate when `insertOnly` is true. `remove(key)` is
idempotent. `close()` releases the handle and rolls back any unfinished
transaction. Initialize or open failures require inspection by the main-process
recovery flow. The addon only uses fixed internal SQL.

`listInbox(prefix, before, limit)` requires an active transaction. It accepts
the exact two-profile `history.` and `message.` prefixes, a suffix cursor or
an empty string, and up to 41 records. It returns descending suffix and Buffer
pairs within that range. Main-process code checks the opened profile and
interprets the records before using the results. Legacy scans may return indexed
records so the caller can bound both scan work and page bytes.

`listConversationTimeline(profileId, peerId, before, limit)` is a separate
transaction-only range over `timeline.` records for a confirmed conversation.
It accepts distinct 64-character lowercase hex profile IDs, an empty or
16-digit sequence cursor, and up to 41 rows. The main process checks profile
ownership and validates each direction and message reference. Older native
addons can still open the database with their existing capability set.

The active transaction also supports `listInboxBookmarks(profileId, peerId, before, limit)`
and `listOutboxBookmarks(profileId, peerId, before, limit)`. Both use separate
two-profile ranges with up to 41 marker rows and accept an empty or 64-digit
lowercase hex cursor. Message bodies are read separately by Main. An older
addon can reopen the database and continue to list incoming bookmarks.

In an active transaction, `listInboxPeers(profileId, before, limit)` scans up to
40 distinct sender ranges. The cursor is a sender ID or the empty string for
the first page. The result contains descending sender IDs with an exact incoming
message key for the profile and a `nextBefore` cursor or `null`. An empty page
can advance the cursor. The query reads record keys only.

Database opens and closes, including read-only verification and finalization,
are serialized within the addon. The last successfully closed handle shuts
down the addon's private SQLite library. Another open handle keeps SQLite
available, and a subsequent open can initialize it again. The addon leaves
OpenSSL cleanup to the provider's normal lifecycle.
