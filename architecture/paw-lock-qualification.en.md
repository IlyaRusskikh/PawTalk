# EAR-16 Paw Lock qualification boundary

This development tree connects the Main-side controller in
`apps/client/windows/electron/paw-lock-controller.cjs` to the existing Friends
access gate. A stored `on` policy closes protected Main operations and displays
an unlock action. The profile page now displays local lock controls; an actual
enable requires an interactive verified Hello result and a current Main access
generation. The unstaged ordinary installer does not include the Hello addon;
the source-qualified candidate now carries it with a byte receipt. Interactive
installed Hello and update/downgrade qualification still block production enablement.
The controller tests access generations,
profile/window/session binding, timer-driven idle revocation, late results,
duplicate requests and the system-dialog focus transition using a synthetic adapter.

The approved product direction is optional Windows Hello verification on Windows
build 22000 or newer, off by default, with no Paw PIN. Windows Hello returns a
verification result, not a history encryption key. Existing SQLCipher, DPAPI,
device identity, E2EE and Community permissions remain separate.

## Native adapter contract

The qualified adapter must be built with the supported MSVC and Windows SDK and
packaged in the installed Client. It must bind the active Electron BrowserWindow's
actual HWND to `IUserConsentVerifierInterop::RequestVerificationForWindowAsync`.
It may receive only a neutral prompt and must return `verified` only for the
completed `UserConsentVerificationResult.Verified` value. A successful HRESULT or
`UserConsentVerifierAvailability.Available` is not a verified user. Cancellation,
policy denial, no enrollment, busy device, API failure and missing native module
must remain distinct failures. Main must reject unsupported Windows builds and
must not load a test adapter in production.

The native adapter now reports `device-missing`, `not-configured`,
`policy-denied`, `busy`, `retries-exhausted`, `cancelled`, and `error` separately.
Main preserves these bounded results without granting access; a missing module
or unsupported build remains `unavailable`. The renderer localizes actionable
failures. Source and synthetic checks do not replace installed interactive QA.
An overlapping native verification now reports `busy`. The Main adapter passes
a snapshot of the bound HWND and rejects a late result if that HWND changes or
the window is destroyed or hidden; focus loss for the system dialog remains
subject to the controller's separate focus-return check.

Main must own one active request per window and retain the request ID, profile,
window, Windows session, purpose and access generation. An OS lock, suspend,
session change, profile switch, window destruction or newer generation revokes
the request. Revocation does not prove that the native dialog has finished: a
separate in-flight guard blocks another prompt until the adapter promise settles
or the native adapter confirms cancellation. The system prompt may take focus;
Main must wait for focus to return to the same window before granting access,
without reviving an old grant. A Main-owned timer must poll Windows session idle
time and revoke the grant promptly without waiting for renderer status reads.
The synchronous access gate must also check idle time on every protected call.

## Remaining integration gate

The unpublished installed Friends QA recipe now compiles `pawtalk_hello.node`
inside a separate project extracted from the selected Git commit. It uses the
existing Node toolchain and node-gyp with the Windows MSVC/WinSDK build, then
copies that result into the QA installer. It no longer accepts a prebuilt Hello
module from the working checkout. The installed Electron probe checks the
copied binary hash, loads the module, calls availability and rejects an invalid
HWND. The recipe checks tracked native inputs against the selected commit and
requires the unstaged ordinary unpacked installer to omit Hello. The source-qualified
ordinary candidate now includes the same-run MSVC-built Hello module in its native
stage receipt; the packaged and installed verifiers compare its exact bytes and
probe availability and invalid HWND without opening a user prompt. Installed Main
still rejects Hello unless an explicit build metadata gate is true; this candidate
sets it to false. Manual Client CI run
[`49043259271`](https://github.com/IlyaRusskikh/PawTalk/actions/runs/49043259271)
completed successfully on exact source `a459fac8e7706d6eed43f8898b6af0087dc254ca`
with official Windows 2022 and 2025 MSVC/WinSDK toolchains. Both isolated
installed QA probes reported `INSTALLED_QA_NATIVE_PASS`, with
`stockFriendsWindows: false` and `noProductionActivation: true`. This qualifies
the archived-source native build and installed QA probe on that commit. A
configured Hello user, a real window prompt, stock Friends windows, and
installed Main behavior remain open. This run covers the recovery and device-link
late-reply guards committed at that source revision. The ordinary PawTalk
installer still does not activate Paw Lock. The new source-qualified composition
requires a fresh exact-SHA hosted qualification; the older run does not qualify
these packaging changes.

`paw-lock-native-adapter.cjs` now binds the controller-facing API to one Main-owned
BrowserWindow. It obtains that window's actual native handle only after checking
that the window is alive, visible, and focused. A foreign window ID, caller-supplied
handle, personal prompt or missing addon fails closed. This binding has synthetic
tests; Main imports it, but a real Hello prompt through Main is unverified.


The isolated `paw-lock-settings.cjs` store has a profile-scoped marker and a
versioned setting, written through flushed temp files and same-directory rename.
Initial `off` is written first; a crash before the marker leaves `unknown` to
ordinary reads, while a caller that independently verified a genuine first
migration can finish exactly that incomplete `off` record. A protected credential
marker in `paw-lock-profile-migration.cjs` distinguishes later loss of the whole
settings directory from a legacy profile. Missing or corrupt registered state
remains closed. Fault tests cover both publication boundaries and replacement of
an existing `on` setting. Main now resolves this policy before loading the
renderer and refreshes it after profile creation, recovery and device linking.
For a registered profile with a missing or damaged setting, Main offers an
explicit repair. It verifies the current Friends root and a fresh Windows Hello
result, then restores only `on` with a five-minute idle interval. The screen
remains locked until a separate unlock. A crash between policy and credential
marker publication remains closed and can be retried after another Hello
verification. An unknown profile without a valid local root has no repair
action. The repair flow has fault, Main-composition and Chromium coverage;
installed interactive Hello remains unverified. These modules do not protect
against manual local modification or a full filesystem rollback.

Main closes protected access while confirming a setting change. Enabling,
disabling and weakening the idle policy require fresh interactive verification;
the setting file is replaced only while the same access generation is current.
If a setting write reports an error after its rename might have completed, Main
re-reads the persisted policy before reopening access. An unreadable policy
stays closed. This path has synthetic fault coverage but no installed fault run.
Cancellation or a late result leaves the previous setting. The profile UI shows
manual lock, the idle interval and a fixed Windows sign-in settings action when
Hello is unavailable. These paths have synthetic and Chromium coverage, not an
installed interactive Hello result. Audit every Paw
IPC, protected history/outbox, Relay receiver, drafts, badges, notifications,
clipboard, tray/taskbar and renderer cache. Community operations must continue.
Do not treat a visual overlay as authorization.

Friends text copied through Main is tracked by an in-memory SHA-256 digest,
byte length and clipboard formats; the tracker does not retain plaintext. On Paw Lock, Main
attempts to clear it only while the OS clipboard still contains the same text
and formats. A different later clipboard value is left alone; Community copy
actions use their existing path.
Unit tests cover manual lock, system restriction, failed copy and replacement.
This does not erase Windows clipboard history or data already pasted into other
apps. Electron cannot make the comparison and clear atomic against other
processes. The installed interactive Hello and system clipboard paths remain
to be verified.

The common protected history IPC now checks the original access generation
for every asynchronous reply, including result kinds added later. A revoked
request returns only `locked`; an unrecognized status cannot carry private
fields into the renderer after Paw Lock. An adversarial test reproduced the
previous unguarded reply path and passes with the fix. This check covers the
common history IPC path; background, notification, system-surface and installed
checks remain open.

Temporary Relay enrollment now retains a foreground lease after native
confirmation and checks it with both original document leases through the
asynchronous operation and immediately before replying. This prevents a late
`admitted` or first-contact capability after lock or focus loss in the tested
IPC path. Recovery and device linking intentionally reload Paw access after
committing identity changes; their late-result behavior still needs an exact
post-transition access and focus contract before Paw Lock activation.

Acceptance requires a real interactive Windows x64 run with configured Windows
Hello, the official MSVC/WinSDK build, a packaged installer and an installed
production client. Exercise lock/suspend, idle, focus, late Verified, process
termination during setting writes, profile migration/corruption and long-running
Relay delivery. Synthetic tests and API availability alone do not close this gate.
Older clients and manual local-file modifications are outside this user-interface
lock's threat boundary.

Microsoft API references: [desktop HWND interop](https://learn.microsoft.com/en-us/windows/apps/develop/ui-input/display-ui-objects),
[interop method](https://learn.microsoft.com/en-us/windows/win32/api/userconsentverifierinterop/nf-userconsentverifierinterop-iuserconsentverifierinterop-requestverificationforwindowasync),
[availability check](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.ui.userconsentverifier.checkavailabilityasync).
