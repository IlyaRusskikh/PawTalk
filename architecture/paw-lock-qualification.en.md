# EAR-16 Paw Lock qualification boundary

This development tree contains an isolated Main-side controller prototype in
`apps/client/windows/electron/paw-lock-controller.cjs`. Main does not import it,
the renderer cannot call it, and no setting is exposed. Paw Lock is **not enabled**
in production or installed clients. The prototype tests access generations,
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

The unpublished installed Friends QA build recipe now includes the same MSVC-built
`pawtalk_hello.node` from the exact source checkout. Its installed Electron probe
checks the copied binary hash, loads the module, calls availability and rejects an
invalid HWND. Once run, this checks packaging and native loading only; a configured Hello
user, real window prompt, lock transition and production Main wiring remain open.
The ordinary PawTalk installer still does not activate Paw Lock.

`paw-lock-native-adapter.cjs` now binds the controller-facing API to one Main-owned
BrowserWindow. It obtains that window's actual native handle only after checking
that the window is alive, visible, and focused. A foreign window ID, caller-supplied
handle, personal prompt or missing addon fails closed. This binding has synthetic
tests; it is not yet imported by Main or exercised with a real Hello prompt.


The isolated `paw-lock-settings.cjs` store has a profile-scoped marker and a
versioned setting, written through flushed temp files and same-directory rename.
Initial `off` is written first; a crash before the marker leaves `unknown` to
ordinary reads, while a caller that independently verified a genuine first
migration can finish exactly that incomplete `off` record. A protected credential
marker in `paw-lock-profile-migration.cjs` distinguishes later loss of the whole
settings directory from a legacy profile. Missing or corrupt registered state
remains closed. Fault tests cover both publication boundaries and replacement of
an existing `on` setting. These modules are not yet wired to Main and do not
protect against manual local modification or a full filesystem rollback.

Before exposing the option, wire the settings store through a verified profile
migration path. Enabling, disabling and weakening the idle policy require
fresh interactive verification. Bind the controller to the existing
`friends-system-access` gate and its IPC generation checks, then audit every Paw
IPC, protected history/outbox, Relay receiver, drafts, badges, notifications,
clipboard, tray/taskbar and renderer cache. Community operations must continue.
Do not treat a visual overlay as authorization.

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
