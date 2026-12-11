# Friends per-record Windows protection

`pawtalk_friends_dpapi` uses current-user `CryptProtectData` and `CryptUnprotectData` with caller-provided 32-byte purpose entropy. It does not use machine scope or display a UI prompt. It exports only `protect(Buffer, Buffer)` and `unprotect(Buffer, Buffer)` through the regular Node-API import library.

The official MSVC/WinSDK build, native binary provenance, packaging and installed-client tests remain required before Main enables this module. The retained MinGW QA module in ignored `plans/friends-dm` is an isolated qualification artifact and must not be copied into a release.
