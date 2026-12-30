# DM-05: installed interactive Windows Hello qualification

`PAWTALK_EAR16_INTERACTIVE=1 node apps/client/windows/scripts/friends-installed-msvc-qa.mjs` builds the Hello addon with official MSVC/WinSDK from archived sources, creates an unpublished NSIS QA client, and runs two real Windows Hello prompts in that installed client. The operator cancels the first prompt and approves the second with a configured Windows method. The report records only `cancelled` and `verified`, never a PIN or biometric data. Unavailable Hello fails the check.

This scenario checks the installed native addon and its binding to a visible Electron window. It does not enable Paw Lock in the ordinary client or qualify the full lock lifecycle: Windows sleep/session lock, IPC, notifications, caches, profile switching, upgrade and downgrade still require separate installed acceptance. The ordinary `pawtalkPawLockNativeQualified` flag remains `false`.
