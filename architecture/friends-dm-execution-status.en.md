# Friends and DM Relay: implementation status

Updated: 22 December 2026. Working branch `rename-me-before-pr`; last successfully installed-CI verified commit `b538e9a5`, current local candidate fixes native Relay control after `df6c6b45`. This is a short handoff pointer. Requirements come from `plans/friends-dm/PAWTALK-DM-SPEC.md`, owner decisions, and the current branch source. The detailed local ledger is `plans/friends-dm/execution-now.ru.md` (`plans/` is excluded from Git). The [requirements table](friends-dm-requirements.tsv) has stale status fields and is not yet a completion counter.

## Verified

1. Installed Windows Manager and Server passed first and second SCM `OPEN` while preserving Community: [CI 50766715137](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50766715137).
2. The installed Windows Client passed the transition from legacy `safeStorage` to direct DPAPI for new Friends secrets and the compatibility check: [CI 50768720164](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50768720164).
3. Two installed Friends profiles exchanged an E2EE message through a real Go Relay. The receiver rendered the text in the ordinary conversation after reopening SQLCipher: [CI 50855231940](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50855231940), `renderedConversationUIQualified=true`. The run used a disposable local route. It does not prove external network reachability or full UI acceptance.

At `98cadd28`, the installed Windows Manager opened Relay, but the operator command failed: [CI 50866115499](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50866115499). At `2e71f915`, [CI 50873856603](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50873856603) found an incorrect startup denial when all seats were reserved. The fix in `df6c6b45` reached the operator command in [CI 50877594976](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50877594976). That command still failed before contacting Host because the legacy published-artifact allowlist does not apply to native Windows F lineage. The local candidate reads the clean native lineage while retaining authenticated authorization by the live SYSTEM service. The full Server suite and vet passed; the current candidate's full Linux Manager suite passed 733 tests (702 passed, 31 skipped). Exact-ID recovery outcome history and serialized explicit Relay start/stop in Linux Manager remain in place. This candidate still needs installed Windows SCM verification.

## Next large blocks

1. Verify one ordinary Manager → Go Relay → two installed Friends Clients path, covering admission, routing, queue, receipt, attachment, and failure/recovery. Separate installed checks exist; this combined scenario is not proven.
2. Complete approved own-device sync categories: EAR-08 shared-unpin, EAR-05 polls/checklists, and EAR-10 previews. New signed consent categories and freshness checks require separate decisions; the affected features remain disabled.
3. Close the separate acceptance conditions for EAR-11 typing, EAR-16 Windows Hello, and EAR-18 remote request withdrawal. The owner chose to leave remote withdrawal disabled until its privacy problem has a solution.
4. Complete operational checks: installed verification of the new exact-ID Manager recovery outcome history, production artifact admission, restore and power loss, external networking, full UX/regression and independent security acceptance. The local history implementation is on the working branch; a disk error leaves the outcome unknown. Windows SCM and the Linux static unit already prevent automatic relaunch after an explicit stop; concurrent explicit start/stop are now serialized. Production Relay and release remain closed.

Choose the next block by dependency and real user flow. Group checks by related changes; a synthetic result does not replace installed or external verification. PR creation, merge, tags, and publication require separate owner decisions.
