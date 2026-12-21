# Friends and DM Relay: implementation status

Updated: 22 December 2026. Working branch `rename-me-before-pr`; the current candidate adds bounded native status diagnostics for installed Windows SCM verification. This is a short handoff pointer. Requirements come from `plans/friends-dm/PAWTALK-DM-SPEC.md`, owner decisions, and the current branch source. The detailed local ledger is `plans/friends-dm/execution-now.ru.md` (`plans/` is excluded from Git). The [requirements table](friends-dm-requirements.tsv) has stale status fields and is not yet a completion counter.

## Verified

1. Installed Windows Manager and Server passed first and second SCM `OPEN` while preserving Community: [CI 50766715137](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50766715137).
2. The installed Windows Client passed the transition from legacy `safeStorage` to direct DPAPI for new Friends secrets and the compatibility check: [CI 50768720164](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50768720164).
3. Two installed Friends profiles exchanged an E2EE message through a real Go Relay. The receiver rendered the text in the ordinary conversation after reopening SQLCipher: [CI 50855231940](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50855231940), `renderedConversationUIQualified=true`. The run used a disposable local route. It does not prove external network reachability or full UI acceptance.

The installed Windows Manager opened Relay, but its operator path initially failed. [CI 50877594976](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50877594976) exposed the legacy artifact gate; [CI 50880630436](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50880630436) exposed status routing to the retired resident process; [CI 50883073807](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50883073807) exposed a missing status listener on the pinned native Host channel. The fix in `f3cdd46c` reached first operator show, assignment, and stale-revision rejection in [CI 50885162075](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50885162075). [CI 50887208703](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50887208703) showed that status fails immediately after assignment, before the stale request, while the durable Host floor remains clean. The current candidate adds bounded Manager stage and process diagnostics. No installed end-to-end pass is claimed yet.

## Next large blocks

1. Verify one ordinary Manager → Go Relay → two installed Friends Clients path, covering admission, routing, queue, receipt, attachment, and failure/recovery. Separate installed checks exist; this combined scenario is not proven.
2. Complete approved own-device sync categories: EAR-08 shared-unpin, EAR-05 polls/checklists, and EAR-10 previews. Signed consent categories and freshness checks still need implementation and installed verification; the affected features remain disabled.
3. Close the separate acceptance conditions for EAR-11 typing, EAR-16 Windows Hello, and EAR-18 remote request withdrawal. The owner chose to leave remote withdrawal disabled until its privacy problem has a solution.
4. Complete operational checks: installed verification of the new exact-ID Manager recovery outcome history, production artifact admission, restore and power loss, external networking, full UX/regression and independent security acceptance. The local history implementation is on the working branch; a disk error leaves the outcome unknown. Windows SCM and the Linux static unit already prevent automatic relaunch after an explicit stop; concurrent explicit start/stop are now serialized. Production Relay and release remain closed.

Choose the next block by dependency and real user flow. Group checks by related changes; a synthetic result does not replace installed or external verification. PR creation, merge, tags, and publication require separate owner decisions.
