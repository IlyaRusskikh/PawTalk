# Friends and DM Relay: implementation status

Updated: 22 December 2026. Working branch `rename-me-before-pr`; the active block connects installed Manager operator assignment to the ordinary Relay and protected API 3 invitation. This is a short handoff pointer. Requirements come from `plans/friends-dm/PAWTALK-DM-SPEC.md`, owner decisions, and the current branch source. The detailed local ledger is `plans/friends-dm/execution-now.ru.md` (`plans/` is excluded from Git). The [requirements table](friends-dm-requirements.tsv) has stale status fields and is not yet a completion counter.

## Verified

1. Installed Windows Manager and Server passed first and second SCM `OPEN` while preserving Community: [CI 50766715137](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50766715137).
2. The installed Windows Client passed the transition from legacy `safeStorage` to direct DPAPI for new Friends secrets and the compatibility check: [CI 50768720164](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50768720164).
3. Two installed Friends profiles exchanged an E2EE message through a real Go Relay. The receiver rendered the text in the ordinary conversation after reopening SQLCipher: [CI 50855231940](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50855231940), `renderedConversationUIQualified=true`. The run used a disposable local route. It does not prove external network reachability or full UI acceptance.

The installed Windows Manager opened Relay. [CI 50916736771](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50916736771) passed durable operator assignment and stale-revision refusal. Immediately afterward the Server's Relay status responder stopped while the Community Server process remained alive. Source review points to the capacity driver closing Relay when an operator mutation advances Host authority head F but the previously confirmed capacity command remains bound to the old F. This needs an explicit, verified capacity refresh/reopen path; keeping the stale command active would weaken the authority boundary. The installed API 3 invitation branch has not been reached in this combined scenario. Mutations remain single-shot, and every native connection verifies the exact PID and pipe owner. No installed end-to-end pass is claimed yet.

## Next large blocks

1. Coordinate the durable capacity command with Host authority changes, then verify one ordinary Manager → Go Relay → two installed Friends Clients path, covering admission, routing, queue, receipt, attachment, and failure/recovery. Separate installed checks exist; this combined scenario is not proven.
2. Complete approved own-device sync categories: EAR-08 shared-unpin, EAR-05 polls/checklists, and EAR-10 previews. Signed consent categories and freshness checks still need implementation and installed verification; the affected features remain disabled.
3. Close the separate acceptance conditions for EAR-11 typing, EAR-16 Windows Hello, and EAR-18 remote request withdrawal. The owner chose to leave remote withdrawal disabled until its privacy problem has a solution.
4. Complete operational checks: installed verification of the new exact-ID Manager recovery outcome history, production artifact admission, restore and power loss, external networking, full UX/regression and independent security acceptance. The local history implementation is on the working branch; a disk error leaves the outcome unknown. Windows SCM and the Linux static unit already prevent automatic relaunch after an explicit stop; concurrent explicit start/stop are now serialized. Production Relay and release remain closed.

Choose the next block by dependency and real user flow. Group checks by related changes; a synthetic result does not replace installed or external verification. PR creation, merge, tags, and publication require separate owner decisions.
