# Friends and DM Relay: implementation status

Updated: 22 December 2026. Working branch `rename-me-before-pr`; the active block connects installed Manager operator assignment to the ordinary Relay and protected API 3 invitation. This is a short handoff pointer. Requirements come from `plans/friends-dm/PAWTALK-DM-SPEC.md`, owner decisions, and the current branch source. The detailed local ledger is `plans/friends-dm/execution-now.ru.md` (`plans/` is excluded from Git). The [requirements table](friends-dm-requirements.tsv) has stale status fields and is not yet a completion counter.

## Verified

1. Installed Windows Manager and Server passed first and second SCM `OPEN` while preserving Community: [CI 50766715137](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50766715137).
2. The installed Windows Client passed the transition from legacy `safeStorage` to direct DPAPI for new Friends secrets and the compatibility check: [CI 50768720164](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50768720164).
3. Two installed Friends profiles exchanged an E2EE message through a real Go Relay. The receiver rendered the text in the ordinary conversation after reopening SQLCipher: [CI 50855231940](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50855231940), `renderedConversationUIQualified=true`. The run used a disposable local route. It does not prove external network reachability or full UI acceptance.

[CI 50962626004](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50962626004) confirmed the installed Windows SCM scenario: a new Server process opened P2/C4 after an ordinary restart, then operator assignment advanced F and automatically produced a new policy, a new command high-water, and verified OPEN without replacing the Community process. The ordinary Server also issued an invitation from the current Community administrator for an exact Friends profile. For this transition Server retains one qualified checkpoint stream within the process and flushes activity on managed DRAIN without falsely claiming a clean shutdown; a failed flush prevents another OPEN. Affected local Windows and Linux Server tests and `go vet` passed.

The combined installed Manager → Relay → two Client scenario remains open. In [CI 50999867221](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50999867221), Host and Server reached confirmed C10 after the first installed Client invitation, but Relay stayed closed. Commit `2400a761` fixed a locally reproduced cause: a transient Host refresh no longer turns the exact OPEN command into final `CLOSED`; reopening requires fresh Host proof and matching F/S/C. However, [installed verification 51005530776](https://github.com/IlyaRusskikh/PawTalk/actions/runs/51005530776) again reached confirmed C10 with Relay closed. The local cause was therefore not the only one. The next candidate adds bounded Server state diagnostics without secrets before another behavior change. The two installed Clients on a managed Relay are not yet confirmed.

## Next large blocks

Installed verification confirmed the F→P3/C6 transition. The next milestone is one end-to-end scenario with two installed Friends clients on this managed Relay, including failure and recovery.

1. Coordinate the durable capacity command with Host authority changes, then verify one ordinary Manager → Go Relay → two installed Friends Clients path, covering admission, routing, queue, receipt, attachment, and failure/recovery. Separate installed checks exist; this combined scenario is not proven.
2. Complete approved own-device sync categories: EAR-08 shared-unpin, EAR-05 polls/checklists, and EAR-10 previews. Signed consent categories and freshness checks still need implementation and installed verification; the affected features remain disabled.
3. Close the separate acceptance conditions for EAR-11 typing, EAR-16 Windows Hello, and EAR-18 remote request withdrawal. The owner chose to leave remote withdrawal disabled until its privacy problem has a solution.
4. Complete operational checks: installed verification of the new exact-ID Manager recovery outcome history, production artifact admission, restore and power loss, external networking, full UX/regression and independent security acceptance. The local history implementation is on the working branch; a disk error leaves the outcome unknown. Windows SCM and the Linux static unit already prevent automatic relaunch after an explicit stop; concurrent explicit start/stop are now serialized. Production Relay and release remain closed.

Choose the next block by dependency and real user flow. Group checks by related changes; a synthetic result does not replace installed or external verification. PR creation, merge, tags, and publication require separate owner decisions.
