# Friends and DM Relay: implementation status

Updated: 22 December 2026. Working branch `rename-me-before-pr`; the active block connects installed Manager operator assignment to the ordinary Relay and protected API 3 invitation. This is a short handoff pointer. Requirements come from `plans/friends-dm/PAWTALK-DM-SPEC.md`, owner decisions, and the current branch source. The detailed local ledger is `plans/friends-dm/execution-now.ru.md` (`plans/` is excluded from Git). The [requirements table](friends-dm-requirements.tsv) has stale status fields and is not yet a completion counter.

## Verified

1. Installed Windows Manager and Server passed first and second SCM `OPEN` while preserving Community: [CI 50766715137](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50766715137).
2. The installed Windows Client passed the transition from legacy `safeStorage` to direct DPAPI for new Friends secrets and the compatibility check: [CI 50768720164](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50768720164).
3. Two installed Friends profiles exchanged an E2EE message through a real Go Relay. The receiver rendered the text in the ordinary conversation after reopening SQLCipher: [CI 50855231940](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50855231940), `renderedConversationUIQualified=true`. The run used a disposable local route. It does not prove external network reachability or full UI acceptance.

The installed Manager passed an ordinary restart with a new Server process, a renewed P2/C4 DRAIN and OPEN, and Community still serving: [CI 50941957809](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50941957809). [CI 50948272750](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50948272750) confirmed durable `OPEN_CONFIRMED` and successful operator assignment. [CI 50954618756](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50954618756) reached P3 `OPEN_INTENT` after F advanced but rejected the read-only launch plan. After that gate was fixed, [CI 50956615341](https://github.com/IlyaRusskikh/PawTalk/actions/runs/50956615341) reached creation of the next Relay owner and exposed reopening a one-use Windows checkpoint stream. A local Windows test reproduced the failure; the current branch retains one qualified stream for the Server process and resets its deadline before each new OPEN. Affected local Windows Server tests and `go vet` passed. Installed verification of the full F→P3/C6 path and the combined Client scenario remain open.

## Next large blocks

After F advances, Manager must durably commit a new policy revision and perform P3/C6 DRAIN and OPEN without restarting Community. The next OPEN confirmation checks the prior command and exact new F; installed verification of this transition remains open.

1. Coordinate the durable capacity command with Host authority changes, then verify one ordinary Manager → Go Relay → two installed Friends Clients path, covering admission, routing, queue, receipt, attachment, and failure/recovery. Separate installed checks exist; this combined scenario is not proven.
2. Complete approved own-device sync categories: EAR-08 shared-unpin, EAR-05 polls/checklists, and EAR-10 previews. Signed consent categories and freshness checks still need implementation and installed verification; the affected features remain disabled.
3. Close the separate acceptance conditions for EAR-11 typing, EAR-16 Windows Hello, and EAR-18 remote request withdrawal. The owner chose to leave remote withdrawal disabled until its privacy problem has a solution.
4. Complete operational checks: installed verification of the new exact-ID Manager recovery outcome history, production artifact admission, restore and power loss, external networking, full UX/regression and independent security acceptance. The local history implementation is on the working branch; a disk error leaves the outcome unknown. Windows SCM and the Linux static unit already prevent automatic relaunch after an explicit stop; concurrent explicit start/stop are now serialized. Production Relay and release remain closed.

Choose the next block by dependency and real user flow. Group checks by related changes; a synthetic result does not replace installed or external verification. PR creation, merge, tags, and publication require separate owner decisions.
