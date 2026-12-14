# EAR-25: Windows Host floor authority

The owner accepted Windows direction A+ on 13 December 2026. Python Manager keeps lifecycle orchestration; a privileged Go helper must become the **only supported writer of the complete Host floor F**. This is Architecture GO, not production Relay activation. If the single-writer boundary cannot be enforced, qualify a service-owned Host authority (B); otherwise retain Windows Community-only (C).

## Transaction and recovery

The helper validates the actual raw F, expected hash, complete lineage, Host ownership, operation ID, lifecycle transition and pending work. Python cannot submit arbitrary `afterF` for signing. Under one native exclusive lock, the helper durably records an authenticated transition INTENT, performs the existing native F compare-and-swap, reopens and validates the exact persisted bytes, then durably records APPLIED. The APPLIED record binds the intent, operation ID and final F hash. Python's `operation.lock` remains the outer business lock. Ambiguous results require reading durable records before retry; neither a MAC nor a process-kill test proves the transition is safe or power-loss durable.

Witness, key, activation marker and confirmation records stay outside Server backups and beyond Server write access. Full raw F bytes and explicit absence are authenticated; sequence and operation IDs cannot be reused with different content. Missing, damaged, rolled back or unknown lineage closes Relay without automatically regenerating keys or F. The compatibility fence must reject every supported old Manager write path after activation. All Python F writers, including deny policy and reset worker, must migrate to the helper before activation.

## Community gate and current state

Relay integrity failure must not stop ordinary Community startup or a running Server. The Community-only path needs an exact qualified Server artifact and installed Windows Service checks; an empty artifact allowlist means no qualified fallback. It must not advertise or accept Relay, rewrite F, or erase Relay evidence. Current Windows Python preflight can still stop startup before SCM when Relay evidence is damaged. The native CAS primitive and synthetic Community-only fixture are narrower evidence, not the required single-writer lineage or installed power-loss qualification.

The current Manager now treats either a retained native lineage journal or a cutover-intent file as a negative Relay gate. Its Python F writers, including deny-policy bootstrap and reset finalization, refuse to write after that evidence appears; a qualified Community-only launch remains available. No production path creates the cutover intent yet. This guard cannot exclude an older privileged Manager binary, provision the native key, validate every F transition, or open Relay.

An isolated native planner now validates the complete v2 F shape and builds exact prepare, finalize, genesis spend, quarantine, reset stage, reset authorization and reset commit successors. The native lineage can authenticate and recover these planned operations through INTENT, F CAS and APPLIED, including same-operation retry after an interrupted write. There is still no production caller: live Server and isolation predicates, first-key issuance, supported old-Manager fencing and installed Windows crash/power-loss tests remain open. The planner and its tests do not authorize a Relay launch.

Hosted Manager verification [49381171099](https://github.com/IlyaRusskikh/PawTalk/actions/runs/49381171099) completed successfully on exact source `4085b365062540d89dd1b302cf6d097d84b940bb`, including native Windows Manager tests on Windows 2022 and 2025 and existing SCM integration. This verifies the isolated primitive and ordinary regressions; it does not exercise a live Relay cutover or VM power loss.

Production Relay remains closed until transition, crash, rollback, ACL, old Manager, SCM restart, installed Windows 2022/2025 and VM power-cut gates pass. The full owner decision is EAR-25 in the Friends engineering handoff.
