# EAR-23: Host capacity policy migration

The owner accepted architecture A+ on 13 December 2026. Capacity policy is a separate extension of the existing Host recovery authority. This is an architecture decision, not production approval or an assertion that the ordinary Server path is integrated.

## Trust and startup boundaries

- One Host Manager remains the source of authority. Capacity policy does not become Community configuration or part of the legacy core floor schema.
- Community eligibility and Relay eligibility are separate. A missing, damaged, rolled back, or incompatible capacity record closes Relay while Community continues under its own checks.
- The core Host floor **F**, capacity head **H**, complete policy **P**, independent Host witness **M**, Server projection **S**, and runtime command state **C** have distinct roles. H/P/M are authenticated and monotonic; S is a rollback witness, not an authority; C has its own command revision.
- A capacity record is bound to the correct Host authority lineage, Relay ID and generation. Its historical F anchor need not equal the current F head, but current authority and ancestry must be checked before Relay authorization.
- Existing Relay credentials, workers, owner storage and any legacy fallback must remain unavailable to an incompatible or unqualified owner. A new empty Server state must not silently become Relay genesis.

## Policy transition

After the compatibility bridge is installed, a policy change must drain and reopen Relay within the running Server process. It must not recreate its container, restart the shared HTTP listener or interrupt Community voice, screen sharing or API traffic.

The Host serializes the operation and persists a desired DRAIN. A current, authenticated DRAINED acknowledgment fences admission and confirms that the old owner has stopped. The Host then persists the exact forward-only P intent, advances M and H, checks F/H/P/M/S, prepares a new owner with an immutable policy snapshot, persists S, and only then authorizes OPEN. Command and capacity revisions are separate. A timeout is not a successful drain, and an ambiguous commit must be resolved from surviving durable records before retrying.

Recovery must preserve or advance the highest confirmed revision. A previous set of limits is applied through a new revision; no old file or default preset may replace current policy. Reset, reinstall and Server backup restore must not erase the independent witness. If witnesses conflict or the exact current policy cannot be established, Relay remains closed. A smaller limit blocks new allocations while preserving accepted data and existing permanent grants.

The Linux Host wire uses the existing local Unix request/response transport. Windows uses its protected local pipe and a Host authorization path; ordinary pause/resume alone is not a complete drain/reopen protocol. Both platforms must enforce the same command ordering, runtime identity and acknowledgment semantics.

The Linux neutral wire now delivers a pending command only to the exact runtime session nonce, including when a second session presents the same runtime ID. The capacity-managed Server owner rejects a legacy genesis argument; first-generation broker storage still needs its separate witnessed provisioner. These guards do not create a Host policy or authorize production OPEN.

## Compatibility and qualification

Migration has two stages: first install and qualify the bridge with independent startup gates and a Community-only mode; then create the first production capacity revision. Arbitrary old Manager/Server pairs cannot be assumed to recognize a future marker. An incompatible binary may run Community-only only if its launcher demonstrably isolates all Relay authority and prevents legacy bootstrap. Otherwise that downgrade is refused.

The current tree contains isolated H/P/M journals, S/C models and managed Relay lifecycle code. The ordinary Community process still lacks a qualified production owner transport and the first witnessed F/S/C handoff. Windows F lineage and power-loss durability remain open. EAR-24 and EAR-25 govern those gaps. Production Relay activation remains disabled; EAR-20's proposed V121 numbers are not production defaults.

An additive Host P v2 record now binds an exact operator plan and its digest to the existing H/M witness chain. The bounded, process-bound `GET_OPERATOR_PLAN` response requires a fresh F/S/C observation and checks its physical broker budget against the pinned Server rows. V1 remains readable but cannot authorize the new ordinary path. Linux Manager can stage an explicit plan and place its process-bound copy in the read-only capacity mount. Server validates that copy and the Host response; it does not yet map the entire plan into a qualified ordinary owner. Missing or mismatched configuration leaves only Community available. No V121 candidate has become a production default or qualified preset.

The proposed preview operator-plan shape remains inside authenticated Host P v2. An existing plan without `directConsent.filePreviewCapability` keeps preview disabled and retains its `operator-plan/v1` digest. A new exact plan contains an explicit `0` or `1` flag and uses the `operator-plan/v2` digest domain. `1` also requires `fileGalleryCapability=1`. The operator must perform a new Host policy transition with DRAIN/OPEN; a binary upgrade alone cannot enable preview. An older Server or Manager rejects the added field and keeps Relay closed. Installed v5 preview and compatibility qualification remain required before ordinary activation.

The Linux protected Server writer now opens SQLite with `synchronous=EXTRA`. After an explicitly created installed Host identity is available, the closed observer can obtain a one-use, process-bound Host schema intent, create an empty `relay_capacity_projection` table with an exact F check in the same writer transaction, and confirm the result against fresh F and EMPTY observations. A missing or ambiguous Host intent leaves Relay closed. This creates no H/P/M policy, S/C command, or Relay OPEN authority; the installed Host identity still needs its separate verified initialization.

Acceptance requires real stock Server integration on Linux and Windows, durable fault and partial rollback tests, correct capacity enforcement, installed upgrade/downgrade checks, and proof that Community sessions survive capacity changes and Relay failures. A local witness cannot detect a complete coordinated rollback or clone of all trusted components; arbitrary legacy binaries outside the trusted launcher are outside this guarantee.

An opt-in Linux Compose test (`compose_integration.py --ear23-community-only`) has observed a narrower case on the exact current Server image: after protected API 3 cutover, a corrupt capacity policy and an empty independent witness directory prevent an unqualified Manager start; an exact test-scoped Community-only image admission allows Community authentication, configuration and retained history while Relay capabilities remain unavailable. This test recreates the Server once to enter the bridge mode. It does not prove live capacity changes without a Community restart, voice or screen sharing continuity, production image admission, or power-loss durability.
