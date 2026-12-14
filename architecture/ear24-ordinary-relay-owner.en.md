# EAR-24: Relay owner in the ordinary Community Server

The owner accepted architecture direction 1 on 13 December 2026: adapt the existing `standaloneRelayHostTransport` for the ordinary Community Server through a restricted Host endpoint. This is **Architecture GO**, not approval to activate production Relay. EAR-23 A+ remains required.

## Boundaries

The ordinary Server may prepare the existing Relay owner only after separately verifying current Relay authority, full capacity policy, Host F/H/P/M and Server S/C, exact process and generation identity, transport-secret lifecycle, and a bounded storage lease. Sharing an authenticated IPC session does not combine authority and capacity into one permission. Missing or conflicting evidence keeps Relay closed while Community continues.

The first Server S/C is a distinct witnessed operation: durable Host intent, an authenticated Server transaction that verifies the expected F and absent S/C, a fresh observation of the committed F/S/C, and durable Host confirmation. `GET_CAPACITY` with missing S/C remains DENY. Recovery must classify ambiguous commits; it must not create fresh S/C merely because a database is empty or reapply an old Host policy.

The normal lifecycle opens Community first, then optionally qualifies and opens Relay within the same process. Policy changes drain and reopen Relay without recreating the Community container, restarting the Windows service, or dropping voice and screen sharing. Relay owner storage and the physical budget remain bound to the exact generation and process. A failed drain or expired lease never counts as authorization to reopen.

## Current qualification boundary

The Linux Manager can now mount a neutral observation socket into an exact, pinned Compose Server when an independently installed Host capacity identity already exists. The socket admits fresh F/S/C observations for that process and deliberately cannot issue OPEN commands. An absent or damaged identity/socket leaves the neutral lane closed while Community launches. An explicit in-process Host operation can create the first identity from a one-use, short-lived F witness obtained through the existing pinned authority socket: v2 OBSERVE or v3 available deny-policy capability. Supervisor startup never invokes this operation automatically. The installation still needs an approved trigger for it and a separate durable, one-use authorization for schema-only S/C initialization; empty or missing S/C storage is not evidence of virgin state.

The tree contains isolated capacity journals, a Server S/C model, and a managed Relay lifecycle, but the ordinary Community process has no qualified production owner transport or first witnessed F/S/C handoff. The current Manager Community-only bridge admits no production image or executable hash. Its test-scoped exact-artifact admission is evidence for a narrower recovery path, not a production allowlist. Production Relay remains disabled until installed Linux/Windows integration, live Community continuity, fault recovery, downgrade and power-loss gates pass.

On Windows, the ordinary pinned SCM Server now has a read-only F/S/C observation lane on its existing Host pipe. The Host issues a one-use challenge bound to that exact process session; Server reads F and S/C in one read-only SQLite transaction and authenticates a bounded response with the ephemeral transport secret. Host validates the wire and S/C command link, keeps the result in RAM only, and returns a diagnostic receipt. A missing S/C table denies observation; a present table with no row is reported as absent S/C, never as genesis authorization. The 4 KiB pipe limit can deny large observations without affecting Community. This lane does not qualify P/H/M, provide a storage lease, authorize the first S/C, or open Relay. Reset payload isolation still needs a distinct stopped-worker proof.

The full owner decision is EAR-24 in the Friends engineering handoff. Proposed structure names are conceptual; reuse existing contracts where they satisfy these boundaries.
