# V2 mailbox: capacity migration boundary

Status: the low-level SQLite split is prepared; production v2 activation is
closed. The owner's choice between extra Host storage for existing generations
and a generation reset is still pending. Test capacity numbers are not an
operational policy.

## Contract

- Existing v1 budget, broker slots, IDs, and JetStream stream remain in place.
  V1 tombstones cannot be deleted to free space.
- V2 uses a separate physical JetStream stream, SQLite budget, and SQLite
  slots. Only an exact Host decision sets the combined physical capacity,
  record limits, and shared queue limits.
- Low-level `MigrateDeviceMailboxBrokerBudgetSplit` runs in one SQLite
  transaction. It checks the prior and new v1 budgets, the v2 budget, exact
  mailbox byte sum, decision digest, and occupied v1 slots. It rejects a v1
  decrease below occupied slots. Host must verify the decision's authenticity,
  generation, and current authority head before that transaction.
- `DeviceMailboxBudgetSplitDigest` binds the exact physical split and shared
  logical limits. SHA-256 covers UTF-8 fields separated by NUL bytes, without
  a trailing separator: domain `pawtalk-relay-v2-budget-policy-v1`, relay ID,
  generation ID; then previousV1, nextV1, and v2 (each with stream ID, max
  records, max bytes, payload overhead, and marker bytes); then mailbox
  bytes, queue max reservations, queue max retained reservations, queue max
  reserved bytes, first-contact bytes, and total store bytes. Every number
  is a canonical decimal string. The digest is not itself a signature: Host
  signs it with the current head and operation ID in the outer plan.
- Migration rejects old rows using the reserved v2 prefix. An existing v1 ID
  therefore cannot silently move to another queue. Failure before commit
  retains the old budget and slots.
- After migration, a new Server checks both SQLite policies and both
  JetStream streams at every startup and checkpoint. The prepared successor
  floor is Relay schema 5 / authority protocol 7 after F6 schema 4 /
  protocol 6. This floor must exclude an old Server before Relay resumes.
- The ordinary queue also has shared `MaxReservations`,
  `MaxRetainedReservations`, and `MaxReservedBytes`. Host policy must qualify
  these along with the physical split. A free v2 stream grants no new
  admission when the old v1 ledger and the shared limit are full.
- When v1 is full and the decision grants **no extra storage**, shrinking v1
  is impossible and a new generation is required. With **extra storage**,
  the old v1 budget remains, while Host explicitly allocates v2 capacity
  and raises the shared logical limit within the same bounds.

## Linux helper and Windows Manager

Both platforms must produce the same authenticated decision containing relay
ID, generation ID, old and new v1 budgets, v2 budget, shared queue limits,
combined physical capacity including the first-contact stream, current
authority head, operation ID, and digest. Application order: close Relay and
stop new writes; verify local storage and both stream configurations; perform
Host PREPARE; write the SQLite split and new authority head in one transaction;
perform Host FINALIZE; reconcile both streams, SQLite budgets, and checkpoint;
only then allow v2. Any ambiguity quarantines Relay. Community follows its
own rules.

Windows Manager performs the transition through the privileged broker and
Host Anchor. The Linux helper uses local IPC with peer-credential checks and
the same Host authority. Server cannot substitute an unsigned numeric plan
from its own configuration for the Host decision.

Manager restore must recover consistent SQLite, both JetStream streams, and
attachments. An old single-stream checkpoint cannot open v2. Host floor
blocks Manager/Server rollback below the newly compatible version. Installed
Windows Client, Linux Compose, process-kill, and power-loss checks remain
separate gates.
