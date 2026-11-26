# Task records

[Русский](task-records.ru.md) · [Policy](../rules/autonomous-development.md) · [Verification routing](../testing/README.md)

Use the fields applicable to the task. Keep the shared ledger and checkpoint in
an allowed location. Store sensitive evidence separately under the existing rules.

```text
Assignment | task ID | requirement IDs | outcome | owned paths | read-only dependencies | contract revision | must preserve | T-level/tests | allowed tools/deps | exclusions | deliverable | blockers
Handoff | changed files | decisions | checks/evidence | risks | follow-ups
Baseline | behavior ID | base SHA/worktree | evidence reference | observed behavior | requested change | must preserve | acceptance evidence | owner
Ledger | check ID | T-level | owner/reservation | command | covered inputs | SHA/worktree/diff | environment/tools | start/end/wall time | exit/result | evidence/type | reuse eligibility | invalidation or rerun reason
Checkpoint | task/requirement IDs | dependencies | owner/paths | status | contract/baseline | gate/evidence | risk/blocker | next action
Owner decision | DEC-ID | requirements | question/evidence | options/consequences | recommendation | blocked scope | independent ready work | response/date | affected contracts/tests
```

For EAR, give the owner a copyable prompt using the following fields.

```text
Act as an external architecture adviser. Leave the repository unchanged.
EAR-ID, public repository URL and exact public SHA/tag:
File/line references and contract revision:
Approved requirement IDs, constraints and decision to make:
Verified facts and sources:
Assumptions, unavailable inputs and differences from the public snapshot:
Previously considered options and evaluation criteria:
Claims to verify against current primary sources:
Return a recommendation, alternatives, risks, verification plan and blockers.
Include source links and versions. Identify observations you could not verify.
```
