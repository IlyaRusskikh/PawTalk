# Autonomous development

[Русский](autonomous-development.ru.md) · [Index](../README.md)

This is the canonical policy for В156–В180 and External Architecture Review (EAR).
Scale it to the task. Existing [development](development.md), compatibility,
security, verification and release requirements still apply.

## Preserve existing behavior (В156–В161)

Changing, removing, replacing, simplifying or degrading existing behavior, UX,
accessibility, shortcuts, APIs, data or compatibility requires an explicit
requirement or owner decision.
Use the smallest necessary refactor. Record unrelated defects as follow-ups.
Escalate blockers or material security issues with evidence and options. Resolve
conflicts with the owner without weakening security.

Before a significant change, capture the affected behavior on the base SHA and
account for preserved local changes. Compare code, tests, documentation and
actual behavior. Cover relevant keyboard, focus, hover, menus, permissions,
state transitions, empty and error states, themes and RU/EN. For UI, collect
targeted screenshots and exercise real interactions when available. For example,
preserve ordinary message deletion, its confirmation, existing Shift-delete,
cancellation, permissions, menu behavior and timeline updates. Add
characterization or regression coverage for important interactions with gaps.
Escalate contradictory evidence if it changes the product decision.

An independent reviewer compares baseline, diff and observed behavior. Check
for lost features, unrelated visual or functional changes and weakened tests.
Scale review to the task. The change author cannot provide independent evidence.
If a reviewer is unavailable, record the missing gate and applicable blocker.

## Coordinate by dependencies (В168–В173)

For substantial work, the lead records requirements, a dependency graph (DAG),
critical path, ready tasks, contract revisions and file ownership. Delegate
independent work when supported and justified. Use up to six active subagents
plus the lead as a planning ceiling, subject to actual client, account, resource
and budget limits. Release idle workers and avoid recursive teams.

Assign one writer per area at a time. Use separate worktrees for large or
overlapping changes, and shared worktrees only for safe disjoint writes.
The lead coordinates shared status, integration, conflicts, decisions and
evidence. Assign QA and regression review independently of implementation.
Agree on versioned data, API, errors, events, auth and lifecycle contracts before
dependent parallel work. Frontend uses the approved design and isolated
test-only adapters as needed. Remove or isolate test-only paths from
production and distinguish mocks from real integration. Manager uses the host
API. Notify the lead and
consumers of contract changes and revise the test plan. Verify real integration.

| Role | Output |
| --- | --- |
| Lead (primary session) | Plan, ownership, contract gates, integration, decisions and final evidence |
| Architect | Contracts, migration and dependencies, ADR when warranted |
| Security | Threat model, library, identity and recovery review, verification gates |
| UX Designer | UX baseline, flows, states, accessibility and design specification |
| Frontend | UI and Electron integration, scoped tests |
| Backend | Go/API, relay and persistence, auth and quota, scoped tests |
| Manager | Host lifecycle/configuration, observability, backup/restore, scoped tests |
| QA | Shared test plan and reservations, T2–T4 evidence and failure triage |
| Regression Reviewer | Independent read-only findings with severity, path and evidence |
| Documentation | RU/EN parity, architecture and accurate release status |

Prefer GPT-6.2 Sol Medium for routine work and High for complex analysis and
review. Use higher supported effort when warranted for complex security and
consider EAR first for separable expensive research. Verify IDs and effort for
the current surface, report unavailable profiles and use a supported fallback
without weakening a security gate. See [native tooling](tooling.md).

## Decisions and completion (В174–В180)

Take reversible engineering decisions within scope. Owner decisions are
required for changes outside scope to product behavior or design, significant
architecture, compatibility, privacy or security tradeoffs, and new production
dependencies or user restrictions. Keep prior decisions and group new questions
without delaying ready work. Record evidence, options and consequences, a
recommendation and the affected work. Continue independent work while waiting.

For substantial tasks, maintain a durable compact checkpoint in an allowed
project location with requirements, DAG, owners, baseline and contract,
decisions, progress, evidence, blockers, open risks and next ready tasks.
Update it at milestones and before pausing, then resume from it after context
changes. Keep raw sensitive logs, personal data and CONTINUE.md out of Git.

Continue after interim reports while work is ready. Distinguish in progress,
complete, blocked and paused or budget-limited. Report blockers, required
environment/permissions, exhausted budget, unresolved material security issues
or owner pauses when they prevent further work. Completion requires observable
acceptance evidence and independent review of completeness, preservation,
security, test validity, minimal scope and documentation. Resolve findings,
rerun affected or required checks and report any open gate to the owner.
Merge, tagging and publication retain their separate approvals.

## External Architecture Review (EAR-01–05)

EAR is an owner-mediated advisory review for separable, expensive research
that can use a public snapshot or explicitly approved minimal context. Start
with bounded local triage. Examples include library licensing, recovery and
threat modeling, and message retention/acknowledgment tradeoffs. Keep routine
coding, builds, tests, diagnosis and unpublished diffs local. Do not assume
independent quotas. For urgent security work, do required local analysis and
record the reason.

Prepare a self-contained prompt with EAR ID, exact public SHA or tag, links and
lines, approved requirements, question, facts versus assumptions, known gaps,
options, decision criteria and primary-source verification requests. Exclude
secrets, recovery codes, private worktrees, live invitations, raw logs and
personal data. For private dependencies, stay local or use a minimal anonymized
excerpt with explicit owner permission. Obtain separate authorization to push
anything for consultation.

Give the prompt to the owner for manual transfer and return, using the highest
effort available on the consultation surface where possible. Mark the dependent
item as awaiting owner/EAR and continue independent work. Review the response
against sources, local facts, current APIs, licenses and security constraints.
Record the EAR and owner decision, update contracts, plan and tests. Local
prototypes, verification, security and independent final diff review still apply.
Use the [task templates](../templates/task-records.md).
