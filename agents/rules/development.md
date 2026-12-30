# Development rules

## Git and approval boundaries

Fetch current `main`, inspect status, preserve unrelated user work. Primary edits
use working branches from main; direct main commits and force pushes to main are
forbidden. Disposable parallel task branches for an active integration working
branch may start from its current HEAD and must be folded back into that branch.
Start each new branch as `rename-me-before-pr`. If the name is already in use,
add a numeric suffix, starting with `rename-me-before-pr-2`. Before opening a PR,
review the final diff and rename the branch to describe the changes it contains.

For parallel task worktrees, integrate the needed commits into the current
integration working branch and run the affected checks on that integrated tree.
Then verify the temporary worktree is clean and no needed commit exists only on
its branch; remove that worktree and delete its branch. Do not retain finished
task branches as alternate product lines. Do not delete active, unintegrated or
user-owned worktrees/branches. This cleanup is separate from the post-PR merge
boundary and never authorizes a merge into `main`.

Use `work/{service}-v{version}` as the final name for single-component release
branches. For multi-component releases, use
`work/client-vX.Y.Z__server-vX.Y.Z`. Other work uses `work/docs-*`, `work/ci-*`,
`work/chore-*`. Keep a PR to one coherent task including code, tests, both READMEs,
documentation and landing pages as applicable. Push working branches within the
authorized task after affected final-state checks and public diff review.

Merge requires current successful PR CI and separate explicit owner permission.
Default to squash; delete the working branch after merge. Tags require successful
Release Candidate Preflight on the exact unchanged main SHA
with all selected artifacts ready, then separate release-tag permission. Publication
requires its own release-publish approval and reuses those bytes without rebuild.
A tag approval is not publication approval.
Never replace/delete published tags, binaries or images, or rewrite main history.
Fix post-merge errors in a new branch/PR; a failed pushed release tag gets a new
version. Documentation-only changes need no component release/version bump.

## Context and verification economy

Apply [autonomous development](autonomous-development.md) for behavior
preservation, independent review, coordination and owner decisions.

Start with the component map, then targeted search. Read relevant rules only.
Use [test routing](../testing/README.md). Prefer targeted checks during development.
Reuse successful checks only while code, inputs, config, dependencies and execution
environment are unchanged; record command, tree/diff, environment and result in
the task handoff. Rerun checks when their covered state changes. Never hide failures,
skip required integration tests or replace them with a apps/client/windows/build/unit suite.
Do not run npm ci while other jobs use node_modules; avoid unnecessary installs,
full builds and heavy tests. No test-result hash cache is required.

Before a manual `check.yml` dispatch, inspect active runs for the same branch,
component and QA mode. The ordinary Client, stock installed and source-native
modes have separate groups. Each group has `cancel-in-progress: true`: a new run
cancels an older one in that group even when their SHAs differ. Wait for the older
run to finish unless replacing it is intentional, and record a replacement as
cancelled evidence rather than a product failure. The opt-in EAR-14 installed
transition uses a separate group and excludes the other jobs; selecting its flag
does not combine its acceptance with the standard Client checks.

Before pushing run affected CI checks against the final candidate, inspect output
and exit codes, `npm run check:public`, and staged diff. List unavailable checks.
Local success does not guarantee GitHub success. After opening PR give its direct
CI link and hand control to the owner. Do not poll or watch CI without an explicit
request. Silence while waiting is not merge/tag/publication consent. Initiate each
approval request when that concrete stage is ready; do not infer later approvals.

## Documentation, legal and UI

Release notes are final public user documentation before PR merge. Apply
REL-NOTES-01…06 in [RELEASING.md](../../architecture/releasing.en.md): no temporary publication/CI
statuses or advance success claims; review RU/EN for equal accuracy. Actual results
belong in Actions, with optional confirmed run links. Run check-release-notes and
its tests. Existing public body edits require separate owner permission and must
preserve tags/assets; follow [recovery](../../architecture/release-recovery.en.md).

Keep README.md/README.ru.md and all corresponding docs/*.en.md and *.ru.md aligned; they and the landing pages present PawTalk.
Detailed constraints belong in docs/ and SECURITY.md. Describe real behavior and
limits. A short feature-documentation gap between merge and release is allowed;
use permanent download links, never guessed future assets. Do not make post-release
version-only commits. Preserve historical release descriptions as historical.
Preserve AGPL-3.0-only and third-party notices. Never commit credentials, live
invitations, recordings, personal network reports, CONTINUE.md, manager/generated/,
downloaded tools or build output. No new production dependencies without approval.
Before removing redundant assets from an older release, verify their complete
contents survive in its license archive, preserve the installer/tag, and update
affected checksums/body links. Never replace published binaries. Client assets
remain compact: installer, signed update manifest, SHA256SUMS and one license ZIP
containing LICENSE, THIRD_PARTY_NOTICES.md and licenses/; no duplicate source archive.

Stacked input/select/textarea fields, including conditional E2EE fields, use shared
`.form-fields` with 20px gap; columns use `.form-grid`. No screen-specific spacing
patch or label + label margins. Inspect actual geometry in every affected/nested
dialog. Modal action rows share flex align-items:center, equal minimum button
heights and reset inherited margins; measure button centers. Localize SDK/API enum
values (including quality tooltips), with localized fallback for unknown values.
Check English/Russian, normal/reduced motion, empty/populated clipboard and actual
Electron/native APIs when affected; add regression coverage for CI-only failures.
Do not mock nonexistent platform APIs or rely on workstation defaults.

## Client performance diagnostics

Client timing collection is off by default. To capture a local trace, uncomment
the `clientPerformance` import and the `diagnostics` option in
`apps/client/windows/electron/main.cjs`, then restart the Client or `review.cmd`.
Read `diagnostics/client-performance.jsonl` under that client's `userData`
directory. A default `review.cmd` profile uses `release/review-api2-profile`.
Re-comment both lines after collecting the trace. Keep trace files out of Git.
