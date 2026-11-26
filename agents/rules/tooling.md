# Native tooling references

Checked against official documentation on 2026-11-13. Recheck when changing these
mechanisms; avoid rereading vendor docs for ordinary product tasks.

- [Codex AGENTS.md](https://learn.chatgpt.com/docs/agent-configuration/agents-md)
  and [skills](https://learn.chatgpt.com/docs/build-skills): short durable rules,
  repo .agents/skills, name/description metadata and progressive context loading.
- [Codex subagents](https://learn.chatgpt.com/docs/agent-configuration/subagents),
  [configuration](https://learn.chatgpt.com/docs/config-file/config-reference),
  [models](https://learn.chatgpt.com/docs/models),
  [worktrees](https://learn.chatgpt.com/docs/environments/git-worktrees) and
  [Goals](https://developers.openai.com/cookbook/examples/codex/using_goals_in_codex)
  rechecked for the bootstrap on 2026-11-26. Standalone project roles live in
  `.codex/agents/` and inherit the session's permissions. Reviewer roles
  have read-only assignments and reduced tools where supported. This is an
  instruction boundary, not a filesystem sandbox. Start a fresh session in
  the worktree to load changed instructions and project configuration. Check
  discovered roles and skills on that surface, since the CLI, desktop and
  other clients can differ. If a named role is unavailable, assign its duties
  to an available agent without dropping independent review. If delegation
  itself is unavailable, continue ready work and report the missing gate.
  `codex --version`, `codex features list` and
  `codex debug models --bundled` identify the local build, feature flags and
  bundled model IDs/effort. They do not establish account entitlement.
  Use the [project templates](../templates/task-records.md) for durable progress
  in sessions with or without Goals.
- [Claude Code memory](https://code.claude.com/docs/en/memory) and
  [Gemini context imports](https://geminicli.com/docs/cli/gemini-md/): native files
  import the root entry point; local tool permissions remain independent.
- [Cursor rules](https://cursor.com/docs/rules) and
  [Copilot instructions](https://docs.github.com/en/copilot/how-tos/copilot-on-github/customize-copilot/add-custom-instructions/add-repository-instructions): thin native adapters reference the shared index.
- [GitHub events](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows),
  [environments](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments),
  [rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets): PR-only development verification, environment jobs after build,
  explicit main ancestry and immutable tags; settings require owner setup.

Promotion API contracts rechecked 2026-11-15 against official GitHub docs:
[workflow runs](https://docs.github.com/en/rest/actions/workflow-runs),
[attempt-specific jobs](https://docs.github.com/en/rest/actions/workflow-jobs),
[artifact metadata/download](https://docs.github.com/en/rest/actions/artifacts).
REST metadata has archive digests and run/SHA identity; artifact attempts are checked
against matching successful job intervals plus the original candidate index.
