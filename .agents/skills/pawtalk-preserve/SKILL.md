---
name: pawtalk-preserve
description: Capture existing PawTalk behavior before significant changes or independently review a candidate for behavior regressions.
metadata:
  short-description: Capture and review behavior baselines
---

1. Select the affected entry points and contracts using the
   [component map](../../../agents/architecture/components.md). Fill the
   [baseline record](../../../agents/templates/task-records.md) from the base
   implementation, tests and actual interactions as applicable.
2. Mark each scenario as required change or preserved behavior before editing.
   Where coverage is missing, characterize important existing interactions.
3. Independently compare removals, handler and state changes, test expectations
   and observed final behavior against the baseline. Cite findings with path,
   severity and evidence. Follow the [preservation policy](../../../agents/rules/autonomous-development.md).
