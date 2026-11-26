---
name: pawtalk-design
description: Specify or review a scoped PawTalk UI change using existing screens, interaction states and shared form rules.
metadata:
  short-description: Specify scoped PawTalk UI behavior
---

1. Capture the affected UX using
   [pawtalk-preserve](../pawtalk-preserve/SKILL.md). Use the existing layout,
   components, locale strings and interaction patterns as design inputs.
2. Specify the requested flows and relevant empty, error, disabled and focus
   states. Identify differences requiring owner decision before dependent UI work.
   Include accessibility, keyboard behavior and RU/EN in the design handoff.
3. Verify the approved flow through the real entry point. Apply the shared form,
   modal action and enum rules in [development](../../../agents/rules/development.md).
