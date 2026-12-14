---
description: Check your AI-built app for runaway LLM spend - LLM calls in never-ending loops, unlimited retries, calls with no output cap, no app-side budget, no rate limit on AI routes, AI keys shipped to the browser
argument-hint: "[folder, default .]"
allowed-tools: Bash(python3:*), Read, Grep, Glob
---

Use the `spend-audit` skill.

1. Run `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" project ${1:-.}`.
2. Read the call sites it lists. For each one marked `output cap: unknown`, open the file and check where the options come from.
3. Report: the call-site table (file:line, provider, output cap, in loop, budget check), every finding with file:line, and the 7-point checklist status (OK / FAIL / CHECK). Points 1, 3 and 7 live in the provider console: mark them CHECK and say exactly where to look (Google Cloud spend caps, AWS spend limits, Anthropic Console spend limits).
4. Say plainly which finding could run up the biggest bill overnight, and fix that one first.
5. Ask which fixes to apply. Do not edit files before the user answers. Never print key values.
