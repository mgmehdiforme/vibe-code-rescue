---
description: Check your AI-built app for endpoints that answer anyone (edge functions with the JWT check off, service_role keys with no caller check, routes and id lookups with no owner check, browser-only logins)
argument-hint: "[folder, default .] [deployed base URL to probe, optional]"
allowed-tools: Bash(python3:*), Read, Grep, Glob
---

Use the `auth-audit` skill.

1. Run `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" project ${1:-.}`.
2. List every endpoint you can find (supabase/functions/*, app/**/route.ts, pages/api/**, server routes). For each: who should be able to call it, where the code checks that, and which rows it returns.
3. If the user gave a deployed URL, offer the no-login probe commands for their own endpoints (`scan.py probe <url>` and, for id routes, `--ids 1-5`). Run them only after the user confirms the app is theirs.
4. Report a table: endpoint, file:line, finding, severity, the exact fix (from the skill's recipes), then the 7-point checklist status (OK / FAIL / CHECK).
5. Ask which fixes to apply. Do not edit files before the user answers.
