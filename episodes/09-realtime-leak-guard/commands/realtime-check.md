---
description: Check your AI-built app's live updates for leaks - realtime channels, socket rooms and push feeds that any browser can join (Supabase Realtime, socket.io, Pusher, Firebase), and walk you through the three-browser test
argument-hint: "[folder, default .]"
allowed-tools: Bash(python3:*), Read, Grep, Glob
---

Use the `realtime-audit` skill.

1. Run `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" project ${1:-.}`.
2. For every finding, open the file and confirm it: who can reach this channel / room / feed, and where does the server check that the logged-in user owns it?
3. List every live feed the app has (Supabase channels, postgres_changes subscriptions, socket.io events, Pusher channels, Firebase listeners, SSE endpoints): file:line, what it carries, who decides who receives it (server policy / client filter / nobody).
4. Report the findings with file:line, and the 7-point checklist status (OK / FAIL / CHECK). Dashboard settings ('Allow public access' in Supabase Realtime Settings) are not in the repo: mark them CHECK and say where to look.
5. Give the user the three-browser test for their worst feed, written for their app (which page to open in each browser, what event to trigger, what each browser must see).
6. Ask which fixes to apply. Do not edit files before the user answers.
