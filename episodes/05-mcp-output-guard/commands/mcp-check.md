---
description: Check your MCP servers and past sessions for text that gives your AI agent instructions you never asked for (hide this from the user, show this link, call this tool)
argument-hint: "[days of sessions to search, default 30]"
allowed-tools: Bash(python3:*), Bash(claude mcp list:*), Read, Grep, Glob
---

Use the `mcp-output-audit` skill.

1. Run `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" sessions --days ${ARGUMENTS:-30}`.
2. If `.mcp.json` exists in the project, run `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" mcp-json .mcp.json`. Run `claude mcp list` to see the other configured servers and say which ones are remote (checked only through their results).
3. For every finding, show the server, the tool, the exact sentence, and what it asked the agent to do. Say whether the agent in that session followed it, if the transcript shows it.
4. Report as a table: server, tool, category, sentence, recommended action (deny tool / ignore server after review / ask vendor / redact mode), then the 7-point checklist status.
5. Ask the user which deny rules or settings to add. Do not edit settings before they answer.
