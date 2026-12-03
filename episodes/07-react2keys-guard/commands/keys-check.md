---
description: Check your Next.js / AI-built app for React2Keys exposure - React2Shell versions (CVE-2025-55182) in your lockfiles, the keys to rotate, secrets shipped to the browser, keys in code, root containers
argument-hint: "[folder, default .]"
allowed-tools: Bash(python3:*), Bash(npm ls:*), Bash(pnpm list:*), Bash(yarn why:*), Bash(bun pm ls:*), Read, Grep, Glob
---

Use the `keys-audit` skill.

1. Run `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" project ${1:-.}`.
2. If there is no lockfile, run `npm ls next react-server-dom-webpack` (or the pnpm/yarn equivalent) to see what is really installed.
3. Report: the installed versions and whether each is patched, the rotate list (names only, never print key values), every public-prefixed secret and key in code with file:line, and the 7-point checklist status (OK / FAIL / CHECK).
4. If a version is vulnerable, say plainly: upgrade first, then rotate every key the server held, then run `scan.py host` on the server to look for the campaign's SSH key.
5. Ask which fixes to apply. Do not edit files before the user answers.
