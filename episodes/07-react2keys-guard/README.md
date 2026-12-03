<div align="center">

<img src="assets/cover.png" alt="react2keys-guard: a year-old bug is still stealing keys. A Claude Code hook blocks npm install next@15.2.3 (React2Shell, CVSS 10) and a NEXT_PUBLIC_ OpenAI key, then allows next@15.2.9." width="100%">

# react2keys-guard

**React2Shell was patched a year ago. An automated campaign is still using it to steal AI, cloud and database keys from Next.js servers. This stops Claude Code from putting your app back in its path, and tells you which keys to rotate.**<br>
A free Claude Code plugin from *Vibe Code Rescue* episode 7.

[![License: MIT](https://img.shields.io/badge/License-MIT-FFD43B.svg)](../../LICENSE)
[![Claude Code plugin](https://img.shields.io/badge/Claude%20Code-plugin-35D6E8)](#-install)
[![Python 3.8+ · zero deps](https://img.shields.io/badge/python-3.8%2B%20%C2%B7%20zero%20deps-5BE49B)](#-install)

[Install](#-install) · [What it blocks](#-what-it-blocks) · [Audit your app](#-audit-your-app) · [Checklist](#-the-7-point-checklist)

🛠️ **Shipping a Next.js app you built with AI?** I'll patch it, move the keys off the browser, rotate what leaked and launch it: [Fix, secure & launch your AI-built app](https://www.fiverr.com/mehdigolzari/fix-secure-and-launch-your-ai-built-app-from-claude-code-cursor-or-lovable)

</div>

---

## 🔥 Why this exists

On 3 December 2025, React and Next.js published fixes for **React2Shell (CVE-2025-55182, CVSS 10)**: one request, with no login, could run code inside a Next.js server ([GitHub advisory](https://github.com/advisories/GHSA-9qr9-h5gf-34mp)). On 30 November 2026, CloudSEK published what happens to the servers that never got the fix ([CloudSEK, "React2Keys"](https://www.cloudsek.com/blog/react2keys-react2shell-ai-powered-credential-theft)):

- **50,000+ credentials from 19,000+ victims**, tied to **400+ organizations** (CloudSEK's figures): AI provider keys (Anthropic, OpenAI, Google Gemini and others), cloud, database, payment, registrar and crypto keys.
- **Minutes, not days.** The campaign polls six public Certificate Transparency logs **every three minutes**, so a new HTTPS certificate can turn into a scan target within minutes of a deploy.
- **Your keys are the prize.** Once inside, it matches every environment variable against a credential pattern and reads `.env` files, cloud credential files, SSH keys and the Kubernetes service-account token. Stolen keys are tested against **roughly ten LLM providers**; stolen Claude Code login tokens are refreshed and used for inference billed to the victim.
- **The patch alone doesn't end it.** It appends its own SSH key to `authorized_keys`, *"so patching does not remove access"*, and stolen keys keep working until you rotate them.

Nobody guessed a password. The server ran a version with a public fix, and it held every key in plain environment variables. `create-next-app`, which many AI tools run to start a project, writes an exact `next` version into `package.json`, and a lockfile keeps that version until someone upgrades it on purpose. This plugin makes Claude Code stop before it installs one, and gives you the rotate list if you already shipped one.

## ⚡ Install

In Claude Code:

```bash
/plugin marketplace add mgmehdiforme/vibe-code-rescue
/plugin install react2keys-guard@vibe-code-rescue
```

You need `python3` 3.8+ and nothing else: no pip, no npm, no API key, nothing leaves your machine.

## 🛡 What it blocks

Before every `Bash`, `Write`, `Edit` and `MultiEdit`, the hook checks what the change **adds**:

| When Claude is about to… | Decision |
|---|---|
| install a React2Shell version: `npm install next@15.2.3`, `pnpm add next@16.0.6`, `yarn add react-server-dom-webpack@19.1.0`, `bun add …` | **blocked** (with the fixed version for that line) |
| pin one in `package.json` (`"next": "15.2.3"`, also `overrides` / `resolutions`) | **blocked** |
| put a secret behind a public prefix: `NEXT_PUBLIC_OPENAI_API_KEY`, `VITE_GEMINI_API_KEY`, `EXPO_PUBLIC_…_SERVICE_ROLE_KEY` (in `.env` files or code) | **blocked**: the build copies it into JavaScript every visitor downloads |
| write a literal key into code or config: `sk-ant-…`, `sk-proj-…`, `AIza…`, `AKIA…`, `sk_live_…`, `sb_secret_…`, `ghp_…` | **blocked** |
| allow a range whose floor is vulnerable (`"next": "^15.2.3"`) | asks you: an old lockfile can keep the old version |
| install a version that is safe from React2Shell but below the latest patch for its line (`next@15.2.6`) | asks you: later denial-of-service and source-exposure fixes are missing |

Versions come straight from the advisories ([next](https://github.com/advisories/GHSA-9qr9-h5gf-34mp), [react-server-dom-*](https://github.com/advisories/GHSA-fv66-9v8q-g76r)): first fixed `next` versions are **15.0.5 · 15.1.9 · 15.2.6 · 15.3.6 · 15.4.8 · 15.5.7 · 16.0.7** (plus canaries 15.6.0-canary.58 and 16.1.0-canary.12, named in the advisory text), and `react-server-dom-*` **19.0.1 · 19.1.2 · 19.2.1**. React's [update instructions](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components) (updated 26 Jan 2026) go further: install the latest patch for your line (**14.2.35 · 15.0.8 · 15.1.12 · 15.2.9 · 15.3.9 · 15.4.11 · 15.5.10 · 16.0.11 · 16.1.5**), which also closes the follow-up denial-of-service and source-exposure CVEs. The scanner reports a version between the two as `outdated-patch` (medium).

Server keys in `.env`, `.envrc`, `*.env` and `.dev.vars` files are fine. Firebase web config (`apiKey` next to `authDomain`), publishable/anon keys, Algolia search-only, Mapbox and analytics keys are public by design and left alone; docs (`.md`) are not checked for variable names.

To allow something on purpose, **you** add `r2k-guard: ignore <reason>` on that line (or the line above), or a glob to `.r2kignore`. The hook never tells the model how to bypass it: a marker that arrives in the same edit as the problem only turns the block into a question for you, and any change to `.r2kignore` asks first. Modes: `R2K_GUARD_MODE=block` (default), `ask`, `warn`, `off`.

It's a tripwire for the shapes AI tools generate, not a full security review.

## 🔍 Audit your app

```bash
/keys-check
```

or ask *"were my keys exposed?"*. The `keys-auditor` agent reads your lockfiles, finds where the app is deployed, lists every secret the server can read and checks the browser side.

Without Claude Code (exit code 1 when something high is found, so it works in CI):

```bash
python3 scripts/scan.py project .     # lockfile versions, the rotate list, public secrets, keys in code, root containers
python3 scripts/scan.py host          # on YOUR server: the campaign's SSH key (CloudSEK IOC) + every key that can log in
```

`project` reads the versions that are **really installed** (package-lock v1–v3, pnpm v5–v9, yarn classic and berry, text `bun.lock`; for binary `bun.lockb` it tells you to run `bun pm ls`), not just what `package.json` says, and in a monorepo it uses the lockfile at the workspace root. Key values are never printed: names, kind and the first 4 characters only.

The demo app in [`tests/fixtures/vulnerable-app`](tests/fixtures/vulnerable-app) has every mistake (7 findings, 6 high); [`fixed-app`](tests/fixtures/fixed-app) is the same app done right (0 findings). I checked the parser against real `npm` and `pnpm` lockfiles for `next@15.2.3`, and ran the scanner on 22 of my own projects. The first version mistook a CodeMirror `dockerfile.js` file for a Dockerfile and flagged two fake keys in test files; both are fixed. It also found one real problem: a live GitHub token sitting in an AI agent's notes file in one of my repos, copied there from a git remote URL. Then an independent review found 10 more bugs (the deny message told the model how to bypass the hook, Firebase configs were blocked, `npm i next@15.2.3;` slipped through, monorepos and `.github/` were mishandled); all 10 are fixed and covered by the 34 tests.

**The 2-minute check with plain shell:**

```bash
npm ls next react-server-dom-webpack     # compare with the versions above
grep -rn "NEXT_PUBLIC_.*\(KEY\|SECRET\|TOKEN\)" .env* src app components 2>/dev/null
```

Then, if any app ever ran a vulnerable version on the internet: rotate every key that server could read, and look at `~/.ssh/authorized_keys` on it.

## ✅ The 7-point checklist

1. The installed `next` (and any `react-server-dom-*`) is the latest patch for its line, and at least the React2Shell fix: check the lockfile or `npm ls next`, not `package.json`.
2. Every app in the repo is patched or taken down: monorepo packages, old demos, preview deployments.
3. If one ran a vulnerable version on the internet, every key its server could read is rotated (AI, cloud, database, payment, registrar, messaging, secrets-manager tokens).
4. No secret has a public prefix (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`): the browser calls your server, your server calls the AI provider.
5. No key is written in code, config or Docker files.
6. AI provider keys have a monthly spend limit and usage alerts.
7. The server runs as a non-root user, and `authorized_keys`, cron jobs and SSH logins were reviewed.

Fix recipes for each point (the upgrade, the rotation order, moving a browser AI call to a route handler, a non-root Dockerfile, the server check) are in the [`keys-audit` skill](skills/keys-audit/SKILL.md).

## 🎬 The episode

**Video:** https://www.youtube.com/watch?v=nXxMGKol_0s
**Sources:** [CloudSEK: React2Keys (30 Nov 2026)](https://www.cloudsek.com/blog/react2keys-react2shell-ai-powered-credential-theft) · [GitHub advisory: next (GHSA-9qr9-h5gf-34mp)](https://github.com/advisories/GHSA-9qr9-h5gf-34mp) · [GitHub advisory: React Server Components (GHSA-fv66-9v8q-g76r)](https://github.com/advisories/GHSA-fv66-9v8q-g76r) · [React: Critical Security Vulnerability in React Server Components](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components) · [Claude Code hooks](https://code.claude.com/docs/en/hooks)

## ❓ FAQ

**I'm on Vercel. Am I safe?** Patch anyway: the fix is the upgrade, wherever the app runs. CloudSEK's report covers Kubernetes pods, Lambda, ECS Fargate, PM2 hosts and plain containers.<br>
**I upgraded months ago.** Good. If the old version was live on the internet before that, the keys it held may already be in someone's list. Rotating is cheap; a stolen AI key is billed to you.<br>
**My app uses Vite / Lovable, not Next.js.** React2Shell needs React Server Components, so a plain Vite SPA is not affected. The public-prefix and keys-in-code checks still apply (`VITE_` values ship to the browser too).<br>
**Is the Pages Router affected?** The Next.js advisory names "Next.js 15.x and 16.x using the App Router" (and 14.3 canaries). Upgrading is still the safe answer: the fixes are small patch releases on your line, and React's update instructions cover 13.3 and later.<br>
**Why "a year"?** The fix shipped on 3 Dec 2025; this episode is out on 3 Dec 2026.

## 🧰 What's inside

```
.claude-plugin/plugin.json        plugin manifest
hooks/hooks.json                  PreToolUse on Bash | Write | Edit | MultiEdit
scripts/guard.py                  the hook (block / ask / warn / off)
scripts/scan.py                   project scanner + server check (CLI + CI)
scripts/r2k_lib.py                version ranges, lockfile parsers, secret checks
skills/keys-audit/                what to look for + fix recipes
commands/keys-check.md            /keys-check
agents/keys-auditor.md            read-only auditor agent
tests/test_guard.py               python3 tests/test_guard.py (34 tests)
tests/fixtures/                   vulnerable-app and fixed-app demo projects
```

---

Built by **Mehdi Golzari**. I take AI-built apps from prototype to production.
Shipping an app you built with v0, Lovable, Cursor or Claude Code? → [I'll fix, secure and launch it](https://www.fiverr.com/mehdigolzari/fix-secure-and-launch-your-ai-built-app-from-claude-code-cursor-or-lovable)
