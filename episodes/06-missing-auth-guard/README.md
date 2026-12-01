<div align="center">

<img src="assets/cover.png" alt="missing-auth-guard: your login screen is not your backend. A Claude Code hook blocks an edge function with verify_jwt = false and asks about an id lookup with no owner check." width="100%">

# missing-auth-guard

**Your app has a login screen. Does the backend behind it check who is calling? This stops Claude Code from shipping endpoints that answer anyone.**<br>
A free Claude Code plugin from *Vibe Code Rescue* episode 6.

[![License: MIT](https://img.shields.io/badge/License-MIT-FFD43B.svg)](../../LICENSE)
[![Claude Code plugin](https://img.shields.io/badge/Claude%20Code-plugin-35D6E8)](#-install)
[![Python 3.8+ · zero deps](https://img.shields.io/badge/python-3.8%2B%20%C2%B7%20zero%20deps-5BE49B)](#-install)

[Install](#-install) · [What it blocks](#-what-it-blocks) · [Audit your app](#-audit-your-app) · [Checklist](#-the-7-point-checklist)

🛠️ **Launching an AI-built app?** I'll find the endpoints that answer anyone, fix them and ship it: [Fix, secure & launch your AI-built app](https://www.fiverr.com/mehdigolzari/fix-secure-and-launch-your-ai-built-app-from-claude-code-cursor-or-lovable)

</div>

---

## 🔥 Why this exists

AI app builders write the screens and the backend in one go. The login screen looks finished, so nobody asks whether the code behind it checks who is calling. Two reports from the last week of November 2026 show what happens when it doesn't:

- **An endpoint that never asked "is this yours?"** At one AI app builder (Orca Security did not name it), a single API endpoint returned any project's database integration, live database key included, to any logged-in user of the platform. Nothing checked that the caller owned the project, and project IDs were small sequential integers. Counting through one ID range returned live credentials for **thousands of projects across dozens of organizations** ([Orca Security, 25 Nov 2026](https://orca.security/resources/blog/how-ai-app-builders-leak-their-own-credentials)).
- **Edge functions that answer anyone.** In the same research, AI-generated Supabase edge functions held a `service_role` key, which bypasses Row Level Security, and one builder shipped them with the JWT gateway turned off, *"so the function answers anyone who calls it"* (same source).
- **Login screens that only live in the browser.** Pluto Security found **16,666** ChatGPT Sites in public sources; **77%** were open to anyone. Its finding on homemade logins: when the app bundles its data into its code, *"every visitor downloads it before the login form appears"* ([Pluto Security](https://pluto.security/blog/exposed-chatgpt-sites/)).

Nobody broke in. The doors were never locked: a missing check, written by a tool that was asked for a working app, not a safe one. This plugin makes Claude Code stop and ask before it writes one.

## ⚡ Install

In Claude Code:

```bash
/plugin marketplace add mgmehdiforme/vibe-code-rescue
/plugin install missing-auth-guard@vibe-code-rescue
```

You need `python3` 3.8+ and nothing else: no pip, no npm, no API key, nothing leaves your machine.

## 🛡 What it blocks

Before every `Write`, `Edit` and `MultiEdit`, the hook checks what the change **adds** (an old file doesn't block every small edit):

| When Claude is about to write… | Decision |
|---|---|
| `verify_jwt = false` in `supabase/config.toml` for a function whose code checks nothing (no `withSupabase` auth mode, `getUser` or signature), or `supabase functions deploy --no-verify-jwt` in a script | **blocked** |
| an edge function / API handler that uses the `service_role` / `sb_secret_` key (or `supabaseAdmin`) and never checks the caller | **blocked** |
| a login or admin gate that only exists in browser code (`password === "…"`, `VITE_ADMIN_PASSWORD`, `localStorage.getItem("isAdmin")`) | **blocked** |
| an API handler that reads or writes the database with no session / JWT check | asks you |
| a record loaded by an id from the request with no owner in the query (`user_id`, owner, membership): the IDOR from the Orca report | asks you |

Each handler is checked on its own: a protected `GET` does not hide an unprotected `DELETE` in the same file.

Built for the shapes AI tools generate most: Supabase edge functions (including the `withSupabase` wrapper), Next.js route handlers and `pages/api`, SvelteKit/Nuxt server routes. Common Express/Hono/Fastify and FastAPI/Flask patterns are covered too (route middleware, `app.use(auth…)`, `jwt()`, `Depends(get_current_user)`).

A webhook or health check that is public on purpose? Add `auth-guard: public <reason>` in the file (or on the `verify_jwt = false` line), or list globs in `.authguardignore`. Modes: `AUTH_GUARD_MODE=block` (default), `ask` (ask for everything), `warn`, `off`.

These are plain-text checks for the shapes AI tools usually generate. It's a tripwire, not a full security review.

## 🔍 Audit your app

```bash
/auth-check
```

or ask *"can anyone call my backend?"*. The `auth-auditor` agent lists every endpoint, who can call it today, where the check is (or isn't) and whether each lookup filters by owner.

Without Claude Code (exit code 1 when something is found, so it works in CI):

```bash
python3 scripts/scan.py project .                                   # scan the code
python3 scripts/scan.py probe https://<ref>.supabase.co/functions/v1/<name>    # call YOUR function without a login
python3 scripts/scan.py probe 'https://your-app.com/api/projects/{id}' --ids 1-5   # can a stranger count through ids?
```

`probe` never sends a login, cookie or secret key (it refuses to), only uses GET/HEAD/OPTIONS, never follows redirects (a redirect to your login page counts as protected), caps at 20 requests and is for apps you own.

The demo app in [`tests/fixtures/vulnerable-app`](tests/fixtures/vulnerable-app) has all five mistakes (10 findings, 7 high); [`fixed-app`](tests/fixtures/fixed-app) is the same app done right (0 findings). Before publishing, I ran the scanner on 18 of my own projects (about 1,000 files): the first version mistook a browser `api.put("/settings", …)` call for a server route. That's fixed and covered by a test, and the scan is now clean on all 18. Then an independent review found 12 more bugs (the probe followed redirects, one protected handler hid an unprotected one in the same file); all 12 are fixed and have tests.

**The 2-minute check with plain shell:**

```bash
grep -n "verify_jwt" supabase/config.toml supabase/config.jsonc
curl -s -o /dev/null -w "%{http_code}\n" https://<ref>.supabase.co/functions/v1/<name>   # you want 401
```

A 401 only proves the gateway works. Then log in as user A, resend an API call that loads A's record with another id, and open your app in a private window, logged out: is the data already in the page source, the JavaScript files or the network tab?

## ✅ The 7-point checklist

1. Every edge function has `verify_jwt = true`, unless it checks a signature or secret key itself, or is public on purpose with no private data.
2. Every function that uses the `service_role` key reads the caller first and rejects when there is none.
3. Every API route that touches data checks the session on the server (401 when there is none).
4. Every lookup by id also filters by the owner or checks membership (404 for someone else's record).
5. No password, admin flag or "unlocked" state lives in browser code or localStorage; data loads only after the server checked the user.
6. Ids in URLs are not guessable (UUIDs), as a second layer, never as the only check.
7. A no-login request to every data endpoint returns 401/403, in CI after each deploy.

Fix recipes for each point (Supabase `auth.getUser` + owner filter, forwarding the caller's JWT so RLS applies, Next.js session + `userId` in the same query, signed webhooks, replacing a browser-only login) are in the [`auth-audit` skill](skills/auth-audit/SKILL.md).

## 🎬 The episode

**Video:** https://www.youtube.com/watch?v=NGfs_G_P80Q
**Sources:** [Orca Security: How AI App Builders Leak Their Own Credentials](https://orca.security/resources/blog/how-ai-app-builders-leak-their-own-credentials) · [Pluto Security: 16,666 exposed ChatGPT Sites](https://pluto.security/blog/exposed-chatgpt-sites/) · [Supabase: function configuration (verify_jwt)](https://supabase.com/docs/guides/functions/function-configuration) · [Supabase: securing edge functions](https://supabase.com/docs/guides/functions/auth) · [Claude Code hooks](https://code.claude.com/docs/en/hooks)

## ❓ FAQ

**I already have Row Level Security. Am I safe?** Not if a function uses the `service_role` key: that key skips every policy. The [episode 3 plugin](../03-supabase-rls-guard) checks your RLS; this one checks the code that goes around it.<br>
**My middleware requires a login for `/api`.** The scanner sees that (Auth.js, Clerk, Supabase SSR helpers) and stops asking about missing session checks. It still asks about id lookups: a login is not ownership.<br>
**Will it nag on every edit?** No. It only reports problems the edit adds, and it stays quiet on routes that don't touch data (health checks) and on client code that compares two inputs (`password !== confirm`).<br>
**Is it a pentest?** No. It catches the common shapes in your code, and `probe` checks your deployed URLs without a login. For a full review, see below.

## 🧰 What's inside

```
.claude-plugin/plugin.json        plugin manifest
hooks/hooks.json                  PreToolUse on Write | Edit | MultiEdit
scripts/guard.py                  the hook (block / ask / warn / off)
scripts/scan.py                   project scanner + no-login probe (CLI + CI)
scripts/mag_lib.py                the five checks
skills/auth-audit/                what to look for + fix recipes
commands/auth-check.md            /auth-check
agents/auth-auditor.md            read-only auditor agent
tests/test_guard.py               python3 tests/test_guard.py (57 tests)
tests/fixtures/                   vulnerable-app and fixed-app demo projects
```

---

Built by **Mehdi Golzari**. I take AI-built apps from prototype to production.
Shipping an app you built with Lovable, Cursor or Claude Code? → [I'll fix, secure and launch it](https://www.fiverr.com/mehdigolzari/fix-secure-and-launch-your-ai-built-app-from-claude-code-cursor-or-lovable)
