<div align="center">

<img src="assets/cover.png" alt="realtime-leak-guard: a user ID is a filter, not a lock. A Claude Code hook blocks per-user realtime channels anyone can join and socket rooms the client picks, and allows a private channel." width="100%">

# realtime-leak-guard

**Gemini's live-update feed sent chat titles from other people's accounts to a signed-out browser. The user ID in the subscription was a filter, not an access check. This stops Claude Code from writing live updates that anyone can receive, and shows you how to prove yours are private.**<br>
A free Claude Code plugin from *Vibe Code Rescue* episode 9.

[![License: MIT](https://img.shields.io/badge/License-MIT-FFD43B.svg)](../../LICENSE)
[![Claude Code plugin](https://img.shields.io/badge/Claude%20Code-plugin-35D6E8)](#-install)
[![Python 3.8+ · zero deps](https://img.shields.io/badge/python-3.8%2B%20%C2%B7%20zero%20deps-5BE49B)](#-install)

[Install](#-install) · [What it blocks](#-what-it-blocks) · [Audit your app](#-audit-your-app) · [Checklist](#-the-7-point-checklist) · [Three-browser test](#-the-three-browser-test)

🛠️ **Shipping an app with live updates, chat or notifications?** I'll lock down every feed and launch it: [Fix, secure & launch your AI-built app](https://www.fiverr.com/mehdigolzari/fix-secure-and-launch-your-ai-built-app-from-claude-code-cursor-or-lovable)

</div>

---

## 🔥 Why this exists

Security researcher Paul Koeck [published the write-up on 19 December 2026](https://paul.koeck.dev/writeups/gemini-chat-titles); it was discussed on [Hacker News](https://news.ycombinator.com/item?id=50980867) the next day. From the write-up:

- Some Gemini tasks take a while, so the browser subscribes to a live-update service (Google calls the subscription a **watch**) and gets told when a task changes.
- The watch the researcher's browser asked for contained **their own user ID**. Koeck left that part out. The watch still opened, and **updates for other people's chats** started arriving.
- Koeck tried it **signed out**: no cookies, no token. Same feed.
- Each update carried the **chat title** Gemini generated from the prompt, already while the task was still *in_progress*, plus a stable pseudonymous ID per user. No full prompts or replies.
- The service *did* have an access check: private objects were rejected with `UNAUTHENTICATED`. But Gemini's per-user notifications were marked **public**. The user ID was part of the path used to *match* events. It didn't make them private.

Reported 7 September, marked fixed 19 November, confirmed fixed by the researcher on 28 November, reward **$31,337** from Google's Vulnerability Reward Program.

**Why this matters for your app.** AI apps are full of live updates: "your task finished", streaming chat, notifications, collaborative docs. AI coding tools build them the quick way: a channel named after the user, a room the browser asks to join, a filter on `user_id`. All three look private. None of them is an access check. Whoever decides who **receives** an event has to be the server.

## ⚡ Install

In Claude Code:

```bash
/plugin marketplace add mgmehdiforme/vibe-code-rescue
/plugin install realtime-leak-guard@vibe-code-rescue
```

You need `python3` 3.8+ and nothing else: no pip, no npm, no API key, nothing leaves your machine.

## 🛡 What it blocks

Before every `Write`, `Edit` and `MultiEdit` (and every `Bash` command, only to catch changes to the allowlist), the hook checks what the change **adds** (it compares the file before and after, so problems you already had don't block unrelated edits):

| When Claude is about to… | Decision |
|---|---|
| open a **Supabase Realtime** channel named after a user / chat / room (`` channel(`tasks:${userId}`) ``, `'room-' + id`) for broadcast or presence **without** `{ config: { private: true } }` | **blocked** |
| `socket.join(...)` (socket.io), `join_room(...)` (Flask-SocketIO) or `enter_room(...)` (python-socketio) with a room taken from the **client** (event payload, also through a local variable; `handshake.query` / `handshake.auth`) and no access check before it | **blocked** |
| subscribe or trigger a per-user **Pusher** channel that is not `private-` / `presence-` | **blocked** |
| write a policy on `realtime.messages` that never checks the topic: `using (true)`, `using (auth.uid() is not null)`, … (no `realtime.topic()`) | **blocked** |
| write **Firebase** rules that let anyone read user data: `allow read: if true` on a per-user path (users, chats, messages…), the console's *test mode* rule `if request.time < …`, `".read": true` | **blocked** |
| write Firebase rules where *any signed-in user* can read user data (`if request.auth != null`, `".read": "auth != null"`), or a public read on a path that may be public on purpose | asks you |
| filter a `postgres_changes` subscription on `user_id=eq.…` / owner / tenant | asks you: *the filter isn't security, RLS on the table is; is it on?* |
| send user data (title, message, email, userId…) to **every** socket: `io.emit`, `socket.broadcast.emit`, `wss.clients.forEach(send)` (socket.io or plain `ws`), `socketio.emit` without `to=`, Flask-SocketIO `emit(..., broadcast=True)` | asks you |
| put content (a title, prompt, message, email) into a channel name | asks you (Gemini's titles travelled inside the event path) |

Comments are masked before matching; `.md` files are never checked. To allow something on purpose, **you** add `realtime-guard: ignore <reason>` on that line (or the line above), or a glob to `.realtimeguardignore`. The hook never tells the model how to bypass it: a marker that arrives in the same edit as the problem only turns the block into a question for you, an existing marker only covers its line while that line is unchanged, and any change to `.realtimeguardignore` (by an edit or a shell command) asks first. Modes: `REALTIME_LEAK_GUARD_MODE=block` (default), `ask`, `warn`, `off`.

**What it can't see.** It's pattern matching on one file at a time, not a type checker. It can't see dashboard settings (Supabase's *Allow public access* switch), an access check that lives in another file, named handler functions (`socket.on('join', handleJoin)`), NestJS `@SubscribeMessage` gateways, Laravel Echo, Ably capabilities, SSE endpoints, GraphQL subscriptions, or code written through shell commands. It's a tripwire for the shapes AI tools generate. The three-browser test below is the proof.

## 🔍 Audit your app

In Claude Code: `/realtime-check` (or ask the read-only `realtime-auditor` agent). Without Claude Code:

```bash
python3 episodes/09-realtime-leak-guard/scripts/scan.py project path/to/your-app
```

On the demo app in `tests/fixtures/leaky-app`:

```
Supabase channels: 3 (0 private) · live tables: messages · policies on realtime.messages: 1

Findings (13):
  [HIGH  ] public-user-channel   lib/taskUpdates.ts:8      `tasks:${userId}` is per-user but not private
  [HIGH  ] client-chosen-room    server/socket.js:7        joins the room the CLIENT named
  [HIGH  ] table-without-rls     supabase/migrations       app listens to `messages`, no RLS on it
  [HIGH  ] open-realtime-policy  supabase/migrations/…:3   policy on realtime.messages allows `true`
  [HIGH  ] open-rules            firestore.rules:5         `allow read` with no condition
  [MEDIUM] filter-not-access     lib/taskUpdates.ts:20     the filter is not security, RLS is
  [MEDIUM] broadcast-to-all      server/socket.js:10       user data sent to every client
  [MEDIUM] content-in-topic      lib/taskUpdates.ts:14     chat.title inside the channel name
  …
```

(Messages shortened here.) Exit code 1 when anything high is found, so it works as a CI step. With `supabase/migrations/` present it also checks that every table you stream with `postgres_changes` has Row Level Security enabled.

## ✅ The 7-point checklist

1. **Per-user topics are private.** Supabase: `private: true` on the channel and *Allow public access* **off** in Realtime Settings ([docs](https://supabase.com/docs/guides/realtime/authorization)). Pusher: `private-` channels.
2. **The server decides who joins.** A policy on `realtime.messages` that checks the topic against `auth.uid()`, or an auth middleware + membership check before `join()`. Never a room name taken from the client as-is.
3. **Database changes go through RLS.** Tables streamed with `postgres_changes` have RLS on and a SELECT policy for the owner; Realtime only sends a row to a subscriber who can read it ([docs](https://supabase.com/docs/guides/realtime/postgres-changes)). The `filter` is not security, and DELETE events are not checked by RLS.
4. **No content in names.** Topic and room names hold opaque IDs, never titles, prompts or emails.
5. **No broadcast to everyone.** User data goes to the owner's room, not `io.emit`.
6. **Rules are closed by default.** No `allow read: if true` or test-mode dates on user data, no `".read": true`, and not just "any signed-in user".
7. **The three-browser test passes** (below).

## 🧪 The three-browser test

The step a scanner can't do, and the one the researcher would add to the regression test: *who gets told it changed?*

1. **Browser A**: sign in as the owner. **Browser B**: a different account. **Browser C**: a private window, signed out.
2. Open the page that listens in all three (or subscribe from dev tools to the same topic / room A uses; copy it from A's network tab).
3. In A, trigger the event: finish a task, rename a chat, send a message.
4. **Pass** = A receives it, B and C receive nothing.
5. If A receives nothing either, you proved nothing: the feed may just be offline. Fix the feed and run it again.

Fix recipes for Supabase (private channel + policy SQL), socket.io, Flask-SocketIO, Pusher and Firebase are in [`skills/realtime-audit/SKILL.md`](skills/realtime-audit/SKILL.md).

## 🎬 The episode

**Video:** https://www.youtube.com/watch?v=K1DTvNk6bKo
**Sources:** [Paul Koeck: How I got a live feed of everyone's Gemini chat titles](https://paul.koeck.dev/writeups/gemini-chat-titles) · [Hacker News discussion](https://news.ycombinator.com/item?id=50980867) · [Supabase: Realtime Authorization](https://supabase.com/docs/guides/realtime/authorization) · [Supabase: Postgres Changes](https://supabase.com/docs/guides/realtime/postgres-changes) · [Claude Code hooks](https://code.claude.com/docs/en/hooks)

## ❓ FAQ

**I use Supabase `postgres_changes` with RLS. Am I fine?** Mostly: Realtime only delivers a row to a subscriber who can read it. Check that RLS is actually on for every streamed table, that the SELECT policy is about the owner (not `using (true)`), and that you don't rely on DELETE events for private data.<br>
**My channel name has a random UUID in it. Isn't that private enough?** No. Gemini's feed held IDs too, and the researcher didn't need anyone's ID at all. IDs leak through URLs, logs and network tabs. A secret name is not an access check.<br>
**The browser drops events that aren't for this user.** Then the browser already received them. Hiding is not the same as not sending.<br>
**Does this slow my app?** No. The hook runs on Claude Code's edits, not in your app.

## 🧰 What's inside

```
.claude-plugin/plugin.json        plugin manifest
hooks/hooks.json                  PreToolUse on Bash (allowlist only) | Write | Edit | MultiEdit
scripts/guard.py                  the hook (block / ask / warn / off)
scripts/scan.py                   project scanner (CLI + CI)
scripts/rt_lib.py                 Supabase, socket.io, Flask-SocketIO, python-socketio, Pusher, SQL and Firebase checks
skills/realtime-audit/            checklist, fix recipes, the three-browser test
commands/realtime-check.md        /realtime-check
agents/realtime-auditor.md        read-only auditor agent
tests/test_guard.py               python3 tests/test_guard.py (60 tests)
tests/fixtures/                   leaky-app and safe-app demo projects
```

---

Built by **Mehdi Golzari**. I take AI-built apps from prototype to production.
Shipping an app you built with v0, Lovable, Cursor or Claude Code? → [I'll fix, secure and launch it](https://www.fiverr.com/mehdigolzari/fix-secure-and-launch-your-ai-built-app-from-claude-code-cursor-or-lovable)
