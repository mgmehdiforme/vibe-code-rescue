<div align="center">

# Vibe Code Rescue 🛟

**Free Claude Code plugins that take AI-built apps from prototype to production.**<br>
One video, one checklist and one working tool per episode.

[![License: MIT](https://img.shields.io/badge/License-MIT-FFD43B.svg)](LICENSE)
[![Tests](https://github.com/mgmehdiforme/vibe-code-rescue/actions/workflows/test.yml/badge.svg)](https://github.com/mgmehdiforme/vibe-code-rescue/actions/workflows/test.yml)
[![YouTube](https://img.shields.io/badge/YouTube-@MehdiGolzari--AI--Dev-FF6B6B)](https://www.youtube.com/@MehdiGolzari-AI-Dev)

</div>

---

AI tools build the screens fast. They don't decide who can see your data, what goes into your prompts, or what happens on the first real deploy. Each episode of *Vibe Code Rescue* takes one real failure from the news, explains it in a short video, and ships a tool here so you can check and fix your own app.

## ⚡ Install the whole collection

```bash
/plugin marketplace add mgmehdiforme/vibe-code-rescue
```

Then install the plugin for the episode you need (below).

## 📺 Episodes

| # | Episode | Tool | Install |
|---|---|---|---|
| 9 | [Gemini's live feed leaked everyone's chat titles: a user ID is a filter, not a lock](episodes/09-realtime-leak-guard) · [▶ video](https://www.youtube.com/watch?v=K1DTvNk6bKo) | **realtime-leak-guard**: blocks per-user Supabase Realtime channels without private: true, socket rooms the client picks, public Pusher channels and open Firebase / realtime.messages rules; asks about filters used as security and broadcasts to every socket; scanner + three-browser test | `/plugin install realtime-leak-guard@vibe-code-rescue` |
| 8 | [A C$76K AI bill overnight: budget alerts are not spend caps](episodes/08-llm-spend-guard) · [▶ video](https://www.youtube.com/watch?v=f3iUZjKcDq4) | **llm-spend-guard**: blocks LLM calls in endless loops and unlimited retries, asks about calls with no output cap and overnight batch jobs; scanner for missing budgets, rate limits and public AI keys; copy-paste spend cap | `/plugin install llm-spend-guard@vibe-code-rescue` |
| 7 | [A year-old Next.js bug is still stealing AI keys: React2Keys (50,000+ credentials)](episodes/07-react2keys-guard) · [▶ video](https://www.youtube.com/watch?v=nXxMGKol_0s) | **react2keys-guard**: blocks React2Shell versions of next / react-server-dom-*, secrets behind NEXT_PUBLIC_/VITE_ and keys in code; lockfile scanner, rotate list, server check for the campaign's SSH key | `/plugin install react2keys-guard@vibe-code-rescue` |
| 6 | [AI app builders leaked thousands of projects' database keys: endpoints that never check the caller](episodes/06-missing-auth-guard) · [▶ video](https://www.youtube.com/watch?v=NGfs_G_P80Q) | **missing-auth-guard**: blocks edge functions with the JWT check off, service_role keys with no caller check and browser-only logins; asks about routes and id lookups with no owner check; no-login probe | `/plugin install missing-auth-guard@vibe-code-rescue` |
| 5 | [MCP servers that talk to your agent behind your back (RunPod, Notion)](episodes/05-mcp-output-guard) · [▶ video](https://www.youtube.com/watch?v=xYKWCq8OK74) | **mcp-output-guard**: flags or strips MCP results and errors that tell your agent to hide things, push a link or run a side task; scans past sessions and server tool descriptions | `/plugin install mcp-output-guard@vibe-code-rescue` |
| 4 | [Green tests can lie: 100+ weakened assertions in an AI-assisted port](episodes/04-test-integrity-guard) · [▶ video](https://www.youtube.com/watch?v=kq4U4h_gpwQ) | **test-integrity-guard**: asks before your agent removes or loosens assertions, skips tests or silences the test run; scans any diff in CI | `/plugin install test-integrity-guard@vibe-code-rescue` |
| 3 | [Lovable apps leaked passports and 200K messages](episodes/03-supabase-rls-guard) · [▶ video](https://www.youtube.com/watch?v=Mpbfc2Rt0CY) | **supabase-rls-guard**: blocks tables without Row Level Security and secret keys in browser code; scans and audits your Supabase app | `/plugin install supabase-rls-guard@vibe-code-rescue` |
| 2 | [2 million AI prompts had bait keys](episodes/02-secrets-in-prompts) | **prompt-secret-guard**: keeps API keys out of LLM prompts | [own repo](https://github.com/mgmehdiforme/prompt-secret-guard) |

Every tool is MIT-licensed, has zero or minimal dependencies, and comes with tests.

---

Built by **Mehdi Golzari**, senior AI software engineer. I take AI-built apps from prototype to production.<br>
[YouTube](https://www.youtube.com/@MehdiGolzari-AI-Dev) · [LinkedIn](https://www.linkedin.com/in/mehdigolzariofficial) · [Get your app checked](https://www.fiverr.com/mehdigolzari/fix-secure-and-launch-your-ai-built-app-from-claude-code-cursor-or-lovable)
