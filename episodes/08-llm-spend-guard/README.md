<div align="center">

<img src="assets/cover.png" alt="llm-spend-guard: a budget alert is not a brake. A Claude Code hook blocks an LLM call inside while True and unlimited retries, asks about calls with no output cap and overnight batch jobs, and ships a copy-paste spend cap." width="100%">

# llm-spend-guard

**A developer's overnight Gemini job on Vertex AI ran up C$75,951 while a C$286 budget's alerts stayed silent. An alert is a receipt, not a brake. This stops Claude Code from writing AI code that can spend all night with nothing to stop it, and gives you the brake.**<br>
A free Claude Code plugin from *Vibe Code Rescue* episode 8.

[![License: MIT](https://img.shields.io/badge/License-MIT-FFD43B.svg)](../../LICENSE)
[![Claude Code plugin](https://img.shields.io/badge/Claude%20Code-plugin-35D6E8)](#-install)
[![Python 3.8+ · zero deps](https://img.shields.io/badge/python-3.8%2B%20%C2%B7%20zero%20deps-5BE49B)](#-install)

[Install](#-install) · [What it blocks](#-what-it-blocks) · [Audit your app](#-audit-your-app) · [Checklist](#-the-7-point-checklist) · [Recipes](#-the-brake-you-can-copy)

🛠️ **Shipping an app that calls an AI model?** I'll put a hard cap on the spend, bound every call and launch it: [Fix, secure & launch your AI-built app](https://www.fiverr.com/mehdigolzari/fix-secure-and-launch-your-ai-built-app-from-claude-code-cursor-or-lovable)

</div>

---

## 🔥 Why this exists

On 28 to 29 September 2026, a developer ran an overnight **Gemini 2.5 Flash** job on Vertex AI, Google Cloud's AI platform. This is their own account, posted on [r/googlecloud](https://www.reddit.com/r/googlecloud/comments/1yazk1p/google_sent_me_to_collections_20min_vertex_ai/); it reached [Hacker News](https://news.ycombinator.com/item?id=50760520) on 4 December 2026. Google has not published its side. All amounts are Canadian dollars (C$):

- **9 hours 42 minutes.** Google's docs said the cost-anomaly alert comes 20 to 40 minutes after the usage. Theirs arrived at 7:42 a.m., 9 hours 42 minutes after spending began, when **C$49,200** was already spent.
- **The budget never spoke.** They had a **C$286** monthly budget with alerts at 50%, 80% and 100%. Those emails never came. The 120% and forecast emails arrived **2 hours 16 minutes after** they had shut everything off.
- **A declined card was the alarm.** They found out because their card declined an automatic **C$8,600** charge. That decline is what stopped the job.
- **The bill:** **C$75,951** in total, a cash bill of **C$72,496**, and Google still asks for **C$63,896**. The account is suspended and Google Collections is asking for the balance.

Google's own docs say the same thing in plain words: an alerts-only budget ["doesn't automatically cap"](https://docs.cloud.google.com/billing/docs/how-to/budgets) usage or spending, and even the recipe that turns billing off from a budget alert warns ["There's a delay between incurring costs and receiving budget notifications"](https://docs.cloud.google.com/billing/docs/how-to/disable-billing-with-notifications), so it doesn't guarantee you stay under. On 30 October 2026 Google made [spend caps](https://cloud.google.com/blog/topics/cost-management/google-cloud-spend-caps-now-generally-available) generally available for eligible services: *"Spend caps for AI services trigger within minutes of usage using estimated, live costs"* (Provisioned Throughput is never halted). AWS has [project spend limits](https://docs.aws.amazon.com/accounts/latest/reference/create-spend-limit.html), built mainly for sandbox and test projects, that pause the project. Anthropic's Console has [per-organization monthly spend limits](https://docs.claude.com/docs/en/api/rate-limits).

This was the developer's own job, and the only thing that stopped it was a declined credit card. In my experience, apps built quickly with Cursor, Lovable or Claude Code have the AI call and the key, and nothing between them and the bill: no cap at the provider, no counter in the app, no max output tokens, retries and loops that never give up. This plugin stops Claude Code before it writes the worst of those, and finds the rest.

## ⚡ Install

In Claude Code:

```bash
/plugin marketplace add mgmehdiforme/vibe-code-rescue
/plugin install llm-spend-guard@vibe-code-rescue
```

You need `python3` 3.8+ and nothing else: no pip, no npm, no API key, nothing leaves your machine.

## 🛡 What it blocks

Before every `Bash`, `Write`, `Edit` and `MultiEdit`, the hook checks what the change **adds** (it compares the file before and after the edit, so problems you already had don't block unrelated edits):

| When Claude is about to… | Decision |
|---|---|
| put an LLM call inside a loop that never ends: `while True:`, `while(true){`, `for (;;)`, `do {} while (true)`, `setInterval(`, `itertools.count()`, with no break, return, counter, deadline or budget check in the loop (also when the call sits in a helper function in the same file) | **blocked** |
| retry LLM calls without a limit: `max_retries=None` / `-1` / `>= 50`, `maxRetries: Infinity`, p-retry `forever: true` or `retries: Infinity`, tenacity `stop=stop_never` or `@retry` with no `stop=`, `backoff.on_exception` with no `max_tries` | **blocked** |
| call a model with no output cap: OpenAI `chat.completions.create` / `responses.create` (no `max_completion_tokens` / `max_tokens` / `max_output_tokens`), Gemini / Vertex `generate_content` / `generateContent` (no `max_output_tokens` / `maxOutputTokens`), Vercel AI SDK `generateText` / `streamText`, LangChain `ChatOpenAI(`, LiteLLM, or a raw `fetch` / `requests.post` to an AI API with the body written inline | asks you |
| start a batch / overnight job: `gcloud ai batch-prediction-jobs create`, `gcloud ai custom-jobs create`, `openai batches create`, `batches.create(...)` run with python or node | asks you: *"Is there a hard spend cap on this project? A budget alert is not a cap."* |
| create a budget: `gcloud billing budgets create` | warns: an alerts-only budget doesn't stop spending; points to [spend caps](https://docs.cloud.google.com/billing/docs/how-to/budgets-spend-caps) |

Providers are recognised by their imports and calls: `openai`, `anthropic` / `@anthropic-ai/sdk`, `google-genai` / `@google/genai` / `google.generativeai` / `vertexai`, `ai` (Vercel AI SDK), `langchain`, `litellm`. Anthropic calls count for loops and retries but never for output caps (the API already requires `max_tokens`). Ollama is local and free, so it is ignored, including an OpenAI client pointed at `localhost:11434`. Comments and strings are masked before matching; docs (`.md`) are never checked; in test files the output-cap check is skipped (clients there are usually mocks).

To allow something on purpose, **you** add `spend-guard: ignore <reason>` on that line (or the line above), or a glob to `.spendguardignore`. The hook never tells the model how to bypass it: a marker that arrives in the same edit as the problem only turns the block into a question for you, and any change to `.spendguardignore` asks first. Modes: `LLM_SPEND_GUARD_MODE=block` (default), `ask`, `warn`, `off`.

**What it can't see.** It's pattern matching on one file at a time, not a type checker. It misses a call wrapped in a helper that lives in another file, a loop whose condition never changes (`while running:`), options passed in from elsewhere (`create(**params)` is "unknown", not flagged), WebSocket / realtime clients, and anything on the provider side: it can't tell whether you have a spend cap, only remind you. It's a tripwire for the shapes AI tools generate, not a full review.

## 🔍 Audit your app

```bash
/spend-check
```

or ask *"can my app run up a huge AI bill?"*. The `spend-auditor` agent lists every AI call, traces who can trigger it (a route, a worker, a cron job), checks loops, retries, batches and the budget check in front of them, and marks the provider-side points you have to look at yourself.

Without Claude Code (exit code 1 when something high is found, so it works in CI):

```bash
python3 scripts/scan.py project .          # call sites + findings
python3 scripts/scan.py project . --json   # the same, for scripts
```

It prints every LLM call site (file:line, provider, output cap yes / no / unknown, inside a loop, behind a budget check) and these findings:

| Finding | Severity |
|---|---|
| `unbounded-loop`: an LLM call in a loop that never ends | high |
| `unbounded-retries`: retries around LLM calls with no limit | high |
| `no-app-budget`: nothing in your code stops calls when money runs out (no file that calls an LLM also calls a budget / spend / quota check) | high |
| `public-llm-key`: `NEXT_PUBLIC_` / `VITE_` / `EXPO_PUBLIC_` + an OpenAI, Anthropic, Gemini, Google API, Groq, Mistral... key (anyone can spend on it) | high |
| `no-output-cap`: an LLM call with no max output tokens | medium |
| `no-rate-limit`: an HTTP route calls an LLM and the project has no rate limiter (`@upstash/ratelimit`, `express-rate-limit`, `slowapi`, `flask-limiter`, `django-ratelimit`, `rate-limiter-flexible`...) | medium |

It skips `node_modules`, `.git`, `venv`, `dist`, `build`, `.next`, and never prints key values (names only). The budget and rate-limit checks are name heuristics: a function called `check_budget` that does nothing still passes.

The demo app in [`tests/fixtures/runaway-app`](tests/fixtures/runaway-app) has every mistake from the story (7 findings, 4 high): a Python overnight loop calling Gemini with no cap, tenacity retrying forever, a Next.js route calling OpenAI with no max tokens and no rate limit, `NEXT_PUBLIC_OPENAI_API_KEY` in `.env.local`, and no budget anywhere. [`capped-app`](tests/fixtures/capped-app) is the same app done right (0 findings). Then I tried to break it: a `while True` server loop with no AI call, an Anthropic call, calls inside comments and strings, Markdown docs (all allowed), and `while(true){` with no spaces, a loop inside an `async` function, a class method helper, Python `client.models.generate_content(`, a raw `fetch` to `api.openai.com` (all caught). The misses I found (class-method helpers, raw `fetch` calls, `bash -c "..."` wrappers, `num_retries=None` flagged by mistake) are fixed and covered by the 43 tests, and the hook now skips files over 1 MB so it stays well inside its 10-second timeout. I also ran the scanner on my own projects: one real hit (a sample worker with an uncapped `responses.create`), and one blind spot it can't fix (a browser extension that talks to OpenAI over a WebSocket with the host in a shared constants file).

**The 2-minute check with plain shell:**

```bash
# every AI call in your code
grep -rnE "chat\.completions\.create|responses\.create|generate_?[cC]ontent|generateText|streamText|messages\.create|api\.openai\.com" \
  --include=*.py --include=*.ts --include=*.tsx --include=*.js . | grep -v node_modules
# do they set a cap?
grep -rnE "max_tokens|max_completion_tokens|max_output_tokens|maxOutputTokens|maxTokens" --include=*.py --include=*.ts --include=*.js . | grep -v node_modules
# loops and retries that never stop
grep -rnE "while True|while ?\(true\)|for ?\(;;\)|setInterval|stop_never|max_retries=None|forever: ?true" --include=*.py --include=*.ts --include=*.js . | grep -v node_modules
# AI keys shipped to the browser
grep -rnE "(NEXT_PUBLIC|VITE|EXPO_PUBLIC)_[A-Z_]*(OPENAI|ANTHROPIC|GEMINI|GOOGLE_API|GROQ|MISTRAL)" .env* src app 2>/dev/null
```

Then open your AI provider's billing page and answer one question: is there a hard cap that **stops requests**, or only alert emails?

## ✅ The 7-point checklist

1. A **hard cap at the provider** that stops requests: Google Cloud spend caps, AWS spend limits, the Anthropic Console spend limit. Set it below what you can afford to lose.
2. **Your own counter** in the app that refuses calls past a daily / monthly budget, checked before every call.
3. **Quotas lowered** to what the app needs, so a runaway job gets throttled early.
4. **Every call has a max-output-tokens setting and a timeout.**
5. **Retries and loops are bounded**, and batch jobs have a size limit.
6. **No AI key in browser code**: the browser calls your server, your server calls the provider, with a per-user rate limit.
7. **Alerts are the second signal**, and you tested the kill switch once.

Fix recipes for each point (where each provider's cap lives, output caps and timeouts per SDK, bounded retries, rate limits, how to test the kill switch) are in the [`spend-audit` skill](skills/spend-audit/SKILL.md).

## 🧯 The brake you can copy

Point 2 is the one nobody else can do for you, so here it is. Copy one file into your project:

- [`recipes/spend_cap.py`](recipes/spend_cap.py): Python stdlib + SQLite. Safe across threads and processes on one machine (each reservation is one `BEGIN IMMEDIATE` transaction).
- [`recipes/spendCap.ts`](recipes/spendCap.ts): TypeScript, no dependencies, an in-memory store plus a `SpendStore` interface you implement on Redis or Postgres when you run more than one instance. (It type-checks with `tsc --strict`; it is not run in CI.)

```python
from spend_cap import SpendCap, BudgetExceeded, estimate_cost

cap = SpendCap("spend.db", daily_limit_usd=20, monthly_limit_usd=200)

est = estimate_cost(input_tokens=1200, max_output_tokens=800,
                    price_in_per_mtok=PRICE_IN, price_out_per_mtok=PRICE_OUT)  # your provider's prices
r = cap.reserve(est)          # raises BudgetExceeded BEFORE the call: nothing is sent
try:
    resp = client.chat.completions.create(..., max_completion_tokens=800, timeout=30)
except Exception:
    cap.release(r)
    raise
cap.commit(r, estimate_cost(resp.usage.prompt_tokens, resp.usage.completion_tokens, PRICE_IN, PRICE_OUT))
```

It reserves the worst case (full max output) before the call, so 20 requests in flight can't all squeeze under the limit, then records the real cost. Days and months are UTC. No provider prices are hardcoded: they change, so you pass yours. The tests cover the limits, reserve / commit / release, 20 threads racing for the last cent, and day and month rollover with a fake clock. It is your brake, not the provider's: keep point 1 as well.

## 🎬 The episode

**Video:** https://www.youtube.com/watch?v=f3iUZjKcDq4
**Sources:** [The developer's post on r/googlecloud](https://www.reddit.com/r/googlecloud/comments/1yazk1p/google_sent_me_to_collections_20min_vertex_ai/) · [Google Cloud: budgets and budget alerts](https://docs.cloud.google.com/billing/docs/how-to/budgets) · [Google Cloud: disable billing with budget notifications](https://docs.cloud.google.com/billing/docs/how-to/disable-billing-with-notifications) · [Google Cloud: spend caps now generally available (30 Oct 2026)](https://cloud.google.com/blog/topics/cost-management/google-cloud-spend-caps-now-generally-available) · [Google Cloud: spend cap budgets](https://docs.cloud.google.com/billing/docs/how-to/budgets-spend-caps) · [AWS: create a spend limit](https://docs.aws.amazon.com/accounts/latest/reference/create-spend-limit.html) · [Anthropic: rate limits and spend limits](https://docs.claude.com/docs/en/api/rate-limits) · [Claude Code hooks](https://code.claude.com/docs/en/hooks)

## ❓ FAQ

**I use OpenAI / Anthropic, not Google.** The lesson is the same: find the setting that stops requests, not the one that sends email. The Anthropic Console has a monthly spend limit per organization; for any provider that only offers alerts, your own counter (point 2) is the brake. The hook and scanner cover OpenAI, Anthropic, Gemini / Vertex, the Vercel AI SDK, LangChain and LiteLLM.<br>
**My provider has a cap already.** Good, keep it. It protects the account, not the app: it stops everything for everyone when one user or one bug burns the month. Your own daily limit, per-user rate limits and bounded loops stop the bug first and keep the app up.<br>
**Isn't max_tokens enough?** It caps one call. A loop that never ends makes a million capped calls. You need both: a cap per call, a bound on how many calls, and a budget across all of them.<br>
**Does this slow my app?** The hook runs on Claude Code's edits, not in your app. The spend cap adds one small SQLite transaction (or one Redis / Postgres round trip) before and after each AI call, next to an AI call that takes seconds.

## 🧰 What's inside

```
.claude-plugin/plugin.json        plugin manifest
hooks/hooks.json                  PreToolUse on Bash | Write | Edit | MultiEdit
scripts/guard.py                  the hook (block / ask / warn / off)
scripts/scan.py                   project scanner (CLI + CI)
scripts/spend_lib.py              call sites, loops, retries, output caps, budget / rate-limit / key checks
recipes/spend_cap.py              app-side hard cap: Python stdlib + SQLite
recipes/spendCap.ts               the same in TypeScript, with a pluggable store
skills/spend-audit/               what to check + fix recipes
commands/spend-check.md           /spend-check
agents/spend-auditor.md           read-only auditor agent
tests/test_guard.py               python3 tests/test_guard.py (43 tests)
tests/fixtures/                   runaway-app and capped-app demo projects
```

---

Built by **Mehdi Golzari**. I take AI-built apps from prototype to production.
Shipping an app you built with v0, Lovable, Cursor or Claude Code? → [I'll fix, secure and launch it](https://www.fiverr.com/mehdigolzari/fix-secure-and-launch-your-ai-built-app-from-claude-code-cursor-or-lovable)
