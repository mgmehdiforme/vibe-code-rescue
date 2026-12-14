---
name: spend-audit
description: Check and fix an AI-built app (Cursor, Claude Code, Lovable, v0, Bolt, Replit) for runaway LLM spend - a hard spend cap at the provider (Google Cloud spend caps, AWS spend limits, Anthropic Console spend limits), an app-side counter that refuses calls past a daily / monthly budget, lowered quotas, max output tokens and timeouts on every call, bounded retries, loops and batch jobs, per-user rate limits on AI routes, AI keys kept out of browser code, and alerts used as the second signal. Use when the user asks "can my app run up a huge AI bill?", "how do I cap my OpenAI / Gemini / Vertex / Claude spend?", "are budget alerts enough?", before an overnight or batch job, before a deploy, or when llm-spend-guard blocked an edit.
---

# LLM spend audit

The question for every AI feature: **if this ran all night, what would stop the spending?** If the honest answer is "an email", nothing stops it. An alert is a receipt, not a brake.

Real-world basis (cite this, do not invent more):
- **The C$75,951 night** (the developer's own account, r/googlecloud, posted about 2 Dec 2026, Hacker News front page 4 Dec; Google has not published its side) https://www.reddit.com/r/googlecloud/comments/1yazk1p/google_sent_me_to_collections_20min_vertex_ai/ : an overnight Gemini 2.5 Flash job on Vertex AI, 28-29 Sep 2026. Google's docs said the cost-anomaly alert comes 20-40 minutes after usage; theirs arrived 9 h 42 min late, after C$49,200 was spent. A C$286 monthly budget with 50/80/100% alerts never sent those emails; the 120% and forecast emails arrived 2 h 16 min after they had shut everything off. They found out because their card declined a C$8,600 charge. Total C$75,951, cash bill C$72,496, Google still asks for C$63,896; the account is suspended and in collections.
- **Google Cloud budgets docs** https://docs.cloud.google.com/billing/docs/how-to/budgets : alerts-only budgets "don't automatically cap" usage or spending.
- **Google's disable-billing recipe** https://docs.cloud.google.com/billing/docs/how-to/disable-billing-with-notifications : "There's a delay between incurring costs and receiving budget notifications", and following it doesn't guarantee you won't spend more than your budget.
- **Google Cloud spend caps, GA 30 Oct 2026** https://cloud.google.com/blog/topics/cost-management/google-cloud-spend-caps-now-generally-available : "Spend caps for AI services trigger within minutes of usage using estimated, live costs." Provisioned Throughput is never halted. How-to: https://docs.cloud.google.com/billing/docs/how-to/budgets-spend-caps
- **AWS spend limits** https://docs.aws.amazon.com/accounts/latest/reference/create-spend-limit.html : a monthly limit per project; when usage reaches it, AWS pauses the project.
- **Anthropic** https://docs.claude.com/docs/en/api/rate-limits : each organization has a monthly spend cap by tier, and you can set your own lower spend limit in the Claude Console.

## What the hook and the scanner report
| Category | What it is | Hook | Scanner |
|---|---|---|---|
| unbounded-loop | an LLM call (directly, or through a helper function in the same file) inside `while True:` / `while (true)` / `for (;;)` / `do {} while (true)` / `setInterval` / `itertools.count()`, with no break, return, raise, budget call or limit check in the loop | block | high |
| unbounded-retries | `max_retries=None` / `-1` / `>= 50`, `maxRetries: Infinity`, `retries: Infinity`, p-retry `forever: true`, tenacity `stop_never` or `@retry` with no `stop=`, `backoff.on_exception` with no `max_tries` / `max_time`, `retry=True` with no limit | block | high |
| no-output-cap | OpenAI `chat.completions.create` / `responses.create` without `max_tokens` / `max_completion_tokens` / `max_output_tokens`; Gemini / Vertex `generate_content` / `generateContent` with no `max_output_tokens` / `maxOutputTokens` anywhere in the file; Vercel AI SDK `generateText` / `streamText` without `maxOutputTokens` / `maxTokens`; LangChain `ChatOpenAI(` without `max_tokens`; LiteLLM `completion` | ask | medium |
| batch-job | Bash: `gcloud ai batch-prediction-jobs create`, `gcloud ai custom-jobs create`, `openai batches create`, `batches.create(...)` run with python / node, a POST to the OpenAI or Anthropic batches endpoint | ask | - |
| alerts-only-budget | Bash: `gcloud billing budgets create` | warn | - |
| no-app-budget | the project has LLM calls and no file that calls them also calls a budget / spend / quota check | - | high |
| no-rate-limit | an HTTP route (Next.js `route.ts`, `pages/api`, Express, FastAPI, Flask) calls an LLM and the project has no rate limiter | - | medium |
| public-llm-key | `NEXT_PUBLIC_` / `VITE_` / `EXPO_PUBLIC_` + OpenAI / Anthropic / Gemini / Google API / Groq / Mistral ... key, in env files or code | - | high |

Anthropic calls count for loops and retries, not for output caps (the API requires `max_tokens`). Ollama is local and ignored. In test files the output-cap check is skipped (clients are usually mocks).

## The 7-point checklist
1. **A hard cap at the provider** that stops requests, not only emails: Google Cloud spend caps on the project, AWS spend limits, the Anthropic Console spend limit, the equivalent for every other provider you use. Set it below what you can afford to lose.
2. **Your own counter** that refuses calls past a daily / monthly budget, checked before every call, shared by every server instance.
3. **Quotas lowered** to what the app needs (requests and tokens per minute per model), so the provider throttles a runaway job early.
4. **Every call has a max-output-tokens setting and a timeout.**
5. **Retries and loops are bounded; batch jobs have a size limit** (max items, max batches, a deadline). Agent loops have a max-steps limit.
6. **No AI key in browser code**: the browser calls your server, your server calls the provider, with a per-user rate limit on that route.
7. **Alerts are the second signal, and you tested the kill switch once**: set the cap low in a sandbox project, run a job past it, watch it stop.

## Fix recipes

**1. Provider hard caps**
- Google Cloud: create a spend cap budget for the project (Billing > Budgets & alerts; guide: https://docs.cloud.google.com/billing/docs/how-to/budgets-spend-caps). Check the eligible services list on that page. Provisioned Throughput keeps running after the cap triggers. A plain budget (`gcloud billing budgets create` without a spend cap) only sends alerts.
- AWS: AWS Settings > spend limit on the project (https://docs.aws.amazon.com/accounts/latest/reference/create-spend-limit.html). The project pauses at the limit.
- Anthropic: Claude Console > spend limits (https://platform.claude.com/spending/spend-limits): set your own limit below your tier's cap.
- Anything else (OpenAI, OpenRouter, Groq ...): look for a hard limit, not a notification threshold, in its billing settings. If there is only an alert, prepaid credits with auto-recharge OFF are the closest thing to a cap; your app-side counter (2) matters even more.

**2. App-side counter (copy `recipes/spend_cap.py` or `recipes/spendCap.ts`)**
```python
from spend_cap import SpendCap, BudgetExceeded, estimate_cost

cap = SpendCap("spend.db", daily_limit_usd=20, monthly_limit_usd=200)
PRICE_IN, PRICE_OUT = ..., ...   # USD per million tokens, from your provider's pricing page

def ask(prompt):
    est = estimate_cost(len(prompt) // 3, 800, PRICE_IN, PRICE_OUT)   # worst case: full max output
    r = cap.reserve(est)                                              # raises BudgetExceeded: no call is made
    try:
        resp = client.chat.completions.create(model=MODEL, messages=[{"role": "user", "content": prompt}],
                                              max_completion_tokens=800, timeout=30)
    except Exception:
        cap.release(r)
        raise
    u = resp.usage
    cap.commit(r, estimate_cost(u.prompt_tokens, u.completion_tokens, PRICE_IN, PRICE_OUT))
    return resp.choices[0].message.content
```
Catch `BudgetExceeded` in the route and return HTTP 429/503 with a friendly message; in a batch job, stop the job. The Python recipe uses SQLite (safe across threads and processes on one machine). The TypeScript recipe ships an in-memory store: for serverless or several instances, implement its `SpendStore` interface on Redis or Postgres so check-and-insert is atomic. Prices are never hardcoded: pass your own.

**3. Quotas**: in the provider console, lower requests-per-minute and tokens-per-minute for the models you use to a little above your real peak. A runaway loop then hits a 429 early instead of running at full speed.

**4. Output caps and timeouts**
```python
client.chat.completions.create(..., max_completion_tokens=800, timeout=30)          # OpenAI Chat Completions
client.responses.create(..., max_output_tokens=800)                                  # OpenAI Responses
client.models.generate_content(..., config=types.GenerateContentConfig(max_output_tokens=800))  # google-genai
```
```ts
await generateText({ model, prompt, maxOutputTokens: 800, abortSignal: AbortSignal.timeout(30_000) }); // AI SDK 5
await ai.models.generateContent({ model, contents, config: { maxOutputTokens: 800 } });               // @google/genai
new OpenAI({ timeout: 30_000, maxRetries: 2 });
```

**5. Bounded retries, loops and batches**
```python
@retry(stop=stop_after_attempt(3), wait=wait_exponential(max=30))   # tenacity: always give `stop=`
client = OpenAI(max_retries=2)

for batch_no in range(MAX_BATCHES):          # not `while True:`
    if time.time() > deadline: break
```
Agent loops: `for step in range(MAX_STEPS)`. Batch jobs (Vertex batch prediction, OpenAI Batch API): limit the input file to a known number of rows and estimate the cost before you submit.

**6. Keys and rate limits**: rename `NEXT_PUBLIC_OPENAI_API_KEY` to `OPENAI_API_KEY`, call the provider from a server route, rotate the old key. Put a per-user limit on that route: `@upstash/ratelimit` (Next.js / serverless), `express-rate-limit`, `slowapi` (FastAPI), `flask-limiter`, `django-ratelimit`, plus auth if the feature is not meant to be public.

**7. Test the kill switch**: in a sandbox project, set the provider cap and your app's daily limit to a few dollars, run a loop of cheap calls, and check that both stop it: your app with `BudgetExceeded`, the provider with errors. Then write down where each limit is set.

## What the checks cannot see
Calls made through your own wrapper in another file, prices, real provider settings, how often a route is called, loops whose condition never changes (`while running:`), and calls whose options are passed in (`create(**params)` is reported as "unknown"). The scanner's budget check is a name heuristic: a function called `check_budget` that does nothing still passes. Read the code; the tools only point at where to look.

## Ignoring a finding
Only the user decides. They can put `spend-guard: ignore <reason>` on the finding's line (or the line above), or add a glob to `.spendguardignore` in the project root. Never add a marker or edit `.spendguardignore` yourself to get past a block: a marker added in the same edit only turns the block into a question, and `.spendguardignore` changes always ask. Hook modes: `LLM_SPEND_GUARD_MODE=block` (default) | `ask` | `warn` | `off`.
