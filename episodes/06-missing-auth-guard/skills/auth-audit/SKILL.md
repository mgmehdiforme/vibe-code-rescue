---
name: auth-audit
description: Find and fix endpoints in an AI-built app (Lovable, Bolt, Cursor, Claude Code, v0, Replit) that answer callers they never checked - Supabase edge functions with verify_jwt off, service_role keys in functions with no caller check, API routes with no session check, records loaded by id with no owner filter (IDOR), and login screens that only exist in the browser. Use when the user asks "is my app's backend secure?", "can anyone call my edge function?", "can users see each other's data?", before launch, after an AI tool generated backend code, or when missing-auth-guard blocked an edit.
---

# Missing-auth audit

AI app builders write the screens and the backend in one go. The login screen looks finished, so nobody asks whether the backend behind it checks who is calling. These are the five places it usually doesn't.

Real-world basis (cite this, do not invent more):
- **Orca Security, 25 Nov 2026, "How AI App Builders Leak Their Own Credentials".** At one AI app builder (not named), a single API endpoint returned any project's database integration, including a live database key, to any logged-in user of the platform; nothing checked that the caller owned the project, and project IDs were small sequential integers. Counting through one ID range returned live credentials for thousands of projects across dozens of organizations. Separately, AI-generated Supabase edge functions held a service_role key (bypasses Row Level Security), and one builder shipped them with the JWT gateway turned off, "so the function answers anyone who calls it". https://orca.security/resources/blog/how-ai-app-builders-leak-their-own-credentials
- **Pluto Security, ChatGPT Sites study (23 Nov 2026).** 16,666 sites found in public sources, 77% open to anyone; "Many self-made login screens aren't really protecting what's behind them. When the app bundles its data into its code, every visitor downloads it before the login form appears." https://pluto.security/blog/exposed-chatgpt-sites/

## The five checks
| Category | What it looks like | Severity |
|---|---|---|
| jwt-off | `[functions.x] verify_jwt = false` in `supabase/config.toml` while the function's code checks nothing, or `supabase functions deploy --no-verify-jwt` in a script | high |
| service-role-no-auth | an edge function / API route creates a client with `SUPABASE_SERVICE_ROLE_KEY` (or `sb_secret_...`) and never calls `auth.getUser` / verifies a JWT or signature | high |
| client-only-auth | `if (password === "sales2026")`, `VITE_ADMIN_PASSWORD`, `localStorage.getItem("isAdmin")` in browser code | high |
| route-no-auth | an API route reads/writes data with no session/JWT check | medium |
| id-no-owner | the handler loads a row by an id from the request (`params.id`, `req.query.id`, body `{ id }`) and the query has no `user_id` / owner / membership filter | medium |

## The 7-point checklist
1. Every edge function has `verify_jwt = true`, unless it checks a signature or secret key itself (Supabase's `withSupabase({ auth: 'secret' })` for cron/service calls, a signed webhook), or is public on purpose with no private data (mark it `# auth-guard: public <reason>`).
2. Every function that uses the service_role key reads the caller first and rejects when there is none.
3. Every API route that touches data checks the session on the server (401 when there is none).
4. Every lookup by id also filters by the owner (or checks membership) — returning 404, not 403, for someone else's record.
5. No password, admin flag or "unlocked" state lives in browser code or localStorage; data is fetched only after the server checked the user.
6. Ids exposed in URLs are not guessable (UUIDs), as defence in depth — never as the only check.
7. A no-login request to every data endpoint returns 401/403 (`scan.py probe`), run in CI after each deploy. A 401 from the gateway is not an ownership check: test ids too.

## How to audit
1. `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" project .` (exit 1 when something is found).
2. List every endpoint: `supabase/functions/*`, `app/**/route.ts`, `pages/api/**`, `server/`, Express/Fastify routers. For each, answer: who may call it, where is that checked, which rows may they get.
3. Probe your own deployed URLs without a login: `scan.py probe https://<ref>.supabase.co/functions/v1/<name>` and, for id routes, `scan.py probe 'https://app.example.com/api/projects/{id}' --ids 1-5`. Only probe apps you own.
4. Plain-shell version (no plugin):
   ```bash
   grep -n "verify_jwt *= *false" supabase/config.toml
   grep -rln "SERVICE_ROLE" supabase/functions app pages server 2>/dev/null | xargs grep -L "getUser\|getClaims\|jwtVerify\|constructEvent"
   curl -s -o /dev/null -w "%{http_code}\n" https://<ref>.supabase.co/functions/v1/<name>   # want 401
   ```

## Fix recipes

### Supabase edge function: the `withSupabase` wrapper (Supabase docs, Nov 2026)
```ts
import { withSupabase } from "npm:@supabase/server@1";

export default {
  fetch: withSupabase({ auth: "user" }, async (req, ctx) => {
    const { id } = await req.json();
    // ctx.supabase is scoped to the caller: Row Level Security applies
    const { data } = await ctx.supabase.from("projects").select("id, name").eq("id", id).single();
    return data ? Response.json(data) : new Response("Not found", { status: 404 });
  }),
};
```
Supabase's docs warn: a handler that queries a shared table through `ctx.supabaseAdmin` without filtering by the caller's ID returns every user's rows. Use `auth: "secret"` (with `verify_jwt = false`) only for cron and service-to-service calls.

### Supabase edge function: read the caller, then filter by owner
```ts
import { createClient } from "npm:@supabase/supabase-js@2";

Deno.serve(async (req) => {
  const token = req.headers.get("Authorization")?.replace("Bearer ", "") ?? "";
  const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const { data: { user } } = await admin.auth.getUser(token);
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { id } = await req.json();
  const { data } = await admin.from("projects").select("id, name").eq("id", id).eq("user_id", user.id).single();
  return data ? Response.json(data) : new Response("Not found", { status: 404 });
});
```
Better still, when the function does not need admin rights: use the anon/publishable key and forward the caller's header, so Postgres runs the query as the caller and RLS applies:
`createClient(url, anonKey, { global: { headers: { Authorization: req.headers.get("Authorization")! } } })`.

### Turn the JWT gateway back on
```toml
[functions.get-project]
verify_jwt = true

[functions.stripe-webhook]
verify_jwt = false # auth-guard: public Stripe calls it; the function checks stripe-signature
```
Deploy without `--no-verify-jwt`. A public webhook must verify its signature (`stripe.webhooks.constructEventAsync`, Svix, GitHub `x-hub-signature-256` with `timingSafeEqual`).

### Next.js route handler: session + owner in the same query
```ts
export async function GET(_req: Request, { params }: { params: { id: string } }) {
  const session = await auth();
  if (!session?.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const project = await prisma.project.findFirst({ where: { id: params.id, userId: session.user.id } });
  if (!project) return NextResponse.json({ error: "Not found" }, { status: 404 });
  return NextResponse.json(project);
}
```
Middleware that requires a login does NOT check ownership: keep the `userId` filter in the query.

### Express
`app.get("/api/orders/:id", requireAuth, handler)` and `where id = $1 and user_id = $2`.

### Browser-only login → server check
Delete the password comparison and the bundled data import. Sign in with Supabase Auth (or your auth provider), keep the data behind an API route or RLS-protected table, and fetch it only after sign-in. For ChatGPT Sites / Lovable internal tools: share with named people or the workspace, not "anyone with the link".

### Ids
Prefer `uuid` primary keys for anything in a URL (`id uuid primary key default gen_random_uuid()`). This hides counts; it is not access control.

## Marking intentional public endpoints
Add `auth-guard: public <reason>` in the file (or on the `verify_jwt = false` line), or list globs in `.authguardignore`. The reason is for the next person reading the code.

## Limits
Plain-text heuristics: they catch the common AI-generated shapes, not every framework. A clean scan is not a security review; the no-login probe against the deployed app is the real test.
