---
name: keys-audit
description: Check and fix a Next.js or other AI-built app (v0, Bolt, Cursor, Claude Code, Lovable, Replit) for React2Keys exposure - next / react-server-dom-* versions open to React2Shell (CVE-2025-55182), the server keys to rotate if it ever ran one, secrets behind NEXT_PUBLIC_/VITE_ prefixes, API keys written into code, containers running as root, and the campaign's SSH key on the server. Use when the user asks "were my API keys stolen?", "is my Next.js app patched?", "what is React2Shell / React2Keys?", before a deploy, after an AI tool scaffolded a Next.js app, or when react2keys-guard blocked a command or edit.
---

# React2Keys audit

An unpatched Next.js server takes one unauthenticated request and runs the sender's code. The React2Keys campaign automated the rest: find new servers, break in, read every key, test the AI keys, keep the ones that still work.

Real-world basis (cite this, do not invent more):
- **React2Shell, CVE-2025-55182** (published 3 Dec 2025, CVSS 10): remote code execution in the React Server Components "Flight" protocol, reachable without login in Next.js App Router apps. Advisories: next https://github.com/advisories/GHSA-9qr9-h5gf-34mp, react-server-dom-* https://github.com/advisories/GHSA-fv66-9v8q-g76r, React's post https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components
- **CloudSEK, "React2Keys", 30 Nov 2026** https://www.cloudsek.com/blog/react2keys-react2shell-ai-powered-credential-theft : an automated campaign using React2Shell compromised CI/CD, cloud and AI infrastructure tied to 400+ organizations and stole 50,000+ credentials from 19,000+ victims (CloudSEK's figures). It polls six public Certificate Transparency logs every three minutes, so a new certificate can become a target within minutes. The payload matches every environment variable against a credential pattern and reads .env files, cloud credential files, SSH keys and the Kubernetes service-account token. Harvested keys are tested against roughly ten LLM providers; stolen Claude Code login tokens are refreshed and used for inference billed to the victim. It appends its own SSH key to authorized_keys, "so patching does not remove access". CloudSEK's remediation: patch, rotate everything on the host, audit persistence, check logs, reduce blast radius.

## Patched versions (from the advisories)
| Package | Vulnerable | First fixed |
|---|---|---|
| next | 14.3.0-canary.77 up to 15.0.4 | 15.0.5 |
| next | 15.1.x before 15.1.9 | 15.1.9 |
| next | 15.2.x before 15.2.6 | 15.2.6 |
| next | 15.3.x before 15.3.6 | 15.3.6 |
| next | 15.4.x before 15.4.8 | 15.4.8 |
| next | 15.5.x before 15.5.7 | 15.5.7 |
| next | 16.0.x before 16.0.7 | 16.0.7 |
| next (canary) | 15.6.0-canary before .58 · 16.1.0-canary before .12 | 15.6.0-canary.58 · 16.1.0-canary.12 |
| react-server-dom-webpack / -turbopack / -parcel | 19.0.0 · 19.1.0-19.1.1 · 19.2.0 | 19.0.1 · 19.1.2 · 19.2.1 |

The Next.js advisory names "Next.js 15.x and 16.x using the App Router", plus 14.3 canaries from 14.3.0-canary.77. Next.js 13.x and 14.x stable are not in these ranges. React's update instructions (updated 26 Jan 2026) say to install the latest patch for your line, which also closes the follow-up denial-of-service (CVE-2025-55184, CVE-2025-67779, CVE-2026-23864) and source-code exposure (CVE-2025-55183) bugs: 14.2.35 (for 13.3.x to 14.x), 15.0.8, 15.1.12, 15.2.9, 15.3.9, 15.4.11, 15.5.10, 16.0.11, 16.1.5, 15.6.0-canary.60, 16.1.0-canary.19. The scanner reports versions between the React2Shell fix and these as `outdated-patch` (medium). Newer advisories may raise the floor again: also run `npm audit`.

## What the scanner reports
| Category | What it is | Severity |
|---|---|---|
| vulnerable-version | a lockfile (package-lock, pnpm, yarn, bun) or an exact pin in package.json holds a version from the table | high |
| outdated-patch | safe from React2Shell, below the latest patch for its line | medium |
| unlocked-range | `"next": "^15.2.3"` with no lockfile next to it: the deploy may install anything from 15.2.3 up | medium |
| public-secret | `NEXT_PUBLIC_OPENAI_API_KEY`, `VITE_GEMINI_API_KEY`, `EXPO_PUBLIC_..._SERVICE_ROLE_KEY`: the build copies the value into JavaScript every visitor downloads | high |
| hardcoded-key | a literal `sk-ant-…`, `sk-proj-…`, `AIza…`, `AKIA…`, `sk_live_…`, `sb_secret_…`, `ghp_…` in code or config | high |
| rotate-list | the server secrets in your env files: high when the app ran a vulnerable version, info otherwise | high / info |
| runs-as-root | the Dockerfile's final stage never switches to a non-root USER | low |
| host: IOC | `scan.py host` finds the campaign's SSH key (CloudSEK's Sigma rule) in an authorized_keys file | critical |

## The 7-point checklist
1. The installed `next` (and any `react-server-dom-*`) version is at or above the fixed version for its line, checked in the lockfile or with `npm ls next`, not in package.json.
2. Every app in the repo (monorepos, old demos still deployed, preview deployments) is on a fixed version, or taken down.
3. If any of them ran a vulnerable version on the internet: every key the server could read is rotated (AI providers, cloud, database, payment, registrar, messaging, secrets-manager tokens), not only the ones in `.env`.
4. No secret has a public prefix (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`); the browser calls your server, your server calls the AI provider.
5. No key is written in code, config or Docker files; each lives in the host's secret store, scoped to one app.
6. AI provider keys have a monthly spend limit and usage alerts, so a stolen key shows up as an alert, not an invoice.
7. The server process runs as a non-root user, and `authorized_keys`, cron jobs and SSH logins were reviewed (`scan.py host`).

## Fix recipes

**Upgrade (the whole fix for the RCE)**
```bash
npm install next@15.2.9        # the latest patch for YOUR line (see above), or the newest release
npm ls next                    # confirm what is really installed
git add package.json package-lock.json && git commit -m "Patch React2Shell (CVE-2025-55182)"
```
Vercel's tool does the same: `npx fix-react2shell-next`. Redeploy every environment, including previews.

**Rotate (because the keys outlive the patch)**
Order: AI provider keys and cloud keys first (they are tested within minutes), then database passwords, payment keys, OAuth client secrets, GitHub tokens, messaging tokens. Create the new key, deploy it, then revoke the old one; check each provider's usage page for calls you did not make. Sign out of Claude Code and other AI CLIs on that server (`/logout` inside Claude Code) and sign in again, so a stolen login token stops working.

**Move a public secret to the server (Next.js App Router)**
```ts
// app/api/chat/route.ts  (server only)
export async function POST(req: Request) {
  const { q } = await req.json();
  const r = await fetch("https://api.openai.com/v1/responses", {
    method: "POST",
    headers: { Authorization: `Bearer ${process.env.OPENAI_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({ model: "gpt-5-mini", input: q }),
  });
  return Response.json(await r.json());
}
```
Then rename `NEXT_PUBLIC_OPENAI_API_KEY` to `OPENAI_API_KEY`, call `/api/chat` from the component, and rotate the old key (it was public).

**Run as non-root (Dockerfile, final stage)**
```dockerfile
FROM node:22-alpine
WORKDIR /app
COPY --from=build --chown=node:node /app ./
USER node
CMD ["npm", "start"]
```

**Check the server for the campaign's foothold**
```bash
python3 scripts/scan.py host           # sudo to read other users' keys
crontab -l; sudo ls /etc/cron.d; last -a | head -20
```
Remove keys you do not recognise, then rotate.

## Ignoring a finding
Only the user decides. They can put `r2k-guard: ignore <reason>` on the finding's line (or the line above), or add a glob to `.r2kignore` in the project root. Never add a marker or edit `.r2kignore` yourself to get past a block: a marker added in the same edit only turns the block into a question, and `.r2kignore` changes always ask. Hook modes: `R2K_GUARD_MODE=block` (default) | `ask` | `warn` | `off`.
