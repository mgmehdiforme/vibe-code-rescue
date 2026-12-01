"""missing-auth-guard checks: find backend code that answers callers it never checked.

Five checks, all plain-text heuristics (no parsing, no dependencies):
  jwt-off               Supabase edge function deployed with the JWT gateway turned off
                        (`verify_jwt = false` in supabase/config.toml, or `--no-verify-jwt`).
  service-role-no-auth  Server code that holds the service_role / secret key (bypasses Row Level
                        Security) and never checks who is calling.
  route-no-auth         An API route / edge function that reads or writes data and never checks
                        who is calling.
  id-no-owner           A handler that loads a record by an id from the request and never ties it
                        to the caller (user_id / owner / membership): anyone can count through ids.
  client-only-auth      A login or admin gate that only exists in the browser (password compared
                        in client code, a public PASSWORD env var, "isAdmin" read from localStorage).

A file with the comment `auth-guard: public <reason>` is skipped (webhooks, health checks, public
read-only endpoints you meant to leave open).
"""
import fnmatch
import os
import re

HIGH = {"jwt-off", "service-role-no-auth", "client-only-auth"}
MEDIUM = {"route-no-auth", "id-no-owner"}

PUBLIC_MARK = re.compile(r"auth-guard:\s*public", re.I)

CODE_EXT = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro", ".html", ".py")
SKIP_DIRS = {"node_modules", ".git", ".next", "dist", "build", ".vercel", ".svelte-kit", "coverage",
             "__pycache__", ".venv", "venv", ".turbo", ".output", "vendor"}

# --- who is calling? -------------------------------------------------------------------------
AUTH_RE = re.compile(r"""(
    auth\.getUser\s*\( | auth\.getClaims\s*\( | \bgetUser\s*\( | getSession\s*\( |
    getServerSession\s*\( | \bauth\s*\(\s*\) | currentUser\s*\( | getAuth\s*\( |
    \brequire(Auth|User|Session|Admin)\b | \bwithAuth\b | \bisAuthenticated\b | verifyToken\s*\( |
    jwtVerify\s*\( | jwt\.verify\s*\( | verifyJWT | verifyIdToken\s*\( | getToken\s*\( |
    clerkClient | validateRequest\s*\( | passport\.authenticate | ensureAuth | \bauthenticate\s*\( |
    constructEvent(Async)?\s*\( | timingSafeEqual | verifySignature | verifyWebhook | new\s+Webhook\s*\( |
    x-hub-signature | stripe-signature | \bDepends\s*\(\s*get_current_user | login_required |
    @require_auth | supabase\.auth\.get_user | request\.user\b
)""", re.X | re.I)

# The anon/publishable key + the caller's own Authorization header = Postgres runs the query
# as the caller, so RLS applies. That counts as a caller check for route-no-auth.
FORWARDED_AUTH_RE = re.compile(r"headers\s*:\s*\{[^}]*Authorization\s*:\s*req\.headers\.get\(\s*['\"]Authorization", re.I | re.S)

# Next.js middleware that requires a login for /api (Auth.js, Clerk, Supabase SSR helpers).
MW_AUTH_RE = re.compile(r"\b(auth|clerkMiddleware|authMiddleware|withAuth|updateSession)\s*\(")

SERVICE_ROLE_RE = re.compile(r"SUPABASE_SERVICE_ROLE_KEY|SERVICE_ROLE_KEY|\bservice_role\b|SUPABASE_SECRET_KEY|sb_secret_[A-Za-z0-9_\-]{6,}", re.I)

DATA_RE = re.compile(r"""(
    \.from\s*\(\s*['"`] | \.rpc\s*\(\s*['"`] | \.storage\s*\.from | prisma\.\w+\.\w+\s*\( |
    \bdb\.(select|insert|update|delete|query|collection|execute)\b | \.query\s*\( | \bsql\s*` |
    \.find(One|Many|Unique|First|ById)?\s*\( | \.(insert|update|upsert|delete)\s*\( |
    \bknex\s*\( | \.collection\s*\( | cursor\.execute\s*\( | \.objects\.(get|filter|all)\s*\(
)""", re.X)

# An id that comes from the request (path, query string or body).
REQUEST_ID_RE = re.compile(r"""(
    params\.(\w*id)\b | params\s*\[\s*['"](\w*id)['"]\s*\] | req\.params\.(\w*id)\b | req\.query\.(\w*id)\b |
    searchParams\.get\(\s*['"](\w*id)['"]\s*\) | \bbody\.(\w*id)\b | \{\s*(\w*id)\s*\}\s*=\s*(await\s+)?(req|request|params|body|ctx) |
    url\.searchParams\.get\(\s*['"](\w*id)['"]
)""", re.X | re.I)

# A filter that ties the record to the caller.
OWNER_RE = re.compile(r"""(
    user_id | userId | owner_id | ownerId | \bowner\b | created_by | createdBy | author_id | authorId |
    auth\.uid\s*\(\s*\) | session\.user | user\.id | claims\.sub | \.sub\b | org_id | orgId | team_id | teamId |
    tenant_id | tenantId | member | can(Access|Read|Edit)\s*\( | authorize\s*\( | assertOwner | checkOwner | isOwner
)""", re.X)

ROUTE_EXPORT_RE = re.compile(r"export\s+(async\s+)?(function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b")
# Express / Fastify / Hono handler: a path AND a callback (an HTTP client call like api.put("/x", body) has no callback).
EXPRESS_RE = re.compile(r"\b(app|router|server|fastify|hono)\.(get|post|put|patch|delete|all)\s*\(\s*['\"`][^'\"`]*['\"`]\s*,[^)]*?(=>|function\b|\b(async\s+)?\(\s*(req|request|c|ctx)\b)", re.S)
DENO_SERVE_RE = re.compile(r"\bDeno\.serve\s*\(|\bserve\s*\(\s*(async\s*)?\(")
PY_ROUTE_RE = re.compile(r"@(app|router|bp|blueprint)\.(get|post|put|patch|delete|route)\s*\(")

# --- the login screen that only lives in the browser ---------------------------------------
CLIENT_AUTH_RES = [
    (re.compile(r"""\b(password|passcode|pin|pwd|pw|pass|adminPass\w*|secret)\b\s*(===?|!==?)\s*['"`][^'"`\s]{3,}['"`]""", re.I),
     "a password compared to a fixed string"),
    (re.compile(r"""['"`][^'"`\s]{3,}['"`]\s*(===?|!==?)\s*\b(password|passcode|pin|pwd|input|value)\b""", re.I),
     "a password compared to a fixed string"),
    (re.compile(r"\b(NEXT_PUBLIC|VITE|REACT_APP|PUBLIC|EXPO_PUBLIC|NUXT_PUBLIC)_\w*(PASSWORD|PASSCODE|ADMIN_KEY|ADMIN_PIN)\w*", re.I),
     "a password in a public (browser-bundled) env var"),
    (re.compile(r"""(localStorage|sessionStorage)\.getItem\(\s*['"`](isAdmin|is_admin|admin|isLoggedIn|loggedIn|isAuthenticated|authenticated|isAuthed|role|userRole|unlocked)['"`]""", re.I),
     "a login/admin flag read from localStorage (anyone can set it in DevTools)"),
]

SERVER_HINT_RE = re.compile(r"""^\s*['"]use server['"]|from\s+['"](next/server|server-only)['"]|\bDeno\.|process\.env\.(?!NEXT_PUBLIC_)""", re.M)


def norm(path):
    return path.replace("\\", "/")


def is_edge_function(path):
    p = norm(path)
    return "supabase/functions/" in p and "/_shared/" not in p and p.endswith((".ts", ".js", ".mjs"))


def is_route_file(path, text):
    p = norm(path)
    name = os.path.basename(p)
    if is_edge_function(p):
        return bool(DENO_SERVE_RE.search(text)) or name in ("index.ts", "index.js")
    if re.search(r"(^|/)app/(.+/)?route\.(ts|js|mjs)$", p) and ROUTE_EXPORT_RE.search(text):
        return True
    if re.search(r"(^|/)pages/api/", p):
        return True
    if re.search(r"\+server\.(ts|js)$", p) or re.search(r"(^|/)server/api/", p):
        return True
    if not p.endswith((".tsx", ".jsx", ".vue", ".svelte", ".html")) and (EXPRESS_RE.search(text) or PY_ROUTE_RE.search(text)):
        return True
    if re.search(r"(^|/)(api|functions|netlify/functions)/[^/]+\.(ts|js|mjs)$", p) and re.search(r"export\s+(default|const|async|function)|exports\.handler|module\.exports", text):
        return True
    return False


def is_client_file(path, text):
    p = norm(path)
    if not p.endswith((".tsx", ".jsx", ".vue", ".svelte", ".html", ".astro", ".ts", ".js", ".mjs")):
        return False
    if is_edge_function(p) or is_route_file(p, text) or "/server/" in p or "/supabase/" in p:
        return False
    if re.search(r"^\s*['\"]use client['\"]", text, re.M):
        return True
    if SERVER_HINT_RE.search(text):
        return False
    if re.search(r"(^|/)(src|app|pages|components|public|client|frontend|web)/", p) or p.endswith((".tsx", ".jsx", ".vue", ".svelte", ".html")):
        return True
    return False


def line_of(text, idx):
    return text.count("\n", 0, idx) + 1


def strip_comments(text):
    """Blank out // and /* */ and # comments so commented-out code does not count, keep line numbers."""
    def blank(m):
        return re.sub(r"[^\n]", " ", m.group(0))
    text = re.sub(r"/\*.*?\*/", blank, text, flags=re.S)
    text = re.sub(r"(?m)(^|[^:'\"`])//[^\n]*", lambda m: m.group(1) + " " * (len(m.group(0)) - len(m.group(1))), text)
    return text


def finding(category, path, line, message):
    return {"category": category, "severity": "high" if category in HIGH else "medium",
            "path": path, "line": line, "message": message}


def check_config_toml(path, text):
    out = []
    section = None
    for i, raw in enumerate(text.splitlines(), 1):
        ln = raw.strip()
        m = re.match(r"\[functions\.([\w\-]+)\]", ln)
        if m:
            section = m.group(1)
            continue
        if ln.startswith("["):
            section = None
        if section and re.match(r"verify_jwt\s*=\s*false\b", ln) and not PUBLIC_MARK.search(raw):
            out.append(finding("jwt-off", path, i,
                f"Edge function `{section}` has `verify_jwt = false`: its URL answers anyone, no login needed. "
                "Turn it back on, or check the caller inside the function (auth.getUser / a webhook signature) "
                f"and mark the line `# auth-guard: public <reason>`."))
    return out


def check_deploy_flags(path, text):
    out = []
    for m in re.finditer(r"functions\s+deploy[^\n]*--no-verify-jwt", text):
        ln_start = text.rfind("\n", 0, m.start()) + 1
        ln_end = text.find("\n", m.end())
        if PUBLIC_MARK.search(text[ln_start:ln_end if ln_end != -1 else None]):
            continue
        out.append(finding("jwt-off", path, line_of(text, m.start()),
            "`supabase functions deploy --no-verify-jwt` ships the function with the JWT gateway off: anyone can call it. "
            "Drop the flag unless the function checks a signature itself (then mark it `auth-guard: public <reason>`)."))
    return out


def check_server_file(path, text):
    out = []
    code = strip_comments(text)
    route = is_route_file(path, code)
    has_auth = bool(AUTH_RE.search(code))
    m_sr = SERVICE_ROLE_RE.search(code)
    if m_sr and (route or is_edge_function(path)) and not has_auth:
        out.append(finding("service-role-no-auth", path, line_of(code, m_sr.start()),
            "This endpoint uses the service_role / secret key (it skips every Row Level Security policy) and never checks who is calling. "
            "Read the caller first (`const { data: { user } } = await supabase.auth.getUser(token)`; reject when there is none) "
            "and filter every query by that user, or use the anon key with the caller's Authorization header so RLS applies."))
    if route and DATA_RE.search(code) and not has_auth and not m_sr and not FORWARDED_AUTH_RE.search(code):
        m = DATA_RE.search(code)
        out.append(finding("route-no-auth", path, line_of(code, m.start()),
            "This API route reads or writes data and never checks who is calling. Add a session/JWT check at the top "
            "(return 401 when there is no user), or mark it `auth-guard: public <reason>` if it is meant to be public."))
    if route and DATA_RE.search(code):
        m_id = REQUEST_ID_RE.search(code)
        if m_id and not OWNER_RE.search(code):
            name = next((g for g in m_id.groups() if g and g.lower().endswith("id")), "id")
            out.append(finding("id-no-owner", path, line_of(code, m_id.start()),
                f"The record is loaded by `{name}` from the request, but nothing ties it to the caller. Any logged-in user "
                "can count through ids and read other people's rows (this is how one AI app builder leaked thousands of projects' "
                "database keys). Add the owner to the query, e.g. `.eq('user_id', user.id)` / `where: { id, userId: session.user.id }`, "
                "or check membership before returning it."))
    return out


def check_client_file(path, text):
    out = []
    code = strip_comments(text)
    seen = set()
    for rx, what in CLIENT_AUTH_RES:
        for m in rx.finditer(code):
            ln = line_of(code, m.start())
            if ln in seen:
                continue
            seen.add(ln)
            out.append(finding("client-only-auth", path, ln,
                f"Browser code has {what}. Everything in the bundle reaches every visitor before the login form appears, "
                "so this gate protects nothing. Check the login on the server (Supabase Auth / your backend) and only send "
                "data after the server has checked the user."))
    return out


def scan_text(path, text):
    """All findings for one file (path decides which checks run)."""
    if not text or PUBLIC_MARK.search(text) and not norm(path).endswith("config.toml"):
        return []
    p = norm(path)
    name = os.path.basename(p)
    if name == "config.toml" and "supabase" in p:
        return check_config_toml(path, text)
    out = []
    if name in ("package.json",) or p.endswith((".sh", ".yml", ".yaml", ".md", "Makefile")):
        out += check_deploy_flags(path, text)
        return out
    if not p.endswith(CODE_EXT):
        return out
    if is_edge_function(p) or is_route_file(p, strip_comments(text)):
        out += check_server_file(path, text)
    elif is_client_file(p, text):
        out += check_client_file(path, text)
    return out


def key(f):
    """Identity of a finding without its line number (so moving code doesn't count as new)."""
    return (f["category"], norm(f["path"]), re.sub(r"line \d+", "", f["message"]))


def middleware_protects_api(root):
    for rel in ("middleware.ts", "middleware.js", "src/middleware.ts", "src/middleware.js"):
        try:
            with open(os.path.join(root, rel), encoding="utf-8") as fh:
                t = fh.read()
        except OSError:
            continue
        if (AUTH_RE.search(t) or MW_AUTH_RE.search(t)) and "/api" in t:
            return True
    return False


def load_ignore(root):
    try:
        with open(os.path.join(root, ".authguardignore"), encoding="utf-8") as fh:
            return [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    except OSError:
        return []


def ignored(rel, globs):
    rel = norm(rel)
    return any(fnmatch.fnmatch(rel, g) for g in globs)


def scan_tree(root):
    findings, files = [], 0
    globs = load_ignore(root)
    mw = middleware_protects_api(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".") or d == ".github"]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root)
            if ignored(rel, globs):
                continue
            if not (fn.endswith(CODE_EXT) or fn in ("config.toml", "package.json", "Makefile") or fn.endswith((".sh", ".yml", ".yaml"))):
                continue
            try:
                if os.path.getsize(full) > 1_000_000:
                    continue
                with open(full, encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            except OSError:
                continue
            files += 1
            for f in scan_text(rel, text):
                if mw and f["category"] == "route-no-auth" and not is_edge_function(rel):
                    continue
                findings.append(f)
    order = {"high": 0, "medium": 1}
    findings.sort(key=lambda f: (order[f["severity"]], f["path"], f["line"]))
    return findings, files
