"""missing-auth-guard checks: find backend code that answers callers it never checked.

Five checks, all plain-text heuristics (no parsing, no dependencies):
  jwt-off               Supabase edge function deployed with the JWT gateway turned off
                        (`verify_jwt = false` in supabase/config.toml, or `--no-verify-jwt`) while the
                        function itself checks nothing (no withSupabase auth mode, getUser, signature...).
  service-role-no-auth  A handler that holds the service_role / secret key (bypasses Row Level
                        Security) and never checks who is calling.
  route-no-auth         An API handler that reads or writes the database and never checks who is calling.
  id-no-owner           A handler that loads a record by an id from the request and never ties the query
                        to the caller (user_id / owner / membership): anyone can count through ids.
  client-only-auth      A login or admin gate that only exists in the browser (password compared in client
                        code, a public PASSWORD env var, "isAdmin" read from localStorage).

Every check runs per handler (each exported GET/POST..., each app.get(...) block), so one protected
handler does not hide an unprotected one in the same file.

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
    auth\.getUser\s*\( | auth\.getClaims\s*\( | \bgetUser\s*\( | getSession\s*\( | getServerSession\s*\( |
    \bauth\s*\(\s*\) | currentUser\s*\( | getAuth\s*\( | getCurrentUser\w*\s*\( |
    \b(check|verify|ensure|assert|validate|require|get)(Auth|User|Session|Caller|Admin|Owner)\w*\s*\( |
    \brequire(Auth|User|Session|Admin)\b | \bwithAuth\b | \bisAuthenticated\b | verifyToken\s*\( |
    jwtVerify\s*\( | jwt\.verify\s*\( | verifyJWT | verifyIdToken\s*\( | getToken\s*\( | \bjwt\s*\(\s*\{ | bearerAuth\s*\( |
    clerkClient | validateRequest\s*\( | passport\.authenticate | ensureAuth | \bauthenticate\s*\( |
    constructEvent(Async)?\s*\( | timingSafeEqual | verifySignature | verifyWebhook | new\s+Webhook\s*\( |
    x-hub-signature | stripe-signature | \bDepends\s*\(\s*get_current_\w+ | login_required | @require_auth |
    supabase\.auth\.get_user | request\.user\b | req\.user\b | req\.auth\b | ctx\.userClaims | c\.get\(\s*['"]jwtPayload |
    withSupabase\s*\(\s*\{[^}]*auth\s*:\s*\[?\s*['"](user|secret|publishable)
)""", re.X | re.I)

# Global middleware on an Express/Hono/Fastify app or router: protects every route registered after it.
GLOBAL_MW_RE = re.compile(r"\b(app|router|server|api)\.(use|addHook)\s*\([^)]*\b(\w*auth\w*|jwt|bearerAuth|passport|requireUser|clerk\w*)\b", re.I)

# The anon/publishable key + the caller's own Authorization header = Postgres runs the query as the
# caller, so RLS applies. That counts as a caller check for route-no-auth (not for the service role).
FORWARDED_AUTH_RE = re.compile(r"global\s*:\s*\{\s*headers\s*:\s*\{\s*['\"]?Authorization['\"]?\s*:", re.I)

SERVICE_ROLE_RE = re.compile(r"\bsupabaseAdmin\b|SUPABASE_SERVICE_ROLE_KEY|SERVICE_ROLE_KEY|\bservice_role\b|SUPABASE_SECRET_KEY|sb_secret_[A-Za-z0-9_\-]{6,}", re.I)

# A database call (a receiver that is clearly a database client, not Array.find / Map.delete).
DATA_RE = re.compile(r"""(
    \.from\s*\(\s*['"`] | \.rpc\s*\(\s*['"`] | \.storage\s*\.from\s*\( | prisma\.\w+\.\w+\s*\( |
    \b(db|pool|client|conn|connection|knex|sql|database)\.(select|insert|update|delete|query|execute|collection|prepare|run|all|get)\s*\( |
    \bsql\s*` | \.(findOne|findMany|findUnique|findFirst|findById|findByPk|findAll|findOneAndUpdate|insertOne|insertMany|updateOne|updateMany|deleteOne|deleteMany)\s*\( |
    \bknex\s*\( | \.collection\s*\(\s*['"`] | cursor\.execute\s*\( | \.objects\.(get|filter|all)\s*\( |
    session\.(query|execute|get)\s*\( | ctx\.supabase(Admin)?\b
)""", re.X)

# An id that comes from the request (path, query string or body).
REQUEST_ID_RE = re.compile(r"""(
    params\.(\w*id)\b | params\s*\[\s*['"](\w*id)['"]\s*\] | req\.params\.(\w*id)\b | req\.query\.(\w*id)\b |
    searchParams\.get\(\s*['"](\w*id)['"]\s*\) | \bbody\.(\w*id)\b | c\.req\.param\(\s*['"](\w*id)['"] |
    \{[^{}=]*?\b(\w*id)\b[^{}=]*\}\s*=\s*(await\s+)?(req|request|params|body|ctx|c\.req|event|await) |
    url\.searchParams\.get\(\s*['"](\w*id)['"]
)""", re.X | re.I)

OWNER_COL = r"(user_id|userId|owner_id|ownerId|owner|created_by|createdBy|author_id|authorId|org_id|orgId|organization_id|organizationId|team_id|teamId|tenant_id|tenantId|account_id|accountId|workspace_id|workspaceId)"
# The owner has to be IN the query (or an explicit membership / ownership check), not just anywhere in the file.
OWNER_RE = re.compile(r"""(
    \.(eq|match|filter|in)\s*\(\s*['"`]""" + OWNER_COL + r"""['"`] |
    \.match\s*\(\s*\{[^}]*\b""" + OWNER_COL + r"""\b |
    where\s*:\s*\{.{0,240}?\b""" + OWNER_COL + r"""\b |
    \b""" + OWNER_COL + r"""\s*(=|==)\s*(\$\d+|\?|:\w+|%s|@\w+) |
    \b""" + OWNER_COL + r"""\s*=\s*(auth\.uid|current_user|request\.user|user\.id|session) |
    members\s*:\s*\{\s*some | auth\.uid\s*\(\s*\) |
    \b(can(Access|Read|Edit|View)|authorize|assertOwner|checkOwner|isOwner|isMember|checkMembership|requireMembership|assertCanAccess)\w*\s*\( |
    \.(filter|filter_by)\s*\([^)]*\b""" + OWNER_COL + r"""\b
)""", re.X | re.S)

ROUTE_EXPORT_RE = re.compile(r"export\s+(async\s+)?(function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b")
# Express / Fastify / Hono handler: a path AND a callback (an HTTP client call like api.put("/x", body) has no callback).
EXPRESS_RE = re.compile(r"\b(app|router|server|fastify|hono|api)\.(get|post|put|patch|delete|all)\s*\(\s*['\"`][^'\"`]*['\"`]\s*,[^;]*?(=>|function\b)", re.S)
DENO_SERVE_RE = re.compile(r"\bDeno\.serve\s*\(|\bserve\s*\(\s*(async\s*)?\(|export\s+default\s*\{\s*fetch")
PY_ROUTE_RE = re.compile(r"@(app|router|bp|blueprint|api)\.(get|post|put|patch|delete|route)\s*\(")

# --- the login screen that only lives in the browser ---------------------------------------
CLIENT_AUTH_RES = [
    (re.compile(r"""\b(password|passcode|pin|pwd|pw|pass|adminPass\w*|secret)\b\s*(===?|!==?)\s*['"`][^'"`\s]{3,}['"`]""", re.I),
     "a password compared to a fixed string"),
    (re.compile(r"""['"`][^'"`\s]{3,}['"`]\s*(===?|!==?)\s*\b(password|passcode|pin|pwd)\b""", re.I),
     "a password compared to a fixed string"),
    (re.compile(r"\b(NEXT_PUBLIC|VITE|REACT_APP|PUBLIC|EXPO_PUBLIC|NUXT_PUBLIC)_\w*(PASSWORD|PASSCODE|ADMIN_KEY|ADMIN_PIN)\w*", re.I),
     "a password in a public (browser-bundled) env var"),
    (re.compile(r"""(localStorage|sessionStorage)\.getItem\(\s*['"`](isAdmin|is_admin|admin|isLoggedIn|loggedIn|isAuthenticated|authenticated|isAuthed|unlocked)['"`]""", re.I),
     "a login/admin flag read from localStorage (anyone can set it in DevTools)"),
]

PUBLIC_ENV = r"(NEXT_PUBLIC_|REACT_APP_|VITE_|PUBLIC_|EXPO_PUBLIC_|NUXT_PUBLIC_|NODE_ENV\b)"
SERVER_HINT_RE = re.compile(r"""^\s*['"]use server['"]|from\s+['"](next/server|server-only|next/headers)['"]|\bDeno\.|process\.env\.(?!""" + PUBLIC_ENV + ")", re.M)


def norm(path):
    return str(path).replace("\\", "/")


def is_edge_function(path):
    p = norm(path)
    return "supabase/functions/" in p and "/_shared/" not in p and p.endswith((".ts", ".js", ".mjs"))


def is_route_file(path, text):
    p = norm(path)
    name = os.path.basename(p)
    if is_edge_function(p):
        return bool(DENO_SERVE_RE.search(text)) or name in ("index.ts", "index.js")
    if re.search(r"(^|/)app/(.+/)?route\.(ts|tsx|js|jsx|mjs)$", p) and ROUTE_EXPORT_RE.search(text):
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


def strip_comments(text, python=False):
    """Blank out comments so commented-out code does not count; keep line numbers and offsets."""
    def blank(m):
        return re.sub(r"[^\n]", " ", m.group(0))
    if python:
        return re.sub(r"(?m)#[^\n]*", blank, text)
    text = re.sub(r"/\*.*?\*/", blank, text, flags=re.S)
    text = re.sub(r"(?m)(^|[^:'\"`\\])//[^\n]*", lambda m: m.group(1) + " " * (len(m.group(0)) - len(m.group(1))), text)
    return text


def finding(category, path, line, message):
    return {"category": category, "severity": "high" if category in HIGH else "medium",
            "path": norm(path), "line": line, "message": message}


def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except (OSError, ValueError):
        return ""


def function_checks_caller(functions_dir, name):
    """True if supabase/functions/<name>/ checks its caller itself (so verify_jwt = false is intended)."""
    if not functions_dir:
        return False
    for entry in ("index.ts", "index.js", "index.mjs", "index.tsx"):
        text = read_text(os.path.join(functions_dir, name, entry))
        if text and AUTH_RE.search(strip_comments(text)):
            return True
    return False


def check_config_toml(path, text, functions_dir=None):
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
            if function_checks_caller(functions_dir, section):
                continue
            out.append(finding("jwt-off", path, i,
                f"Edge function `{section}` has `verify_jwt = false` and its code does not check the caller: its URL answers anyone, "
                "no login needed. Turn it back on, or check the caller inside the function (withSupabase({ auth: 'user' | 'secret' }), "
                "auth.getUser, or a webhook signature) and mark the line `# auth-guard: public <reason>`."))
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
            "Drop the flag unless the function checks a signature or secret key itself (then mark it `auth-guard: public <reason>`)."))
    return out


def handler_blocks(path, code):
    """Split a server file into handler blocks: (start_offset, text). One block per exported HTTP method
    or per app.get(...)-style route; the whole file for edge functions and single-handler files."""
    starts = [m.start() for m in ROUTE_EXPORT_RE.finditer(code)]
    if not starts:
        starts = [m.start() for m in EXPRESS_RE.finditer(code)] + [m.start() for m in PY_ROUTE_RE.finditer(code)]
    starts = sorted(set(starts))
    if len(starts) <= 1 or is_edge_function(path):
        return [(0, code)]
    blocks = []
    for i, s in enumerate(starts):
        e = starts[i + 1] if i + 1 < len(starts) else len(code)
        blocks.append((s, code[s:e]))
    return blocks


def check_server_file(path, text):
    out = []
    code = strip_comments(text, python=norm(path).endswith(".py"))
    if not is_route_file(path, code) and not is_edge_function(path):
        return out
    blocks = handler_blocks(path, code)
    first = blocks[0][0] if len(blocks) > 1 else len(code)
    preamble = code[:first] if len(blocks) > 1 else ""
    # Auth that covers every handler: global middleware, or helpers defined above the handlers that the handler calls.
    global_auth = bool(GLOBAL_MW_RE.search(code))
    for start, block in blocks:
        scope = block if len(blocks) > 1 else code
        has_auth = global_auth or bool(AUTH_RE.search(scope))
        base = start if len(blocks) > 1 else 0
        m_data = DATA_RE.search(scope)
        m_sr = SERVICE_ROLE_RE.search(scope)
        pos = base + m_sr.start() if m_sr else 0
        if not m_sr and preamble and m_data:  # admin client created once above the handlers, used here
            m_pre = SERVICE_ROLE_RE.search(preamble)
            if m_pre:
                m_sr, pos = m_pre, m_pre.start()
        if m_sr and not has_auth:
            out.append(finding("service-role-no-auth", path, line_of(code, pos),
                "This endpoint uses the service_role / secret key (it skips every Row Level Security policy) and never checks who is calling. "
                "Read the caller first (`withSupabase({ auth: 'user' }, ...)` or `const { data: { user } } = await supabase.auth.getUser(token)`; "
                "reject when there is none) and filter every query by that user, or use the caller-scoped client so RLS applies."))
        elif m_data and not has_auth and not FORWARDED_AUTH_RE.search(code):
            out.append(finding("route-no-auth", path, line_of(code, base + m_data.start()),
                "This API handler reads or writes the database and never checks who is calling. Add a session/JWT check at the top "
                "(return 401 when there is no user), or mark the file `auth-guard: public <reason>` if it is meant to be public."))
        if m_data:
            m_id = REQUEST_ID_RE.search(scope)
            if m_id and not OWNER_RE.search(scope):
                name = next((g for g in m_id.groups()[1:] if g and g.lower().endswith("id")), "id")
                out.append(finding("id-no-owner", path, line_of(code, base + m_id.start()),
                    f"The record is loaded by `{name}` from the request, but the query never ties it to the caller. Any logged-in user "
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


def scan_text(path, text, functions_dir=None):
    """All findings for one file (the path decides which checks run). functions_dir = the project's
    supabase/functions folder on disk, used to see whether a verify_jwt=false function checks its caller."""
    text = text if isinstance(text, str) else ""
    p = norm(path)
    name = os.path.basename(p)
    if not text:
        return []
    if name == "config.toml" and "supabase" in p:
        return check_config_toml(path, text, functions_dir)
    if PUBLIC_MARK.search(text):
        return []
    if name == "package.json" or p.endswith((".sh", ".yml", ".yaml", "Makefile")):
        return check_deploy_flags(path, text)
    if not p.endswith(CODE_EXT):
        return []
    if is_edge_function(p) or is_route_file(p, strip_comments(text, python=p.endswith(".py"))):
        return check_server_file(path, text)
    if is_client_file(p, text):
        return check_client_file(path, text)
    return []


def functions_dir_for(config_path):
    return os.path.join(os.path.dirname(os.path.abspath(config_path)), "functions")


def key(f):
    """Identity of a finding without its line number (so moving code doesn't count as new)."""
    return (f["category"], norm(f["path"]), f["message"])


MW_FILES = ("middleware.ts", "middleware.js", "proxy.ts", "proxy.js",
            "src/middleware.ts", "src/middleware.js", "src/proxy.ts", "src/proxy.js")
MW_AUTH_RE = re.compile(r"\b(auth|clerkMiddleware|authMiddleware|withAuth|updateSession|createRouteMatcher|getToken)\s*\(")


def middleware_protects_api(root):
    """True only if a Next.js middleware/proxy file requires a login AND its matcher includes api routes
    (and does not exclude them, as the default `(?!api|_next/static...)` matcher does)."""
    for rel in MW_FILES:
        t = read_text(os.path.join(root, rel))
        if not t:
            continue
        t = strip_comments(t)
        if not (AUTH_RE.search(t) or MW_AUTH_RE.search(t)):
            continue
        if re.search(r"\?!\s*\(?\s*\/?api\b", t):
            continue
        if re.search(r"matcher[^\]]*\bapi\b", t, re.S):
            return True
    return False


def load_ignore(root):
    t = read_text(os.path.join(root, ".authguardignore"))
    return [ln.strip() for ln in t.splitlines() if ln.strip() and not ln.startswith("#")]


def ignored(rel, globs):
    rel = norm(rel)
    return any(fnmatch.fnmatch(rel, g) for g in globs)


def scan_tree(root):
    findings, files = [], 0
    globs = load_ignore(root)
    mw = middleware_protects_api(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and (not d.startswith(".") or d == ".github")]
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
            except OSError:
                continue
            text = read_text(full)
            if not text:
                continue
            files += 1
            fdir = functions_dir_for(full) if fn == "config.toml" else None
            for f in scan_text(rel, text, fdir):
                if mw and f["category"] == "route-no-auth" and not is_edge_function(rel):
                    continue
                findings.append(f)
    order = {"high": 0, "medium": 1}
    findings.sort(key=lambda f: (order[f["severity"]], f["path"], f["line"]))
    return findings, files
