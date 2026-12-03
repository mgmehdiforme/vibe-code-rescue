"""react2keys-guard: shared checks (python3 stdlib only).

Two questions after the React2Keys campaign (CloudSEK, 30 Nov 2026):
  1. Is this app running a Next.js / React Server Components version that React2Shell
     (CVE-2025-55182) can break into?  -> lockfiles + package.json + install commands.
  2. If it was, which keys did the server hold that must be rotated, and which ones did it
     hand to the browser anyway?  -> .env files, NEXT_PUBLIC_ secrets, literal keys in code.
Plus two blast-radius checks: containers that run as root, and the campaign's SSH key (IOC).

Version data: GitHub advisories GHSA-9qr9-h5gf-34mp (next) and GHSA-fv66-9v8q-g76r
(react-server-dom-webpack / -turbopack / -parcel), both published 3 Dec 2025.
"""
import fnmatch
import hashlib
import json
import os
import re

# ---------------------------------------------------------------- versions

# (low inclusive, high exclusive, first patched). From GHSA-9qr9-h5gf-34mp (ranges + "Fixed in" text).
NEXT_RANGES = [
    ("14.3.0-canary.77", "15.0.5", "15.0.5"),
    ("15.1.0-canary.0", "15.1.9", "15.1.9"),
    ("15.2.0-canary.0", "15.2.6", "15.2.6"),
    ("15.3.0-canary.0", "15.3.6", "15.3.6"),
    ("15.4.0-canary.0", "15.4.8", "15.4.8"),
    ("15.5.0-canary.0", "15.5.7", "15.5.7"),
    ("16.0.0-canary.0", "16.0.7", "16.0.7"),
    # canaries named as fixed in the advisory text ("15.6.0-canary.58, 16.1.0-canary.12+") but not in its ranges
    ("15.6.0-canary.0", "15.6.0-canary.58", "15.6.0-canary.58"),
    ("16.1.0-canary.0", "16.1.0-canary.12", "16.1.0-canary.12"),
]
# From GHSA-fv66-9v8q-g76r: 19.0.0 -> 19.0.1, 19.1.0..19.1.1 -> 19.1.2, 19.2.0 -> 19.2.1.
RSD_RANGES = [
    ("19.0.0", "19.0.1", "19.0.1"),
    ("19.1.0", "19.1.2", "19.1.2"),
    ("19.2.0", "19.2.1", "19.2.1"),
]
RSD_PACKAGES = ("react-server-dom-webpack", "react-server-dom-turbopack", "react-server-dom-parcel")
WATCHED = ("next",) + RSD_PACKAGES
ADVISORY = {
    "next": "https://github.com/advisories/GHSA-9qr9-h5gf-34mp",
    "rsd": "https://github.com/advisories/GHSA-fv66-9v8q-g76r",
}

_VER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def parse_version(v):
    """'15.2.0-canary.12' -> (15, 2, 0, ('canary', 12)). None if not an exact version."""
    m = _VER.match((v or "").strip())
    if not m:
        return None
    pre = m.group(4)
    if pre is None:
        pre_t = None
    else:
        pre_t = tuple(int(p) if p.isdigit() else p for p in pre.split("."))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), pre_t)


def _pre_key(pre):
    # semver: a release (no pre-release) sorts after any pre-release of the same version
    if pre is None:
        return (1,)
    return (0,) + tuple((0, p, "") if isinstance(p, int) else (1, 0, p) for p in pre)


def vkey(v):
    p = parse_version(v)
    if p is None:
        return None
    return (p[0], p[1], p[2], _pre_key(p[3]))


def check_version(pkg, version):
    """Return the first patched version if `pkg@version` is in a React2Shell range, else None."""
    k = vkey(version)
    if k is None:
        return None
    ranges = NEXT_RANGES if pkg == "next" else RSD_RANGES if pkg in RSD_PACKAGES else []
    for lo, hi, fixed in ranges:
        if vkey(lo) <= k < vkey(hi):
            return fixed
    return None


# Latest patched version per release line (React blog, "Update instructions", updated 26 Jan 2026): also closes
# the follow-up CVEs (denial of service CVE-2025-55184 / CVE-2025-67779 / CVE-2026-23864, source code exposure
# CVE-2025-55183). A version below this is safe from React2Shell but still open to those.
NEXT_LATEST_PATCH = {
    (13, 3): "14.2.35", (13, 4): "14.2.35", (13, 5): "14.2.35",
    (14, 0): "14.2.35", (14, 1): "14.2.35", (14, 2): "14.2.35",
    (15, 0): "15.0.8", (15, 1): "15.1.12", (15, 2): "15.2.9", (15, 3): "15.3.9", (15, 4): "15.4.11",
    (15, 5): "15.5.10", (16, 0): "16.0.11", (16, 1): "16.1.5",
}
NEXT_LATEST_CANARY = {(15, 6): "15.6.0-canary.60", (16, 1): "16.1.0-canary.19"}
FOLLOW_UP_URL = "https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components"


def follow_up_patch(pkg, version):
    """For `next` outside the React2Shell range: the latest patch for its line if `version` is below it, else None."""
    if pkg != "next" or check_version(pkg, version):
        return None
    p = parse_version(version)
    if p is None:
        return None
    table = NEXT_LATEST_CANARY if p[3] is not None else NEXT_LATEST_PATCH
    rec = table.get((p[0], p[1]))
    if rec and vkey(version) < vkey(rec):
        return rec
    return None


def advisory_for(pkg):
    return ADVISORY["next"] if pkg == "next" else ADVISORY["rsd"]


def range_base(spec):
    """'^15.2.3' / '~15.2.3' / '15.2.3' / '=15.2.3' -> ('^', '15.2.3'). None for tags, ranges, urls."""
    s = (spec or "").strip()
    if s.startswith("npm:"):
        s = s.rsplit("@", 1)[-1] if "@" in s[4:] else ""
    m = re.match(r"^(\^|~|=|>=)?\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$", s)
    if not m:
        return None
    return (m.group(1) or "", m.group(2))


# ---------------------------------------------------------------- lockfiles

def _lock_package_lock(text):
    out = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    if not isinstance(data, dict):
        return out
    pk = data.get("packages")
    if isinstance(pk, dict):
        for path, meta in pk.items():
            name = path.rsplit("node_modules/", 1)[-1] if "node_modules/" in path else ""
            if name in WATCHED and isinstance(meta, dict) and isinstance(meta.get("version"), str):
                out.append((name, meta["version"]))
        return out

    def walk(deps, depth=0):  # lockfileVersion 1
        if not isinstance(deps, dict) or depth > 60:
            return
        for name, meta in deps.items():
            if not isinstance(meta, dict):
                continue
            if name in WATCHED and isinstance(meta.get("version"), str):
                out.append((name, meta["version"]))
            walk(meta.get("dependencies"), depth + 1)
    walk(data.get("dependencies"))
    return out


_PNPM = re.compile(r"^\s*['\"]?/?(next|react-server-dom-(?:webpack|turbopack|parcel))[@/](\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)")


def _lock_pnpm(text):
    out = []
    for line in text.splitlines():
        m = _PNPM.match(line)
        if m and line.rstrip().endswith(":") or (m and "(" in line):
            out.append((m.group(1), m.group(2)))
    return out


def _lock_yarn(text):
    out = []
    current = None
    for line in text.splitlines():
        if line and not line[0].isspace():
            current = None
            head = line.rstrip(":").strip()
            for part in head.split(","):
                part = part.strip().strip('"')
                name = part[1:].split("@", 1)[0] if part.startswith("@") else part.split("@", 1)[0]
                if part.startswith("@"):
                    name = "@" + name
                if name in WATCHED:
                    current = name
                    break
        elif current:
            m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
            if m:
                out.append((current, m.group(1)))
                current = None
    return out


_BUN = re.compile(r'"(next|react-server-dom-(?:webpack|turbopack|parcel))@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)"')


def _lock_bun(text):
    return [(m.group(1), m.group(2)) for m in _BUN.finditer(text)]


LOCKFILES = {
    "package-lock.json": _lock_package_lock,
    "npm-shrinkwrap.json": _lock_package_lock,
    "pnpm-lock.yaml": _lock_pnpm,
    "yarn.lock": _lock_yarn,
    "bun.lock": _lock_bun,
}


def lock_versions(name, text):
    fn = LOCKFILES.get(name)
    if not fn:
        return []
    seen, out = set(), []
    for pkg, ver in fn(text):
        if (pkg, ver) not in seen:
            seen.add((pkg, ver))
            out.append((pkg, ver))
    return out


def package_json_deps(text):
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    deps = {}
    for sec in ("dependencies", "devDependencies", "optionalDependencies", "overrides", "resolutions"):
        d = data.get(sec)
        if isinstance(d, dict):
            for k, v in d.items():
                if k in WATCHED and isinstance(v, str):
                    deps.setdefault(k, v)
    pn = data.get("pnpm")
    if isinstance(pn, dict) and isinstance(pn.get("overrides"), dict):
        for k, v in pn["overrides"].items():
            if k in WATCHED and isinstance(v, str):
                deps.setdefault(k, v)
    return deps


# ---------------------------------------------------------------- secrets

SECRET_NAME = re.compile(
    r"(OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_(?:AI|GENERATIVE_AI|API)|OPENROUTER|GROQ|MISTRAL|COHERE|XAI|DEEPSEEK|"
    r"TOGETHER|PERPLEXITY|REPLICATE|HUGGING_?FACE|HF|FIREWORKS|AZURE_OPENAI|ELEVENLABS|VOYAGE|PINECONE|"
    r"AWS_SECRET|AWS_SESSION|STRIPE_SECRET|STRIPE_RESTRICTED|SUPABASE_SERVICE_ROLE|SUPABASE_SECRET|SERVICE_ROLE|"
    r"DATABASE_URL|POSTGRES_(?:URL|PASSWORD|PRISMA_URL)|MONGODB_URI|MONGO_URL|REDIS_URL|"
    r"GITHUB_TOKEN|GH_TOKEN|SLACK_BOT_TOKEN|TELEGRAM_BOT_TOKEN|RESEND|SENDGRID|TWILIO_AUTH|"
    r"CLERK_SECRET|NEXTAUTH_SECRET|AUTH_SECRET|JWT_SECRET|PRIVATE_KEY|SECRET_KEY|API_SECRET)",
    re.I)

AI_NAME = re.compile(
    r"OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_(?:AI|GENERATIVE_AI)|OPENROUTER|GROQ|MISTRAL|COHERE|XAI|DEEPSEEK|"
    r"TOGETHER|PERPLEXITY|REPLICATE|HUGGING_?FACE|^HF_|FIREWORKS|AZURE_OPENAI|ELEVENLABS|VOYAGE", re.I)

# Literal key shapes (prefixes are public formats; values never printed in full)
KEY_PATTERNS = [
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("OpenAI API key", re.compile(r"\bsk-(?!ant-|or-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}")),
    ("OpenRouter API key", re.compile(r"\bsk-or-v1-[A-Za-z0-9]{32,}")),
    ("Google API key (Gemini)", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Groq API key", re.compile(r"\bgsk_[A-Za-z0-9]{40,}")),
    ("xAI API key", re.compile(r"\bxai-[A-Za-z0-9]{40,}")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Stripe live secret key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}")),
    ("Supabase secret key", re.compile(r"\bsb_secret_[A-Za-z0-9_-]{20,}")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghs|ghu)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{40,}")),
    ("Slack token", re.compile(r"\bxox[bpas]-[A-Za-z0-9-]{20,}")),
]

PUBLIC_PREFIX = re.compile(r"\b(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_)([A-Z0-9_]+)")
# public-by-design names that contain secret-ish words
PUBLIC_OK = re.compile(r"(PUBLISHABLE|ANON|PUBLIC_KEY$|PUBLIC_API_KEY$|SITE_KEY|MEASUREMENT|_ID$|DSN$|MAPS|FIREBASE|"
                       r"ALGOLIA_SEARCH|SEARCH_ONLY|SEARCH_API_KEY$|MAPBOX|RECAPTCHA|TURNSTILE|POSTHOG|SENTRY|AMPLITUDE|"
                       r"SEGMENT_WRITE_KEY|MIXPANEL|LIVEBLOCKS_PUBLIC|PK_|VAPID_PUBLIC)", re.I)
# a public-prefixed name is a secret only when it ENDS like one (NEXT_PUBLIC_OPENAI_MODEL is fine)
PUBLIC_SECRET_SUFFIX = re.compile(r"(SECRET|SECRET_KEY|PRIVATE_KEY|PRIVATE|SERVICE_ROLE|SERVICE_ROLE_KEY|PASSWORD|PASS|"
                                  r"API_KEY|_KEY|TOKEN|ACCESS_KEY|DATABASE_URL|POSTGRES_URL|POSTGRES_PRISMA_URL|"
                                  r"REDIS_URL|MONGO(?:DB)?_URI|MONGO(?:DB)?_URL|CONNECTION_STRING|DB_URL)$", re.I)
CONN_NAME = re.compile(r"(DATABASE_URL|POSTGRES|REDIS_URL|MONGO|CONNECTION_STRING|DB_URL)", re.I)
DOC_EXT = (".md", ".mdx", ".txt", ".rst", ".adoc")

# names that hold no secret even though they contain a secret-ish word
ENV_NOT_SECRET = re.compile(r"(PUBLISHABLE|ANON_KEY|_ID$|_REGION$|_MODEL$|_ENDPOINT$|_HOST$|_PORT$)", re.I)

PLACEHOLDER = re.compile(r"^(|x+|\.{3}|<.*>|your[-_ ].*|changeme|todo|replace.*|example.*|sk-\.\.\.|\$\{.*\}|\*+)$", re.I)


def mask(v):
    v = v.strip().strip("'\"")
    if len(v) <= 8:
        return "****"
    return v[:4] + "…" + "(" + str(len(v)) + " chars)"


def key_kind(value):
    for label, rx in KEY_PATTERNS:
        if rx.search(value):
            return label
    return None


def _line_of(text, idx):
    return text.count("\n", 0, idx) + 1


def public_secret_names(text):
    """NEXT_PUBLIC_OPENAI_API_KEY and friends: anything with a public prefix that is shipped to the browser."""
    out = []
    for m in PUBLIC_PREFIX.finditer(text):
        rest = m.group(2)
        if not PUBLIC_SECRET_SUFFIX.search(rest):
            continue
        if PUBLIC_OK.search(rest) and not CONN_NAME.search(rest):
            continue
        out.append((m.group(0), _line_of(text, m.start())))
    seen, uniq = set(), []
    for name, line in out:
        if name not in seen:
            seen.add(name)
            uniq.append((name, line))
    return uniq


FAKE_KEY = re.compile(r"(example|fake|dummy|placeholder|xxxx|not-?a-?real|test|sample|mock|abcdef|0123456|123456789|your)", re.I)


def key_id(val):
    """Stable id for a key value that never reveals it (used to tell two keys of the same shape apart)."""
    return hashlib.sha256(val.encode("utf-8", "replace")).hexdigest()[:16]


def _firebase_context(text, start):
    lo = text.rfind("\n", 0, max(0, start - 400))
    window = text[max(0, lo):start + 400]
    return bool(re.search(r"authDomain|firebase|messagingSenderId|storageBucket", window, re.I))


def literal_keys(text, with_id=False):
    out = []
    for label, rx in KEY_PATTERNS:
        for m in rx.finditer(text):
            val = m.group(0)
            if FAKE_KEY.search(val):
                continue
            if label.startswith("Google API key") and _firebase_context(text, m.start()):
                continue  # Firebase web config apiKey: public by design
            item = (label, mask(val), _line_of(text, m.start()))
            out.append(item + (key_id(val),) if with_id else item)
    return out


def parse_env(text):
    """KEY=value lines (export prefix, quotes, comments). Returns [(name, value, line)]."""
    out = []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        name, val = line.split("=", 1)
        name = name.strip()
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
            continue
        val = val.strip()
        if val[:1] in "'\"" and val[-1:] == val[:1] and len(val) >= 2:
            val = val[1:-1]
        elif " #" in val:
            val = val.split(" #", 1)[0].strip()
        out.append((name, val, i))
    return out


def env_secrets(text):
    """Server secrets held in an env file: [(name, masked, kind, line)]. Placeholders are skipped."""
    out = []
    for name, val, line in parse_env(text):
        if PLACEHOLDER.match(val.strip()):
            continue
        kind = key_kind(val)
        if not kind and SECRET_NAME.search(name) and not ENV_NOT_SECRET.search(name):
            if name.upper().endswith(("DATABASE_URL", "_URI", "REDIS_URL", "POSTGRES_URL", "MONGO_URL")) \
                    and not re.search(r"://[^/\s@]*:[^@\s]+@", val):
                continue  # a connection URL without a password
            kind = "AI provider key" if AI_NAME.search(name) else "secret"
        if kind:
            out.append((name, mask(val), kind, line))
    return out


def is_ai(name, kind):
    return bool(AI_NAME.search(name)) or kind in (
        "Anthropic API key", "OpenAI API key", "OpenRouter API key", "Google API key (Gemini)",
        "Groq API key", "xAI API key", "Hugging Face token", "AI provider key")


# ---------------------------------------------------------------- Docker / host

def is_dockerfile(fn):
    f = fn.lower()
    if f in ("dockerfile", "containerfile") or f.endswith(".dockerfile"):
        return True
    return f.startswith("dockerfile.") and not f.endswith(CODE_EXT + (".md", ".txt", ".html", ".css"))


def dockerfile_runs_as_root(text):
    """True if the final stage never switches to a non-root USER."""
    last_user = None
    for raw in text.splitlines():
        line = raw.strip()
        if re.match(r"(?i)^FROM\s", line):
            last_user = "nonroot" if re.search(r":(?:[\w.-]*-)?nonroot\b", line) else None
        m = re.match(r"(?i)^USER\s+(\S+)", line)
        if m:
            last_user = m.group(1)
    return last_user is None or last_user.split(":")[0] in ("root", "0")


# Indicator of compromise published by CloudSEK (React2Keys report, Sigma rule): the actor's SSH public key.
IOC_SSH_KEY = "AAAAC3NzaC1lZDI1NTE5AAAAINiNfAw552VRo+E3mBu/MHaVsRDcN0BMGuVCjgIyHbb3"


def authorized_keys_report(text):
    """(ioc_found, [(type, comment)] for every key)."""
    keys = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        idx = next((i for i, p in enumerate(parts) if p.startswith(("ssh-", "ecdsa-", "sk-ssh", "sk-ecdsa"))), None)
        if idx is None:
            continue
        ktype = parts[idx]
        comment = " ".join(parts[idx + 2:]) if len(parts) > idx + 2 else "(no comment)"
        keys.append((ktype, comment))
    return (IOC_SSH_KEY in text, keys)


# ---------------------------------------------------------------- project scan

SKIP_DIRS = {"node_modules", ".git", ".next", "dist", "build", "out", ".vercel", ".turbo", "coverage", "__pycache__",
             ".venv", "venv", ".cache", ".pnpm-store"}
CODE_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro", ".json", ".yml", ".yaml",
            ".toml", ".py")
ENV_RX = re.compile(r"^(\.env(\..+)?|.+\.env|\.envrc|\.dev\.vars)$")
ENV_TEMPLATE = re.compile(r"\.(example|sample|template|dist|defaults?)$", re.I)


def load_ignore(root):
    p = os.path.join(root, ".r2kignore")
    try:
        with open(p, encoding="utf-8") as f:
            return [l.strip() for l in f if l.strip() and not l.startswith("#")]
    except OSError:
        return []


def ignored(rel, patterns):
    rel = rel.replace(os.sep, "/")
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(os.path.basename(rel), p) for p in patterns)


def _read(path, limit=2_000_000):
    try:
        if os.path.getsize(path) > limit:
            return None
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def finding(sev, cat, path, line, msg):
    return {"severity": sev, "category": cat, "file": path, "line": line, "message": msg}


def scan_tree(root):
    """Scan a project folder. Returns (findings, summary)."""
    root = os.path.abspath(root)
    ign = load_ignore(root)
    findings, versions, secrets = [], [], []
    declared = []  # (rel, pkg, spec)
    lock_dirs = set()
    static_export = False
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if ignored(rel, ign):
                continue
            if fn in LOCKFILES:
                text = _read(path, 60_000_000)
                if text is None:
                    continue
                lock_dirs.add(os.path.dirname(rel))
                for pkg, ver in lock_versions(fn, text):
                    fixed = check_version(pkg, ver)
                    versions.append({"file": rel, "package": pkg, "version": ver, "vulnerable": bool(fixed)})
                    if fixed:
                        findings.append(finding(
                            "high", "vulnerable-version", rel, 0,
                            f"{pkg}@{ver} is in the React2Shell range (CVE-2025-55182, CVSS 10). "
                            f"Upgrade to {fixed} or later on this line ({advisory_for(pkg)})."))
                    else:
                        rec = follow_up_patch(pkg, ver)
                        if rec:
                            findings.append(finding(
                                "medium", "outdated-patch", rel, 0,
                                f"{pkg}@{ver} is safe from React2Shell but below {rec}, the latest patch for its line: "
                                f"still open to the follow-up denial-of-service and source-exposure CVEs ({FOLLOW_UP_URL})."))
                continue
            if fn == "bun.lockb":
                findings.append(finding("info", "binary-lockfile", rel, 0,
                                        "bun.lockb is binary and not read: run `bun pm ls | grep next` or switch to the "
                                        "text bun.lock (`bun install --save-text-lockfile`)."))
                continue
            if fn == "package.json":
                text = _read(path)
                if text is None:
                    continue
                for pkg, spec in package_json_deps(text).items():
                    declared.append((rel, pkg, spec))
                continue
            if ENV_RX.match(fn) and not ENV_TEMPLATE.search(fn):
                text = _read(path)
                if text is None:
                    continue
                for name, line in public_secret_names(text):
                    findings.append(finding("high", "public-secret", rel, line,
                                            f"{name} is bundled into the browser: anyone can read it in your JavaScript. "
                                            f"Drop the public prefix and call the provider from the server."))
                for name, masked, kind, line in env_secrets(text):
                    if PUBLIC_PREFIX.match(name):
                        continue
                    secrets.append({"file": rel, "name": name, "kind": kind, "masked": masked, "line": line,
                                    "ai": is_ai(name, kind)})
                continue
            if is_dockerfile(fn):
                text = _read(path)
                if text and dockerfile_runs_as_root(text):
                    findings.append(finding("low", "runs-as-root", rel, 0,
                                            "the container runs as root: a shell from React2Shell can read every file "
                                            "and secret on it. Add a non-root USER in the final stage."))
                continue
            if fn.startswith("next.config."):
                text = _read(path) or ""
                if re.search(r"output\s*:\s*['\"]export['\"]", text):
                    static_export = True
            if fn.endswith(CODE_EXT + DOC_EXT) and not fn.endswith(".lock"):
                text = _read(path)
                if text is None:
                    continue
                for name, line in ([] if fn.lower().endswith(DOC_EXT) else public_secret_names(text)):
                    findings.append(finding("high", "public-secret", rel, line,
                                            f"{name} is read in code that ships to the browser. Move the call to a "
                                            f"server route and drop the public prefix."))
                for label, masked, line in literal_keys(text):
                    findings.append(finding("high", "hardcoded-key", rel, line,
                                            f"{label} ({masked}) is written in source code: it ends up in git and "
                                            f"in anything that reads your files. Move it to a server env var and rotate it."))
    # declared versions: only when no lockfile in the same folder pins the real version
    def has_lock(d):
        while True:
            if d in lock_dirs:
                return True
            if not d:
                return False
            d = os.path.dirname(d)

    for rel, pkg, spec in declared:
        d = os.path.dirname(rel)
        rb = range_base(spec)
        if not rb:
            continue
        op, base = rb
        fixed = check_version(pkg, base)
        if not fixed:
            rec = follow_up_patch(pkg, base) if op in ("", "=") else None
            if rec:
                findings.append(finding("medium", "outdated-patch", rel, 0,
                                        f"{pkg} is pinned to {base}: safe from React2Shell but below {rec}, the latest "
                                        f"patch for its line ({FOLLOW_UP_URL})."))
            continue
        if op in ("", "="):
            findings.append(finding("high", "vulnerable-version", rel, 0,
                                    f"{pkg} is pinned to {base}, in the React2Shell range (CVE-2025-55182). "
                                    f"Use {fixed} or later ({advisory_for(pkg)})."))
        elif not has_lock(d):
            findings.append(finding("medium", "unlocked-range", rel, 0,
                                    f"{pkg} \"{spec}\" starts inside the React2Shell range and there is no lockfile here: "
                                    f"check the version your deploy actually installs (npm ls {pkg}). Raise the floor to {fixed}."))
    vulnerable = any(v["vulnerable"] for v in versions) or any(
        f["category"] == "vulnerable-version" for f in findings)
    if secrets:
        sev = "high" if vulnerable else "info"
        n_ai = sum(1 for s in secrets if s["ai"])
        msg = (f"{len(secrets)} server secret(s) in env files ({n_ai} AI provider key(s)). "
               + ("This app ran a vulnerable version: treat every one as stolen and rotate it now."
                  if vulnerable else "If this app ever ran a React2Shell version in production, rotate them all."))
        findings.append(finding(sev, "rotate-list", secrets[0]["file"], 0, msg))
    summary = {"root": root, "versions": versions, "secrets": secrets, "static_export": static_export,
               "vulnerable": vulnerable}
    return findings, summary
