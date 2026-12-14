"""llm-spend-guard: shared checks (python3 stdlib only).

One question after a C$75,951 overnight Vertex AI bill (r/googlecloud, Dec 2026):
if this code ran all night, what in it would stop the spending?

  - an LLM call inside a loop that never ends (`while True:`, `for (;;)`, `setInterval`) with no stop
  - retries around LLM calls with no limit (max_retries=None, tenacity stop_never, p-retry forever)
  - LLM calls with no output cap (max_tokens / max_output_tokens / maxOutputTokens)
  - project level: no app-side budget gate, no rate limit on HTTP routes that call an LLM,
    AI keys behind public prefixes (NEXT_PUBLIC_, VITE_, EXPO_PUBLIC_)

This is pattern matching on source text (comments and string contents are masked first),
not a parser or a type checker. It sees one file at a time, plus one level of helper functions.
"""
import bisect
import fnmatch
import os
import re

PY_EXT = (".py",)
JS_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts")
DOC_EXT = (".md", ".mdx", ".txt", ".rst", ".adoc")
MARKER = "spend-guard: ignore"
IGNORE_FILE = ".spendguardignore"


def lang_of(path):
    p = path.lower()
    if p.endswith(PY_EXT):
        return "py"
    if p.endswith(JS_EXT):
        return "js"
    return None


# ---------------------------------------------------------------- text views

def views(text, lang):
    """Return (code, noc), both the same length as `text` with newlines kept.
    noc  = comments blanked.  code = comments AND string contents blanked (quotes kept)."""
    n = len(text)
    code, noc = list(text), list(text)

    def blank(lst, a, b):
        for k in range(a, min(b, n)):
            if lst[k] != "\n":
                lst[k] = " "

    i = 0
    while i < n:
        c = text[i]
        if lang == "py":
            if c == "#":
                j = text.find("\n", i)
                j = n if j < 0 else j
                blank(code, i, j)
                blank(noc, i, j)
                i = j
                continue
            if c in "'\"":
                q3 = text[i:i + 3]
                if q3 in ('"""', "'''"):
                    j = text.find(q3, i + 3)
                    j = n if j < 0 else j
                    blank(code, i + 3, j)
                    i = j + 3
                    continue
                j = i + 1
                while j < n and text[j] != c and text[j] != "\n":
                    j += 2 if text[j] == "\\" else 1
                blank(code, i + 1, j)
                i = j + 1
                continue
        else:
            if text.startswith("//", i):
                j = text.find("\n", i)
                j = n if j < 0 else j
                blank(code, i, j)
                blank(noc, i, j)
                i = j
                continue
            if text.startswith("/*", i):
                j = text.find("*/", i + 2)
                j = n if j < 0 else j + 2
                blank(code, i, j)
                blank(noc, i, j)
                i = j
                continue
            if c in "'\"`":
                j = i + 1
                while j < n and text[j] != c and (c == "`" or text[j] != "\n"):
                    j += 2 if text[j] == "\\" else 1
                blank(code, i + 1, j)
                i = j + 1
                continue
        i += 1
    return "".join(code), "".join(noc)


class Src:
    """A source file with its masked views and line lookup."""

    def __init__(self, text, lang):
        self.text, self.lang = text, lang
        self.code, self.noc = views(text, lang)
        self.starts = [0] + [m.end() for m in re.finditer(r"\n", text)]
        self.lines = text.split("\n")
        self.code_lines = self.code.split("\n")

    def line(self, pos):
        return bisect.bisect_right(self.starts, pos)

    def line_text(self, n):
        return self.lines[n - 1].strip() if 1 <= n <= len(self.lines) else ""

    def in_code(self, pos):
        """True if `pos` is real code (not inside a string or comment)."""
        return 0 <= pos < len(self.code) and self.code[pos] == self.text[pos] and not self.code[pos].isspace()


def match_close(code, i, open_c="(", close_c=")"):
    depth = 0
    for j in range(i, len(code)):
        ch = code[j]
        if ch == open_c:
            depth += 1
        elif ch == close_c:
            depth -= 1
            if depth == 0:
                return j
    return len(code)


# ---------------------------------------------------------------- providers and call sites

PROVIDER_EVIDENCE = {
    "openai": re.compile(r"\bopenai\b|\b(?:Async)?(?:Azure)?OpenAI\s*\("),
    "anthropic": re.compile(r"\banthropic\b|@anthropic-ai/sdk|\b(?:Async)?Anthropic(?:Vertex|Bedrock)?\s*\("),
    "gemini": re.compile(r"google\.genai|from\s+google\s+import\s+genai|google\.generativeai|\bvertexai\b|"
                         r"@google/genai|@google/generative-ai|@google-cloud/vertexai"),
    "vercel-ai": re.compile(r"""from\s+['"]ai['"]|require\(\s*['"]ai['"]\s*\)|@ai-sdk/"""),
    "litellm": re.compile(r"\blitellm\b"),
    "langchain": re.compile(r"langchain"),
}
LOCAL_OPENAI = re.compile(r"""(?:base_url|baseURL)\s*[=:]\s*['"][^'"]*(?:11434|ollama)""", re.I)

OPENAI_CAP = ("max_tokens", "max_completion_tokens", "max_output_tokens")
GEMINI_CAP = ("max_output_tokens", "maxOutputTokens")
VERCEL_CAP = ("maxTokens", "maxOutputTokens")
LANGCHAIN_CAP = ("max_tokens", "maxTokens", "max_completion_tokens", "maxCompletionTokens")

# (provider, kind, regex on the code view, cap keys or None, needs provider evidence in the file)
CALL_PATTERNS = [
    ("openai", "call", re.compile(r"\.chat\.completions\.(?:create|parse|stream)\s*\("), OPENAI_CAP, False),
    ("openai", "call", re.compile(r"\.responses\.(?:create|parse|stream)\s*\("), OPENAI_CAP, True),
    ("anthropic", "call", re.compile(r"\.messages\.(?:create|stream)\s*\("), None, True),
    ("gemini", "call", re.compile(r"\b(?:generate_content(?:_async|_stream)?|generateContent(?:Stream)?)\s*\("),
     GEMINI_CAP, False),
    ("vercel-ai", "call", re.compile(r"\b(?:generateText|streamText|generateObject|streamObject)\s*\("), VERCEL_CAP, True),
    ("litellm", "call", re.compile(r"\blitellm\.a?completion\s*\("), OPENAI_CAP, False),
    ("litellm", "call", re.compile(r"(?<![\w.])a?completion\s*\("), OPENAI_CAP, True),
    ("langchain", "ctor", re.compile(r"\b(?:Azure)?ChatOpenAI\s*\("), LANGCHAIN_CAP, False),
    ("langchain", "call", re.compile(r"\.a?(?:invoke|batch|stream)\s*\("), None, True),
]
CAP_HINT = {"openai": "max_completion_tokens (Chat Completions) or max_output_tokens (Responses)",
            "gemini": "max_output_tokens / maxOutputTokens in the generation config",
            "vercel-ai": "maxOutputTokens (AI SDK 5) or maxTokens (AI SDK 4)",
            "litellm": "max_tokens", "langchain": "max_tokens / maxTokens on the chat model"}
DEF_BEFORE = re.compile(r"(?:\bdef|\bfunction\*?|\bclass)\s*$")


AI_HOSTS = {"api.openai.com": "openai", "api.anthropic.com": "anthropic",
            "generativelanguage.googleapis.com": "gemini", "aiplatform.googleapis.com": "gemini",
            "api.groq.com": "openai", "openrouter.ai/api": "openai", "api.mistral.ai": "openai"}
HTTP_CALL = re.compile(r"(?<![\w.])(?:fetch|axios(?:\.post)?|(?:requests|httpx|session|client|http)\.post|ky\.post|"
                       r"\$fetch|ofetch)\s*\(")
HTTP_CAP = ("max_tokens", "max_completion_tokens", "max_output_tokens", "maxOutputTokens")


def http_sites(src, seen):
    """Raw HTTP calls to an AI provider in this file: fetch("https://api.openai.com/...") or a URL constant."""
    host_rx = "|".join(re.escape(h) for h in AI_HOSTS)
    if not re.search(host_rx, src.text):
        return []
    url_vars = {}
    for m in re.finditer(r"([A-Za-z_]\w*)\s*[=:]\s*f?['\"`]([^'\"`\n]*(?:" + host_rx + r")[^'\"`\n]*)", src.noc):
        url_vars[m.group(1)] = m.group(2)
    out = []
    for m in HTTP_CALL.finditer(src.code):
        paren = m.end() - 1
        if paren in seen:
            continue
        end = match_close(src.code, paren)
        args_noc = src.noc[paren + 1:end]
        url = next((u for u in re.findall(r"['\"`]([^'\"`]*)['\"`]", args_noc) if re.search(host_rx, u)), None)
        if url is None:
            first = re.match(r"\s*([A-Za-z_][\w.]*)", src.code[paren + 1:end])
            name = first.group(1).split(".")[-1] if first else None
            url = url_vars.get(name) if name else None
        if not url:
            continue
        prov = next(p for h, p in AI_HOSTS.items() if h in url)
        seen.add(paren)
        site = {"provider": prov, "kind": "call", "pos": m.start(), "paren": paren, "end": end,
                "line": src.line(m.start()), "keys": None if prov == "anthropic" else HTTP_CAP,
                "name": src.code[m.start():paren].strip(), "http": url.split("//")[-1].split("?")[0][:70]}
        out.append(site)
    return out


def providers_in(src):
    found = {p for p, rx in PROVIDER_EVIDENCE.items() if rx.search(src.noc)}
    if "openai" in found and LOCAL_OPENAI.search(src.noc):
        found.discard("openai")  # an OpenAI client pointed at a local Ollama server: free
    return found


def _key_hits(src, a, b, keys):
    """Positions of real cap keys between a and b (`max_tokens=None` does not count)."""
    rx = re.compile(r"\b(" + "|".join(keys) + r")\b")
    for m in rx.finditer(src.noc, a, b):
        p = m.start()
        quoted_key = p > 0 and src.text[p - 1] in "'\"" and re.match(r"""['"]\s*:""", src.text[m.end():m.end() + 4] or "")
        if not (src.in_code(p) or quoted_key):
            continue
        after = src.noc[m.end():m.end() + 40]
        if re.match(r"""['"]?\s*[=:]\s*(None|null|undefined)\b""", after):
            continue
        return True
    return False


def call_sites(src, provs=None):
    provs = providers_in(src) if provs is None else provs
    sites, seen = [], set()
    for prov, kind, rx, keys, needs in CALL_PATTERNS:
        if prov == "openai" and "openai" not in provs and LOCAL_OPENAI.search(src.noc):
            continue
        if needs and prov not in provs:
            continue
        for m in rx.finditer(src.code):
            paren = m.end() - 1
            if paren in seen:
                continue
            ls = src.starts[src.line(m.start()) - 1]
            if DEF_BEFORE.search(src.code[max(ls, m.start() - 40):m.start()]):
                continue
            seen.add(paren)
            end = match_close(src.code, paren)
            sites.append({"provider": prov, "kind": kind, "pos": m.start(), "paren": paren, "end": end,
                          "line": src.line(m.start()), "keys": keys,
                          "name": src.code[m.start():paren].strip().lstrip(".")})
    sites += http_sites(src, seen)
    sites.sort(key=lambda s: s["pos"])
    for s in sites:
        s["capped"] = cap_state(src, s)
    return sites


def cap_state(src, site):
    """True (capped), False (no cap), None (can't see: spread / passed in), 'n/a' (SDK requires one)."""
    keys = site["keys"]
    if keys is None:
        return "n/a"
    a, b = site["paren"] + 1, site["end"]
    if _key_hits(src, a, b, keys):
        return True
    if site.get("http"):
        # the JSON body is visible only when it is written inline; a body variable is "unknown"
        inline = re.search(r"\b(?:body\s*:\s*JSON\.stringify\(\s*\{|json\s*=\s*\{|data\s*:\s*\{)", src.code[a:b])
        return False if inline else None
        return None
    if site["provider"] == "gemini":
        # the generation config is often built elsewhere in the file (a GenerateContentConfig / generationConfig)
        return True if _key_hits(src, 0, len(src.noc), keys) else False
    args = src.code[a:b].strip()
    if "**" in args or "..." in args or re.fullmatch(r"[\w.]+", args or "-"):
        return None
    return False


# ---------------------------------------------------------------- loops

STOP_WORDS = re.compile(r"\b(break|return|raise|throw)\b|\b(?:sys\.exit|process\.exit|os\._exit|exit|quit|clearInterval|"
                        r"clearTimeout)\s*\(")
COND_LINE = re.compile(r"^\s*(?:if|elif|while|else\s+if|\}\s*else\s+if)\b(.*)$|\?\s*[^:]+:", re.M)
CAP_WORDS = re.compile(r"\b(?:max_tokens|max_completion_tokens|max_output_tokens|maxTokens|maxOutputTokens|"
                       r"maxCompletionTokens|max_retries|maxRetries)\b")
_WORDS = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])")


def name_words(name):
    return [w.lower() for w in _WORDS.findall(name)]


def is_gate_name(name):
    """A function / identifier that looks like an app-side budget gate: check_budget, spendCap.reserve,
    enforceDailyLimit, quota.consume, assert_under_cost_limit."""
    w = set(name_words(name))
    if w & {"budget", "budgets", "spend", "spending", "quota", "quotas", "reserve"}:
        return True
    return bool(w & {"limit", "limits", "cap"}) and bool(w & {"cost", "daily", "monthly", "usage", "dollar", "usd", "token",
                                                            "tokens"})


def is_stop_name(name):
    w = set(name_words(name))
    if is_gate_name(name):
        return True
    return bool(w & {"limit", "limits", "max", "deadline", "remaining", "budget", "quota", "timeout", "attempts",
                     "attempt", "iterations", "calls"})


CALL_NAMES = re.compile(r"([A-Za-z_][\w.]*)\s*\(")
IDENTS = re.compile(r"[A-Za-z_][\w.]*")


def gate_calls(code):
    return [m for m in CALL_NAMES.finditer(code) if is_gate_name(m.group(1).split(".")[-1]) or
            is_gate_name(m.group(1))] + list(re.finditer(r"\bBudgetExceeded\b", code))


def has_stop(body_code, interval=False, scoped=None, loop_scoped=None):
    """scoped: the body with nested function bodies blanked (their return / raise does not leave the loop).
    loop_scoped: also nested loops and switch blocks blanked (their `break` does not leave the loop)."""
    body = CAP_WORDS.sub(" ", body_code)
    scoped = body if scoped is None else CAP_WORDS.sub(" ", scoped)
    loop_scoped = scoped if loop_scoped is None else loop_scoped
    if interval:
        if re.search(r"\b(?:clearInterval|clearTimeout|process\.exit)\s*\(|\bthrow\b", body):
            return True
    elif STOP_WORDS.search(re.sub(r"\bbreak\b", "     ", scoped)) or re.search(r"\bbreak\b", loop_scoped):
        return True
    if gate_calls(body):
        return True
    for m in COND_LINE.finditer(body):
        cond = m.group(0)
        if any(is_stop_name(t) for t in IDENTS.findall(cond)):
            return True
    return False


_PY_HEAD = re.compile(r"^([ \t]*)(?:async[ \t]+)?(while|for)\b", re.M)


def _blank(text, off, ranges):
    """`text` (which starts at position `off`) with the given absolute ranges blanked, newlines kept."""
    chars = list(text)
    for a, b in ranges:
        for k in range(max(a - off, 0), min(b - off, len(chars))):
            if chars[k] != "\n":
                chars[k] = " "
    return "".join(chars)


def inner_scopes(src, a, b, lps):
    """(function ranges, loop / switch ranges) strictly inside a..b."""
    code = src.code
    fns = []
    if src.lang == "py":
        for m in re.finditer(r"^([ \t]*)(?:async[ \t]+)?def[ \t]+\w+\s*\(", code[a:b], re.M):
            li = src.line(a + m.start()) - 1
            fns.append((a + m.start(), _py_block(src, li, len(m.group(1)))[1]))
    else:
        for m in re.finditer(r"=>\s*\{|\bfunction\b\s*\*?\s*\w*\s*\(", code[a:b]):
            j = a + m.end() - 1
            if code[j] == "(":
                t = re.match(r"\s*(?::[^={\n]+)?\{", code[match_close(code, j) + 1:])
                if not t:
                    continue
                j = match_close(code, j) + 1 + t.end() - 1
            fns.append((a + m.start(), match_close(code, j, "{", "}")))
    loops_in = [(l["start"], l["end"]) for l in lps if a <= l["start"] and l["end"] <= b and (l["start"], l["end"]) != (a, b)]
    if src.lang != "py":
        for m in re.finditer(r"\bswitch\s*\(", code[a:b]):
            t = re.match(r"\s*\{", code[match_close(code, a + m.end() - 1) + 1:])
            if t:
                b0 = match_close(code, a + m.end() - 1) + 1 + t.end() - 1
                loops_in.append((b0, match_close(code, b0, "{", "}")))
    return fns, loops_in


def _py_block(src, line_idx, indent, inline_from=None):
    """(start, end) positions of an indented block after line `line_idx` (0-based)."""
    lines = src.code_lines
    start = src.starts[line_idx + 1] if line_idx + 1 < len(src.starts) else len(src.code)
    end = len(src.code)
    for k in range(line_idx + 1, len(lines)):
        ln = lines[k]
        if not ln.strip():
            continue
        ind = len(ln) - len(ln.lstrip(" \t"))
        if ind <= indent:
            end = src.starts[k]
            break
    return start, end


def _py_colon(line, frm):
    depth = 0
    for k in range(frm, len(line)):
        ch = line[k]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == ":" and depth == 0:
            return k
    return -1


def loops(src):
    """[{kind, line, start, end, unbounded, interval, header}] where start..end is the loop body."""
    out = []
    if src.lang == "py":
        for m in _PY_HEAD.finditer(src.code):
            li = src.line(m.start()) - 1
            line = src.code[src.starts[li]:(src.starts[li + 1] - 1) if li + 1 < len(src.starts) else len(src.code)]
            colon = _py_colon(line, m.end() - src.starts[li])
            if colon < 0:
                continue
            head = line[m.end() - src.starts[li]:colon].strip()
            kw = m.group(2)
            if kw == "while":
                while head.startswith("(") and head.endswith(")"):
                    head = head[1:-1].strip()
                unb = head in ("True", "1", "not False")
            else:
                unb = bool(re.search(r"(?:itertools\.)?\bcount\s*\(|\bcycle\s*\(|\brepeat\s*\(\s*[\w.]+\s*\)", head))
            rest = line[colon + 1:]
            if rest.strip():
                start, end = src.starts[li] + colon + 1, src.starts[li] + len(line)
            else:
                start, end = _py_block(src, li, len(m.group(1)))
            out.append({"kind": kw, "line": li + 1, "start": start, "end": end, "unbounded": unb, "interval": False,
                        "header": src.line_text(li + 1)})
        return out
    code = src.code
    do_tails = set()
    for m in re.finditer(r"\bdo\s*\{", code):
        b0 = m.end() - 1
        b1 = match_close(code, b0, "{", "}")
        t = re.match(r"\s*while\s*\(", code[b1 + 1:])
        if not t:
            continue
        p0 = b1 + 1 + t.end() - 1
        p1 = match_close(code, p0)
        tail = code[b1 + 1:]
        do_tails.add(b1 + 1 + len(tail) - len(tail.lstrip()))
        cond = code[p0 + 1:p1].strip()
        out.append({"kind": "do", "line": src.line(m.start()), "start": b0, "end": b1,
                    "unbounded": cond in ("true", "1", "!0", "!false"), "interval": False,
                    "header": src.line_text(src.line(m.start()))})
    for m in re.finditer(r"\b(while|for)\s*(?:await\s*)?\(", code):
        if m.start() in do_tails:
            continue
        p0 = m.end() - 1
        p1 = match_close(code, p0)
        inner = code[p0 + 1:p1]
        if m.group(1) == "while":
            unb = inner.strip() in ("true", "1", "!0", "!false")
        else:
            parts = _split_top(inner, ";")
            unb = len(parts) == 3 and not parts[1].strip()
        rest = code[p1 + 1:]
        t = re.match(r"\s*\{", rest)
        if t:
            b0 = p1 + 1 + t.end() - 1
            b1 = match_close(code, b0, "{", "}")
        else:
            lead = len(rest) - len(rest.lstrip())
            b0 = p1 + 1 + lead
            nl = re.search(r"[;\n]", rest[lead:])
            b1 = b0 + (nl.end() if nl else len(rest) - lead)
        out.append({"kind": m.group(1), "line": src.line(m.start()), "start": b0, "end": b1, "unbounded": unb,
                    "interval": False, "header": src.line_text(src.line(m.start()))})
    for m in re.finditer(r"\bsetInterval\s*\(", code):
        p0 = m.end() - 1
        out.append({"kind": "setInterval", "line": src.line(m.start()), "start": p0, "end": match_close(code, p0),
                    "unbounded": True, "interval": True, "header": src.line_text(src.line(m.start()))})
    for m in re.finditer(r"\.(?:map|forEach|flatMap)\s*\(", code):
        p0 = m.end() - 1
        out.append({"kind": "map", "line": src.line(m.start()), "start": p0, "end": match_close(code, p0),
                    "unbounded": False, "interval": False, "header": src.line_text(src.line(m.start()))})
    return out


def _split_top(s, sep):
    parts, depth, cur = [], 0, ""
    for ch in s:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == sep and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return parts


# ---------------------------------------------------------------- helper functions that call an LLM

def functions(src):
    """[(name, body_start, body_end)] for top-level and nested function definitions."""
    out = []
    code = src.code
    if src.lang == "py":
        for m in re.finditer(r"^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w+)\s*\(", code, re.M):
            li = src.line(m.start()) - 1
            s, e = _py_block(src, li, len(m.group(1)))
            out.append((m.group(2), m.start(), e))
        return out
    pats = [re.compile(r"\bfunction\s*\*?\s*(\w+)\s*\("),
            re.compile(r"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?(?:function\b[^(]*)?\("),
            re.compile(r"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?\w+\s*=>"),
            re.compile(r"^[ \t]*(?:public\s+|private\s+|protected\s+|static\s+)*(?:async\s+)?(\w+)\s*\([^()\n]*\)\s*(?::[^{\n]+)?\{",
                       re.M)]
    kw = {"if", "for", "while", "switch", "catch", "function", "return", "with"}
    for rx in pats:
        for m in rx.finditer(code):
            name = m.group(1)
            if name in kw:
                continue
            j = m.end()
            if code[j - 1] == "{":
                out.append((name, m.start(), match_close(code, j - 1, "{", "}")))
                continue
            if code[j - 1] == "(":
                j = match_close(code, j - 1) + 1
            t = re.match(r"\s*(?::[^={\n]+)?(?:=>)?\s*\{", code[j:])
            if t:
                b0 = j + t.end() - 1
                out.append((name, m.start(), match_close(code, b0, "{", "}")))
            else:
                nl = code.find("\n", j)
                out.append((name, m.start(), len(code) if nl < 0 else nl))
    return out


def llm_functions(src, sites):
    funcs = functions(src)
    names = set()
    calls = sorted(s["pos"] for s in sites if s["kind"] == "call")

    def has_call(a, b):
        k = bisect.bisect_left(calls, a)
        return k < len(calls) and calls[k] < b

    # every `name(` in the code once (not definitions), then the names each function calls
    used = [(m.start(), m.group(1)) for m in re.finditer(r"(?<!def )(?<!function )\b(\w+)\s*\(", src.code)]
    used_pos = [p for p, _ in used]
    called = {}
    for name, a, b in funcs:
        called.setdefault((name, a, b), {n for _, n in used[bisect.bisect_left(used_pos, a):bisect.bisect_left(used_pos, b)]})

    for _ in range(3):
        before = len(names)
        for name, a, b in funcs:
            if name in names:
                continue
            if has_call(a, b) or (called[(name, a, b)] & names) - {name}:
                names.add(name)
        if len(names) == before:
            break
    return names, funcs


# ---------------------------------------------------------------- retries

RETRY_NUM = re.compile(r"\b(max_retries|maxRetries|retries|num_retries|numRetries)\s*[=:]\s*"
                       r"""(None|-1|Infinity|Number\.(?:POSITIVE_INFINITY|MAX_SAFE_INTEGER|MAX_VALUE)|math\.inf|"""
                       r"""sys\.maxsize|float\(\s*['"](?:inf|infinity)['"]\s*\)|\d[\d_]*(?:\s*\*\*\s*\d+|[eE]\d+)?\b)""",
                       re.I)
RETRY_LIMIT = 50


def _retry_count(v):
    """The number in `1_000`, `1e9` or `10**9` (no eval: `9**99999999` must not hang the hook)."""
    v = v.replace("_", "").replace(" ", "")
    if "**" in v:
        a, b = (int(x) for x in v.split("**"))
        return a ** b if b <= 6 or a <= 1 else float("inf")
    return float(v)


def retry_findings(src):
    """[(line, what)] unbounded retry settings."""
    out = []
    noc, code = src.noc, src.code
    for m in RETRY_NUM.finditer(noc):
        if not src.in_code(m.start()):
            continue
        v = m.group(2)
        if v[0].isdigit():
            if _retry_count(v) < RETRY_LIMIT:
                continue
        if v == "None" and m.group(1).lower() not in ("max_retries", "maxretries"):
            continue  # e.g. litellm num_retries=None means "use the default"
        out.append((src.line(m.start()), f"`{m.group(0).strip()}`"))
    for m in re.finditer(r"\bforever\s*:\s*true\b", code):
        out.append((src.line(m.start()), "`forever: true`"))
    for m in re.finditer(r"\bstop\s*=\s*(?:tenacity\.)?stop_never\b", code):
        out.append((src.line(m.start()), "tenacity `stop=stop_never`"))
    if re.search(r"\btenacity\b", noc):
        for m in re.finditer(r"^[ \t]*@(?:tenacity\.)?retry\b[ \t]*(\()?", code, re.M):
            if m.group(1):
                args = code[m.end() - 1:match_close(code, m.end() - 1)]
                if re.search(r"\bstop\s*=", args):
                    continue
            out.append((src.line(m.start()), "tenacity `@retry` with no `stop=` (tenacity retries forever by default)"))
        for m in re.finditer(r"\b(?:tenacity\.)?(?:Async)?Retrying\s*\(", code):
            args = code[m.end() - 1:match_close(code, m.end() - 1)]
            if not re.search(r"\bstop\s*=", args):
                out.append((src.line(m.start()), "tenacity `Retrying(...)` with no `stop=`"))
    for m in re.finditer(r"@?\bbackoff\.on_(?:exception|predicate)\s*\(", code):
        args = code[m.end() - 1:match_close(code, m.end() - 1)]
        if not re.search(r"\bmax_(?:tries|time)\s*=", args):
            out.append((src.line(m.start()), "`backoff.on_exception` with no max_tries / max_time"))
    for m in re.finditer(r"\bretry\s*=\s*True\b", code):
        # look for a limit in the surrounding call
        k, depth = m.start(), 0
        while k > 0:
            k -= 1
            if code[k] == ")":
                depth += 1
            elif code[k] == "(":
                if depth == 0:
                    break
                depth -= 1
        args = code[k:match_close(code, k)] if code[k] == "(" else code[m.start():m.end() + 200]
        if not re.search(r"\b(stop|max_\w+|tries|attempts?|retries)\b", args):
            out.append((src.line(m.start()), "`retry=True` with no limit"))
    return sorted(set(out))


# ---------------------------------------------------------------- per-file analysis

TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|__mocks__|spec)/|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$|"
                       r"\.(test|spec)\.[cm]?[jt]sx?$")


def is_test_path(path):
    return bool(path) and bool(TEST_PATH.search(path.replace(os.sep, "/")))


def analyze(text, lang, path=None):
    """All checks for one source file. Returns (sites, findings).
    finding = dict(severity, category, line, lines, key, message).
    In test files (tests/, test_*.py, *.test.ts ...) the output-cap check is skipped: clients there are usually mocks."""
    src = Src(text, lang)
    provs = providers_in(src)
    sites = call_sites(src, provs)
    findings = []
    if not sites and not provs:
        return sites, findings
    llm_names, funcs = llm_functions(src, sites)
    lps = loops(src)
    gates = sorted(m.start() for m in gate_calls(src.code))
    call_sites_ = [s for s in sites if s["kind"] == "call"]
    # one sweep instead of sites x loops (a minified bundle has thousands of both)
    events = sorted([(l["start"], 1) for l in lps] + [(l["end"], -1) for l in lps])
    depth, k = 0, 0
    for s in sorted(sites, key=lambda x: x["pos"]):
        while k < len(events) and events[k][0] <= s["pos"]:
            depth += events[k][1]
            k += 1
        s["in_loop"] = depth > 0
        g = bisect.bisect_left(gates, s["pos"])
        s["gated"] = g > 0 and src.line(s["pos"]) - src.line(gates[g - 1]) <= 40
    helper_rx = re.compile(r"(?<![\w.])(?:await\s+)?(?:self\.|this\.)?(" + "|".join(map(re.escape, sorted(llm_names))) +
                           r")\s*\(") if llm_names else None
    for lp in lps:
        if not lp["unbounded"]:
            continue
        body = src.code[lp["start"]:lp["end"]]
        inside = [s for s in call_sites_ if lp["start"] <= s["pos"] < lp["end"]]
        via = None
        if not inside and helper_rx:
            for hm in helper_rx.finditer(body):
                at = lp["start"] + hm.start()
                ls = max(src.starts[src.line(at) - 1], at - 60)
                if DEF_BEFORE.search(src.code[ls:at]) or re.search(r"\b(?:def|function)\s+$", src.code[ls:at]):
                    continue
                via = (hm.group(1), src.line(lp["start"] + hm.start()))
                break
        if not inside and not via:
            continue
        scoped = loop_scoped = None
        if not lp["interval"]:
            fns, inner = inner_scopes(src, lp["start"], lp["end"], lps)
            scoped = _blank(body, lp["start"], fns)
            loop_scoped = _blank(scoped, lp["start"], inner)
        if has_stop(body, interval=lp["interval"], scoped=scoped, loop_scoped=loop_scoped):
            continue
        if inside:
            call_line, what = inside[0]["line"], f"an LLM call ({inside[0]['provider']}, line {inside[0]['line']})"
        else:
            call_line, what = via[1], f"`{via[0]}()` (line {via[1]}), which calls an LLM"
        findings.append({
            "severity": "high", "category": "unbounded-loop", "line": lp["line"], "lines": [lp["line"], call_line],
            "key": ("loop", lp["header"], src.line_text(call_line)),
            "message": f"`{lp['header']}` (line {lp['line']}) runs {what} with no visible way to stop: no break, no "
                       f"counter, no budget check. Left running overnight, it spends until something outside your code "
                       f"stops it. Add a hard stop inside the loop: a max-iterations counter, a deadline, or a budget "
                       f"check that raises before the call."})
    for line, what in retry_findings(src):
        findings.append({
            "severity": "high", "category": "unbounded-retries", "line": line, "lines": [line],
            "key": ("retry", src.line_text(line)),
            "message": f"{what} (line {line}) retries LLM calls without a real limit: a bad prompt, a timeout or a "
                       f"provider outage becomes a stream of paid requests. Use a small number (e.g. max_retries=3, "
                       f"tenacity stop=stop_after_attempt(5), p-retry retries: 3)."})
    for s in [] if is_test_path(path) else sites:
        if s["capped"] is False:
            findings.append({
                "severity": "medium", "category": "no-output-cap", "line": s["line"], "lines": [s["line"]],
                "key": ("cap", s["provider"], src.line_text(s["line"])),
                "message": f"`{s['name']}(...)`{' to ' + s['http'] if s.get('http') else ''} (line {s['line']}, "
                           f"{s['provider']}) has no output cap. Output tokens are "
                           f"usually the expensive ones, and nothing limits how many one call can bill. Set "
                           f"{CAP_HINT.get(s['provider'], 'max_tokens')}, and a request timeout."})
    return sites, findings


def marked(lines, n):
    """True if line n (1-based) or the line above carries the ignore marker."""
    return any(1 <= k <= len(lines) and MARKER in lines[k - 1] for k in (n, n - 1))


# ---------------------------------------------------------------- project scan

SKIP_DIRS = {"node_modules", ".git", "venv", ".venv", "env", "dist", "build", ".next", "out", ".turbo", ".vercel",
             "__pycache__", ".cache", "coverage", ".pnpm-store", "site-packages", ".mypy_cache", ".pytest_cache"}
ENV_RX = re.compile(r"^(\.env(\..+)?|.+\.env|\.envrc|\.dev\.vars)$")
ENV_TEMPLATE = re.compile(r"\.(example|sample|template|dist|defaults?)$", re.I)
PUBLIC_PREFIXES = ("NEXT_PUBLIC_", "VITE_", "EXPO_PUBLIC_")
AI_TOKENS = {"OPENAI", "ANTHROPIC", "CLAUDE", "GEMINI", "GROQ", "MISTRAL", "XAI", "DEEPSEEK", "OPENROUTER", "COHERE",
             "PERPLEXITY", "TOGETHER", "FIREWORKS", "REPLICATE", "HUGGINGFACE", "VERTEX"}
PUBLIC_NAME = re.compile(r"\b((?:NEXT_PUBLIC|VITE|EXPO_PUBLIC)_[A-Z0-9_]+)\b")
RATE_LIMIT_RX = re.compile(r"express-rate-limit|@upstash/ratelimit|slowapi|flask[_-]limiter|django[_-]ratelimit|"
                           r"rate-limiter-flexible|ratelimit|rate_limit|rateLimit|limiter|throttle", re.I)
RATE_LIMIT_NOT = re.compile(r"\b\w*RateLimit(?:Error|Exception)\b|\bRATE_LIMIT_ERROR\b|\brate_limit_error\b")
ROUTE_PATH = re.compile(r"(^|/)(app/.*route\.[cm]?[jt]sx?$|pages/api/|api/)")
ROUTE_CODE = re.compile(r"@(?:app|router|bp|blueprint|api)\.(?:get|post|put|patch|route|api_route|websocket)\s*\(|"
                        r"\b(?:app|router|server)\.(?:get|post|put|patch|all)\s*\(\s*['\"]|"
                        r"\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH)\b|\bexport\s+const\s+(?:GET|POST|PUT|PATCH)\b")
IMPORT_RX = re.compile(r"""from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\)|^\s*from\s+([\w.]+)\s+import|"""
                       r"""^\s*import\s+([\w.]+)""", re.M)


def public_ai_key_names(text):
    """[(name, line)] public-prefixed variable names that hold an AI provider key."""
    out, seen = [], set()
    for m in PUBLIC_NAME.finditer(text):
        name = m.group(1)
        parts = set(name.split("_"))
        if not (parts & {"KEY", "TOKEN", "SECRET"} or name.endswith(("APIKEY", "API_KEY"))):
            continue
        hit = parts & AI_TOKENS or "GOOGLE_API" in name or "GOOGLE_AI" in name or "GOOGLE_GENERATIVE" in name \
            or parts & {"HF"}
        if not hit or parts & {"MAPS", "FIREBASE", "PLACES", "RECAPTCHA"}:
            continue
        if name in seen:
            continue
        seen.add(name)
        out.append((name, text.count("\n", 0, m.start()) + 1))
    return out


def load_ignore(root):
    try:
        with open(os.path.join(root, IGNORE_FILE), encoding="utf-8") as f:
            return [l.strip() for l in f if l.strip() and not l.startswith("#")]
    except OSError:
        return []


def ignored(rel, patterns):
    rel = rel.replace(os.sep, "/")
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(os.path.basename(rel), p) for p in patterns)


def _read(path, limit=2_000_000):
    try:
        # regular files only: a link to /dev/zero reports size 0 and never ends, a FIFO blocks on open
        if not os.path.isfile(path) or os.path.getsize(path) > limit:
            return None
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(limit + 1)
    except OSError:
        return None


def finding(sev, cat, path, line, msg):
    return {"severity": sev, "category": cat, "file": path, "line": line, "message": msg}


def scan_tree(root):
    """Scan a project folder. Returns (findings, summary)."""
    root = os.path.abspath(root)
    ign = load_ignore(root)
    findings, all_sites = [], []
    files = {}  # rel -> (src, sites, imports)
    rate_evidence = False
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in sorted(filenames):
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if ignored(rel, ign):
                continue
            if fn in ("package.json", "requirements.txt", "pyproject.toml", "Pipfile"):
                text = _read(path) or ""
                if RATE_LIMIT_RX.search(text):
                    rate_evidence = True
                continue
            if ENV_RX.match(fn):
                if ENV_TEMPLATE.search(fn):
                    continue
                text = _read(path) or ""
                for name, line in public_ai_key_names(re.sub(r"(?m)^\s*#.*$", "", text)):
                    findings.append(finding("high", "public-llm-key", rel, line,
                                            f"{name} has a public prefix, so the build puts the key in JavaScript that "
                                            f"every visitor downloads: anyone can spend on your account. Rename it "
                                            f"without the prefix, call the provider from a server route, rotate the key."))
                continue
            lang = lang_of(fn)
            if not lang:
                continue
            text = _read(path)
            if text is None:
                continue
            sites, fnd = analyze(text, lang, rel)
            src = Src(text, lang)
            for name, line in public_ai_key_names(src.code if lang == "py" else src.noc):
                findings.append(finding("high", "public-llm-key", rel, line,
                                        f"{name} is read in code: with a public prefix its value ships to the browser, "
                                        f"so anyone can spend on your key. Call the provider from the server instead."))
            if RATE_LIMIT_RX.search(RATE_LIMIT_NOT.sub(" ", src.noc)):
                rate_evidence = True
            for f in fnd:
                findings.append(finding(f["severity"], f["category"], rel, f["line"], f["message"]))
            imports = [next(g for g in m.groups() if g) for m in IMPORT_RX.finditer(src.noc)]
            files[rel] = (src, sites, imports)
            for s in sites:
                all_sites.append({"file": rel, "line": s["line"], "provider": s["provider"], "call": s["name"],
                                  "output_cap": {True: "yes", False: "no", None: "unknown", "n/a": "required"}[s["capped"]],
                                  "in_loop": s.get("in_loop", False), "budget_gate": s.get("gated", False)})
    llm_files = {rel for rel, (_, sites, _) in files.items() if any(s["kind"] == "call" for s in sites)}
    llm_stems = {re.sub(r"\.[^.]+$", "", os.path.basename(r)) for r in llm_files}
    gated = any(gate_calls(files[r][0].code) for r in llm_files)
    if all_sites and not gated:
        findings.append(finding("high", "no-app-budget", sorted(llm_files)[0] if llm_files else all_sites[0]["file"], 0,
                                f"no app-side budget: nothing in your code stops calls when money runs out "
                                f"({len(all_sites)} LLM call site(s), none behind a budget or spend check). Provider "
                                f"alerts arrive hours late; add a counter that refuses calls past a daily/monthly limit "
                                f"(recipes/spend_cap.py or recipes/spendCap.ts)."))
    if not rate_evidence:
        for rel, (src, sites, imports) in sorted(files.items()):
            if not (ROUTE_PATH.search(rel) or ROUTE_CODE.search(src.code)):
                continue
            calls_llm = rel in llm_files or any(re.sub(r"\.[^.]+$", "", i.replace(".", "/").split("/")[-1])
                                                in llm_stems for i in imports if i.startswith((".", "@/", "~/")) or
                                                "/" not in i)
            if calls_llm:
                findings.append(finding("medium", "no-rate-limit", rel, 0,
                                        "this HTTP route calls an LLM and the project has no rate limiter: one user (or "
                                        "one script) can call it as fast as they like, and you pay per call. Add a "
                                        "per-user limit (@upstash/ratelimit, express-rate-limit, slowapi, flask-limiter)."))
    summary = {"root": root, "call_sites": all_sites, "budget_gate": gated, "rate_limit": rate_evidence}
    return findings, summary
