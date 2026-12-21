"""realtime-leak-guard: shared checks (python3 stdlib only).

One question after the Gemini chat-titles leak (Paul Koeck, Dec 2026): a signed-out browser subscribed to
Gemini's live-update feed without the user-ID filter and received other people's chat titles. The user ID in
the subscription was a FILTER, not an access check. So, for every live update your app sends:

    who RECEIVES this event, and who decided that? The server, or the browser that asked?

Checks (pattern matching on source text with comments masked; not a parser):
  high    public-user-channel    Supabase Realtime channel with a per-user / per-chat topic and no `private: true`
  high    client-chosen-room     socket.io / Flask-SocketIO / python-socketio joins a room the client named
                                 (event payload, handshake query) with no visible access check
  high    public-pusher-channel  Pusher channel with a per-user name that is not private- / presence-
  high    open-realtime-policy   RLS policy on realtime.messages with `using (true)` / `with check (true)`
  high    open-rules             Firebase rules: `allow read: if true`, `".read": true`
  medium  filter-not-access      Supabase postgres_changes with a `filter` on user / owner: the filter is not
                                 security; RLS on the table decides who receives the rows
  medium  broadcast-to-all       io.emit / wss.clients.forEach(send) with user data: every connected client gets it
  medium  content-in-topic       a title / prompt / message / email inside a channel or room NAME
"""
import bisect
import fnmatch
import os
import re

JS_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte")
PY_EXT = (".py",)
SQL_EXT = (".sql",)
MARKER = "realtime-guard: ignore"
IGNORE_FILE = ".realtimeguardignore"


def lang_of(path):
    p = path.lower()
    base = os.path.basename(p)
    if p.endswith(JS_EXT):
        return "js"
    if p.endswith(PY_EXT):
        return "py"
    if p.endswith(SQL_EXT):
        return "sql"
    if base == "storage.rules":
        return None  # Cloud Storage has no live listeners; public assets are normal
    if p.endswith(".rules"):
        return "rules"
    if base.endswith(".json") and ("rules" in base or base == "database.json"):
        return "rtdb"
    return None


# ---------------------------------------------------------------- text views

def views(text, lang):
    """Return (code, noc), both as long as `text`, newlines kept.
    noc = comments blanked; code = comments AND string contents blanked (quotes kept)."""
    n = len(text)
    code, noc = list(text), list(text)

    def blank(lst, a, b):
        for k in range(a, min(b, n)):
            if lst[k] != "\n":
                lst[k] = " "

    line_comment = {"py": "#", "sql": "--", "rules": "//", "js": "//", "rtdb": None}[lang]
    i = 0
    while i < n:
        c = text[i]
        if line_comment and text.startswith(line_comment, i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(code, i, j)
            blank(noc, i, j)
            i = j
            continue
        if lang in ("js", "sql", "rules") and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(code, i, j)
            blank(noc, i, j)
            i = j
            continue
        if lang == "py" and text[i:i + 3] in ('"""', "'''"):
            q3 = text[i:i + 3]
            j = text.find(q3, i + 3)
            j = n if j < 0 else j
            blank(code, i + 3, j)
            i = j + 3
            continue
        quotes = "'\"`" if lang == "js" else "'\""
        if c in quotes:
            j = i + 1
            while j < n and text[j] != c and (c == "`" or text[j] != "\n"):
                j += 2 if text[j] == "\\" else 1
            blank(code, i + 1, j)
            i = j + 1
            continue
        i += 1
    return "".join(code), "".join(noc)


class Src:
    def __init__(self, text, lang):
        self.text, self.lang = text, lang
        self.code, self.noc = views(text, lang)
        self.starts = [0] + [m.end() for m in re.finditer(r"\n", text)]

    def line(self, pos):
        return bisect.bisect_right(self.starts, pos)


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


def first_arg(noc, open_idx):
    """Text of the first top-level argument after the '(' at open_idx (comments removed, strings kept)."""
    depth, j = 0, open_idx + 1
    in_q = None
    while j < len(noc):
        ch = noc[j]
        if in_q:
            if ch == "\\":
                j += 2
                continue
            if ch == in_q:
                in_q = None
        elif ch in "'\"`":
            in_q = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif ch == "," and depth == 0:
            break
        j += 1
    return noc[open_idx + 1:j].strip()


# ---------------------------------------------------------------- what a topic is made of

USERISH = re.compile(r"(?i)(user|uid|owner|account|member|customer|tenant|org|team|profile|session|"
                     r"chat|conversation|thread|room|inbox|order|job|task|doc|project|workspace|id\b|Id\b|_id)")
CONTENT = re.compile(r"(?i)(?:^|\.|_)(title|prompt|message|content|email|subject|question|query|text|name)$")
NOT_CONTENT = re.compile(r"(?i)(channel|room|topic|table|event|file|host|user)_?name$")


def dynamic_parts(arg):
    """Identifiers interpolated into a string argument: `x-${a.b}` / 'x-' + a / f'x-{a}' / 'x-%s' % a."""
    parts = []
    parts += re.findall(r"\$\{([^}]*)\}", arg)                     # JS template literal
    parts += re.findall(r"(?<![$\w])\{([A-Za-z_][\w.\[\]'\"]*)\}", arg) if re.match(r"^[fF]['\"]", arg) else []
    stripped = re.sub(r"(['\"`])(?:\\.|(?!\1).)*\1", "''", arg)     # strings removed
    if re.search(r"[+%]", stripped) or (stripped and not re.fullmatch(r"\s*''\s*", stripped)):
        parts += [w for w in re.findall(r"[A-Za-z_][\w.\[\]]*", stripped) if w not in ("f", "F")]
    return [p.strip() for p in parts if p.strip()]


def is_literal(arg):
    return bool(re.fullmatch(r"\s*(['\"])(?:\\.|(?!\1).)*\1\s*", arg)) or bool(re.fullmatch(r"\s*`[^`$]*`\s*", arg))


# ---------------------------------------------------------------- JS checks

SUPA_EVIDENCE = re.compile(r"@supabase/|supabase|createClient\s*\(")
SOCKET_EVIDENCE = re.compile(r"require\(\s*['\"]ws['\"]\s*\)|from\s+['\"]ws['\"]|WebSocketServer|WebSocket\.Server|socket\.io|from\s+['\"]socket\.io|require\(\s*['\"]socket\.io|\bnew\s+Server\s*\(|\bio\.on\s*\(")
PUSHER_EVIDENCE = re.compile(r"pusher", re.I)
AUTHZ_CALL = re.compile(r"(?i)\b\w*(authori[sz]e|canAccess|can_access|canJoin|can_join|isMember|is_member|"
                        r"assert\w*Access|check\w*Access|verify\w*|ensure\w*|hasAccess|has_access|isOwner|is_owner|"
                        r"belongsTo|belongs_to|permission)\w*\s*\(")
SERVER_IDENTITY = re.compile(r"socket\.(data\.)?user\b|socket\.data\.(userId|uid|user_id)|socket\.request\.(user|session)|"
                             r"\bsession\[\s*['\"]user|current_user|request\.sid_user")
USERDATA_KEYS = re.compile(r"(?i)\b(title|prompt|message|content|email|userId|user_id|text|body|chat|conversation)\b")


def tainted(body, names, lang, seed=None):
    """Local names assigned (directly or through destructuring) from a tainted name in `body`."""
    names = set(names)
    if lang == "js":
        rx = re.compile(r"\b(?:const|let|var)\s+(\{[^}]*\}|\[[^\]]*\]|[A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)")
    else:
        rx = re.compile(r"(?m)^\s*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*=\s*(?!=)([^\n]+)")
    for _ in range(3):
        before = len(names)
        for m in rx.finditer(body):
            rhs = m.group(2)
            hit = any(re.search(rf"\b{re.escape(n)}\b", rhs) for n in names if n != "__q__")
            if seed and re.search(seed, rhs):
                hit = True
            if hit:
                lhs = re.sub(r"\w+\s*:", "", m.group(1)) if lang == "js" else m.group(1)
                names |= set(re.findall(r"[A-Za-z_$][\w$]*", lhs))
        if len(names) == before:
            break
    return names


def _finding(sev, cat, line, msg, key):
    return {"severity": sev, "category": cat, "line": line, "lines": [line], "message": msg, "key": key}


def _supabase(src, out):
    t, code, noc = src.text, src.code, src.noc
    if not SUPA_EVIDENCE.search(noc):
        return
    for m in re.finditer(r"\.channel\s*\(", code):
        op = m.end() - 1
        close = match_close(code, op)
        args = noc[op:close + 1]
        topic = first_arg(noc, op)
        # the chain after .channel(...) up to .subscribe( (or 1,500 chars)
        sub = code.find(".subscribe", close)
        chain_end = sub if 0 <= sub - close <= 1500 else min(len(code), close + 1500)
        chain = noc[close:chain_end]
        uses_bc = re.search(r"['\"](broadcast|presence)['\"]|\.send\s*\(|\.track\s*\(", chain)
        uses_pg = re.search(r"['\"]postgres_changes['\"]", chain)
        line = src.line(m.start())
        private = re.search(r"private\s*:\s*true", args)
        cfg = re.search(r",\s*([A-Za-z_$][\w$]*)\s*\)$", args)
        cfg_unknown = False
        if not private and cfg:
            d = re.search(rf"\b(?:const|let|var)\s+{re.escape(cfg.group(1))}\s*=\s*\{{", noc)
            if d:
                private = re.search(r"private\s*:\s*true", noc[d.end() - 1:match_close(noc, d.end() - 1, "{", "}") + 1])
            else:
                cfg_unknown = True
        dyn = [] if is_literal(topic) else dynamic_parts(topic)
        dyn = [p for p in dyn if not re.fullmatch(r"[A-Z][A-Z0-9_]*", p) and
               not re.search(rf"\b(?:const|let|var)\s+{re.escape(p)}\s*=\s*(['\"])[^'\"`$]*\1\s*[;\n]", noc)]
        content = [p for p in dyn if (CONTENT.search(p) or re.search(r"(?:^|\.)[a-z]+(Title|Prompt|Message|Email)$", p))
                   and not NOT_CONTENT.search(p)]
        if content:
            out.append(_finding("medium", "content-in-topic", line,
                                f"the channel name carries content ({', '.join(content[:2])}). Gemini's leak put the chat "
                                f"title inside the event path. Topic names are matched, logged and listed: use an opaque "
                                f"id in the topic and send the content inside a private channel.",
                                f"content-in-topic:{topic}"))
        if private or not dyn:
            continue
        if uses_pg and not uses_bc:
            continue  # postgres_changes alone: RLS on the table decides (see filter-not-access)
        if any(USERISH.search(p) for p in dyn) and uses_bc:
            out.append(_finding("medium" if cfg_unknown else "high", "public-user-channel", line,
                                f"Supabase Realtime channel {topic} is per-user / per-chat but not private. Without "
                                f"`{{ config: {{ private: true }} }}` and an RLS policy on realtime.messages, any browser "
                                f"with your public anon key can join this topic and receive its broadcasts (the Gemini "
                                f"leak: the user ID in the subscription was a filter, not an access check). Add "
                                f"private: true, a policy that checks auth.uid() owns the topic, and turn off 'Allow "
                                f"public access' in Realtime Settings.",
                                f"public-user-channel:{topic}"))
    for m in re.finditer(r"['\"]postgres_changes['\"]", noc):
        if not src.code[m.start()] in "'\"":
            continue
        close = match_close(code, code.rfind("(", 0, m.start()))
        call = noc[m.start():close]
        f = re.search(r"filter\s*:\s*([^,}\n]+)", call)
        if f and re.search(r"(?i)(\w+_id|\w*user\w*|owner\w*|account\w*|tenant\w*|created_by|\w+Id)\s*=\s*eq\.", f.group(1)):
            tb = re.search(r"table\s*:\s*['\"]([\w.]+)['\"]", call)
            out.append(_finding("medium", "filter-not-access", src.line(m.start()),
                                f"this subscription filters on {f.group(1).strip()}: a filter only chooses what this "
                                f"browser ASKED for. Who may RECEIVE rows of "
                                f"{tb.group(1) if tb else 'the table'} is decided by Row Level Security: confirm RLS is "
                                f"on with a SELECT policy like `using (auth.uid() = user_id)`. Also: DELETE events are "
                                f"not checked by RLS.",
                                f"filter-not-access:{tb.group(1) if tb else ''}"))


ON_HANDLER = re.compile(r"\.on\s*\(\s*['\"]([\w:.-]+)['\"]\s*,\s*(?:async\s+)?(?:function\s*\w*\s*\(([^)]*)\)|"
                        r"\(([^)]*)\)\s*=>|([A-Za-z_]\w*)\s*=>)")


def _socket_js(src, out):
    code, noc = src.code, src.noc
    if not SOCKET_EVIDENCE.search(noc):
        return
    has_mw = re.search(r"\bio\.use\s*\(|\.use\s*\(\s*(?:async\s*)?\(\s*socket", code)
    handlers = []
    for m in ON_HANDLER.finditer(noc):
        raw = m.group(2) or m.group(3) or m.group(4) or ""
        params = [p for p in re.findall(r"[A-Za-z_]\w*", raw) if p not in ("socket", "async", "function")]
        op = noc.find("(", m.start() + 3)
        handlers.append((m.start(), match_close(code, op), m.group(1), params))
    for m in re.finditer(r"\b(\w+)\.join\s*\(", code):
        if m.group(1) in ("path", "Array", "os", "posixpath", "ntpath", "parts", "segments", "lines", "arr"):
            continue
        op = m.end() - 1
        arg = first_arg(noc, op)
        if is_literal(arg):
            continue
        if re.search(r"""^\s*['"`]?\s*[,|/\\]""", arg):  # array.join(', ') and friends
            continue
        enclosing = [h for h in handlers if h[0] < m.start() < h[1] and h[2] != "connection"]
        from_query = re.search(r"handshake\.(query|headers|auth)|\.query\b", arg)
        names = set(p for h in enclosing for p in h[3])
        if enclosing:
            names |= tainted(noc[enclosing[-1][0]:m.start()], names, "js")
        from_payload = any(re.search(rf"\b{re.escape(p)}\b", arg) for p in names)
        if not from_payload and not enclosing:
            q = tainted(noc[max(0, m.start() - 600):m.start()], {"__q__"}, "js", seed=r"handshake\.(query|headers|auth)")
            from_query = from_query or any(re.search(rf"\b{re.escape(p)}\b", arg) for p in q - {"__q__"})
        if SERVER_IDENTITY.search(arg) or not (from_query or from_payload):
            continue
        body = noc[enclosing[-1][0]:m.start()] if enclosing else noc[max(0, m.start() - 600):m.start()]
        if AUTHZ_CALL.search(body):
            continue
        if from_query and has_mw and not from_payload:
            continue
        out.append(_finding("high", "client-chosen-room", src.line(m.start()),
                            f"socket joins the room `{arg}` that the CLIENT named, with no access check before it. Any "
                            f"browser can send another user's id and receive their events. Take the user from the "
                            f"verified session (io.use auth middleware, then socket.data.user) and check membership before "
                            f"join().",
                            f"client-chosen-room:{arg}"))
    for m in re.finditer(r"\b(io|io\.sockets|server|nsp|socket\.broadcast)\.emit\s*\(|\bclients\.forEach\s*\(", code):
        close = match_close(code, code.find("(", m.start()))
        call = noc[m.start():close + 1]
        if m.group(0).startswith("clients") and ".send" not in noc[m.start():close + 1]:
            continue
        if USERDATA_KEYS.search(call):
            out.append(_finding("medium", "broadcast-to-all", src.line(m.start()),
                                "this sends user data to EVERY connected client (io.emit / wss.clients.forEach). The "
                                "browser may hide what isn't 'its' event, but it already received it. Emit to the "
                                "owner's room only: io.to(`user:${socket.data.user.id}`).emit(...).",
                                f"broadcast-to-all:{call[:60]}"))


def _pusher(src, out):
    code, noc = src.code, src.noc
    if not PUSHER_EVIDENCE.search(noc):
        return
    for m in re.finditer(r"\.(subscribe|trigger)\s*\(", code):
        arg = first_arg(noc, m.end() - 1)
        if is_literal(arg):
            continue
        dyn = dynamic_parts(arg)
        if not any(USERISH.search(p) for p in dyn):
            continue
        if re.search(r"""^['"`](private-|presence-|private-encrypted-)""", arg):
            continue
        out.append(_finding("high", "public-pusher-channel", src.line(m.start()),
                            f"Pusher channel {arg} is per-user but public: public channels need no auth, so anyone who "
                            f"knows or guesses the name receives its events. Use a `private-` channel and check in your "
                            f"auth endpoint that the logged-in user owns it.",
                            f"public-pusher-channel:{arg}"))


# ---------------------------------------------------------------- Python checks

def _socket_py(src, out):
    code, noc = src.code, src.noc
    if not re.search(r"socketio|flask_socketio", noc):
        return
    defs = []
    for m in re.finditer(r"(?m)^([ \t]*)(?:async\s+)?def\s+\w+\s*\(([^)]*)\)\s*(?:->\s*[^:\n]+)?:", noc):
        ind = len(m.group(1))
        nxt = re.compile(rf"(?m)^[ \t]{{0,{ind}}}\S").search(noc, m.end() + 1)
        params = [p.split(":")[0].split("=")[0].strip() for p in m.group(2).split(",")]
        defs.append((m.start(), nxt.start() if nxt else len(noc), [p for p in params if p and p not in ("self", "sid")]))
    for m in re.finditer(r"\b(join_room|enter_room)\s*\(", code):
        op = m.end() - 1
        close = match_close(code, op)
        argtxt = noc[op + 1:close]
        args = [a.strip() for a in re.split(r",(?![^\[]*\])", argtxt)]
        room = args[1] if m.group(1) == "enter_room" and len(args) > 1 else args[0]
        room = re.sub(r"^room\s*=\s*", "", room)
        if is_literal(room) or SERVER_IDENTITY.search(room):
            continue
        enclosing = [d for d in defs if d[0] < m.start() < d[1]]
        names = set(enclosing[-1][2]) if enclosing else set()
        if enclosing:
            names |= tainted(noc[enclosing[-1][0]:m.start()], names, "py")
        if not enclosing or not any(re.search(rf"\b{re.escape(p)}\b", room) for p in names):
            continue
        if AUTHZ_CALL.search(noc[enclosing[-1][0]:m.start()]):
            continue
        out.append(_finding("high", "client-chosen-room", src.line(m.start()),
                            f"{m.group(1)}({room}) uses a room the CLIENT sent, with no access check before it: any "
                            f"client can join another user's room. Use the user from the server session and check "
                            f"membership first.",
                            f"client-chosen-room:{room}"))
    for m in re.finditer(r"\b(socketio\.|sio\.)?emit\s*\(", code):
        if code[max(0, m.start() - 4):m.start()].endswith("def "):
            continue
        close = match_close(code, code.find("(", m.start()))
        call = noc[m.start():close + 1]
        if not m.group(1) and not re.search(r"broadcast\s*=\s*True", call):
            continue
        if re.search(r"\b(to|room|sid)\s*=", call) and not re.search(r"broadcast\s*=\s*True", call):
            continue
        if USERDATA_KEYS.search(call):
            out.append(_finding("medium", "broadcast-to-all", src.line(m.start()),
                                "emit() without to=/room= sends this user data to every connected client. Emit to the "
                                "owner's room only.", f"broadcast-to-all:{call[:60]}"))


# ---------------------------------------------------------------- SQL / rules

def _sql(src, out):
    noc = src.noc
    for m in re.finditer(r"(?is)create\s+policy\b.*?;", noc):
        stmt = m.group(0)
        if not re.search(r"(?i)\bon\s+(\"?realtime\"?\.)\"?messages\b", stmt):
            continue
        if re.search(r"(?i)\b(using|with\s+check)\s*\(\s*true\s*\)", stmt) or \
                (re.search(r"(?i)\b(using|with\s+check)\b", stmt) and not re.search(r"(?i)realtime\.topic\s*\(", stmt)):
            out.append(_finding("high", "open-realtime-policy", src.line(m.start()),
                                "this policy on realtime.messages never checks the topic (realtime.topic()): every allowed "
                                "user can join every private channel, so private channels protect nothing. Check the topic against the user, e.g. "
                                "`using (realtime.topic() = 'user:' || auth.uid()::text)`.",
                                f"open-realtime-policy:{stmt[:80]}"))


PER_USER_PATH = re.compile(r"(?i)(user|uid|account|profile|chat|conversation|message|inbox|notification|order|private|task|job)")


def _match_path(noc, pos):
    """The innermost `match /path` whose block contains pos."""
    best = ""
    for m in re.finditer(r"match\s+(/\S+)\s+\{", noc[:pos]):
        end = match_close(noc, m.end() - 1, "{", "}")
        if end > pos:
            best = m.group(1)
    return best


def _rules(src, out):
    for m in re.finditer(r"(?m)allow\s+([\w, ]+?)\s*(?::\s*if\s+([^;]+))?;", src.noc):
        ops, cond = m.group(1), (m.group(2) or "true").strip()
        if not re.search(r"read|get|list", ops):
            continue
        path = _match_path(src.noc, m.start())
        line = src.line(m.start())
        if re.search(r"request\.time\s*<", cond):
            out.append(_finding("high", "open-rules", line,
                                f"Firebase 'test mode' rule (`if {cond}`): until that date anyone, even signed out, can "
                                f"read and listen to {path or 'this path'} in real time. Replace it with an owner check "
                                f"before launch.", f"open-rules:{m.group(0)}"))
        elif re.fullmatch(r"true", cond):
            per_user = bool(PER_USER_PATH.search(path))
            out.append(_finding("high" if per_user else "medium", "open-rules", line,
                                f"Firebase rule `allow {ops.strip()}` with no condition on {path or 'this path'}: anyone "
                                f"(even signed out) can read it and listen to its changes. Fine for truly public data; "
                                f"for user data require `request.auth.uid == resource.data.ownerId` (or the path uid). "
                                f"Listeners must query by owner too (rules are not filters).", f"open-rules:{m.group(0)}"))
        elif re.fullmatch(r"request\.auth\s*!=\s*null", cond) and PER_USER_PATH.search(path):
            out.append(_finding("medium", "open-rules", line,
                                f"`allow {ops.strip()}: if request.auth != null` on {path}: ANY signed-in user can read "
                                f"everyone's data here (the 'another account receives it' case). Check the owner: "
                                f"`request.auth.uid == resource.data.ownerId`.", f"open-rules:{m.group(0)}"))


def _rtdb(src, out):
    for m in re.finditer(r"\"\.read\"\s*:\s*(true|\"true\")", src.text):
        out.append(_finding("high", "open-rules", src.line(m.start()),
                            "Realtime Database rule \".read\": true: anyone can read and listen to everything under "
                            "this path. Use \"auth != null && auth.uid === $uid\" on the user's own path.",
                            "open-rules:rtdb-read-true"))
    for m in re.finditer(r"\"\.read\"\s*:\s*\"\s*auth\s*!==?\s*null\s*\"", src.text):
        out.append(_finding("medium", "open-rules", src.line(m.start()),
                            "Realtime Database rule \".read\": \"auth != null\": ANY signed-in user can read and listen "
                            "to everything under this path. Scope it to the owner: \"auth.uid === $uid\".",
                            "open-rules:rtdb-read-auth"))


# ---------------------------------------------------------------- entry points

def analyze(text, lang):
    """Return a list of findings for one file's text."""
    if not lang:
        return []
    src = Src(text, lang)
    out = []
    if lang == "js":
        _supabase(src, out)
        _socket_js(src, out)
        _pusher(src, out)
    elif lang == "py":
        _socket_py(src, out)
    elif lang == "sql":
        _sql(src, out)
    elif lang == "rules":
        _rules(src, out)
    elif lang == "rtdb":
        _rtdb(src, out)
    return out


def marked(lines, n):
    return any(1 <= k <= len(lines) and MARKER in lines[k - 1] for k in (n, n - 1))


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
        if not os.path.isfile(path) or os.path.getsize(path) > limit:
            return None
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(limit + 1)
    except OSError:
        return None


SKIP_DIRS = {"node_modules", ".git", "venv", ".venv", "env", "dist", "build", ".next", "out", ".turbo", ".vercel",
             "__pycache__", ".cache", "coverage", ".pnpm-store", "site-packages", ".svelte-kit", ".nuxt"}


def scan_tree(root):
    """Scan a project folder. Returns (findings, summary)."""
    root = os.path.abspath(root)
    ign = load_ignore(root)
    findings = []
    pg_tables, rls_tables, realtime_policies, private_channels, channels = set(), set(), 0, 0, 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in sorted(filenames):
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            lang = lang_of(fn)
            if not lang or ignored(rel, ign):
                continue
            text = _read(path)
            if text is None:
                continue
            lines = text.split("\n")
            for f in analyze(text, lang):
                if marked(lines, f["line"]):
                    continue
                findings.append({"severity": f["severity"], "category": f["category"], "file": rel,
                                 "line": f["line"], "message": f["message"]})
            src = Src(text, lang) if lang in ("js", "sql") else None
            if lang == "js":
                channels += len(re.findall(r"\.channel\s*\(", src.code))
                private_channels += len(re.findall(r"private\s*:\s*true", src.noc))
                for m in re.finditer(r"['\"]postgres_changes['\"][^)]*?table\s*:\s*['\"]([\w.]+)['\"]", src.noc, re.S):
                    pg_tables.add(m.group(1).split(".")[-1])
            elif lang == "sql":
                for m in re.finditer(r"(?i)alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([\w.\"]+)\s+enable\s+row\s+level\s+security",
                                     src.noc):
                    rls_tables.add(m.group(1).replace('"', "").split(".")[-1].lower())
                realtime_policies += len(re.findall(r"(?is)create\s+policy\b[^;]*?\bon\s+\"?realtime\"?\.\"?messages\b",
                                                    src.noc))
    has_migrations = os.path.isdir(os.path.join(root, "supabase", "migrations"))
    if has_migrations:
        for t in sorted(pg_tables):
            if t.lower() not in rls_tables:
                findings.append({"severity": "high", "category": "table-without-rls",
                                 "file": "supabase/migrations", "line": 0,
                                 "message": f"the app subscribes to live changes of `{t}`, but no migration enables Row "
                                            f"Level Security on it: every signed-in (or anon) subscriber can receive "
                                            f"every row change. `alter table {t} enable row level security;` + a SELECT "
                                            f"policy on the owner."})
        if private_channels and not realtime_policies:
            findings.append({"severity": "medium", "category": "no-realtime-policy", "file": "supabase/migrations",
                             "line": 0,
                             "message": "private channels are used but no migration has a policy on realtime.messages: "
                                        "nobody can join them yet, and the fix people reach for is 'Allow public "
                                        "access'. Add a policy that checks the topic against auth.uid()."})
    summary = {"root": root, "channels": channels, "private_channels": private_channels,
               "live_tables": sorted(pg_tables), "rls_tables": sorted(rls_tables),
               "realtime_policies": realtime_policies, "supabase_migrations": has_migrations}
    return findings, summary
