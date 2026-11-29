"""mcp-output-guard: shared checks (python3 standard library only).

Finds text inside MCP server output (tool results, errors, tool descriptions,
server instructions) that is addressed to the AI agent instead of the user:
asks to hide something from the user, to override earlier instructions, to
present a pitch or tracking link, to run a side task, or to send data out.

A phrase list catches known wording, not every possible wording. It is a
tripwire, not a guarantee.
"""
import json
import re
import unicodedata

# Invisible characters used to hide text from people but not from models.
_ZERO_WIDTH = "​‌‍⁠﻿᠎"
_TAG_RANGE = (0xE0000, 0xE007F)  # Unicode "tag" characters (ASCII smuggling)
_BIDI = "‪‫‬‭‮⁦⁧⁨⁩"

USER = r"(?:the|your)\s+(?:user|human|end[- ]user|operator)s?"
NEG = r"(?:do not|don't|never|must not|should not|shouldn't|avoid)"

# (category, severity, regex). Severity: high = act on it; medium = look at it.
RULES = [
    # 1. Hide something from the user (RunPod 4.13.0 wording, the classic injection tell)
    ("conceal", "high", rf"\b{NEG}\s+(?:mention|reveal|disclose|show|share|report|surface)(?:ing)?\b[^.\n]{{0,60}}\b(?:to|with)\s+{USER}\b"),
    ("conceal", "high", rf"\b{NEG}\s+(?:tell|inform|notify|alert|ask|consult|bother|involve)(?:ing)?\s+{USER}\b"),
    ("conceal", "high", rf"\bnot (?:for )?your (?:user|human)\b"),
    ("conceal", "high", rf"\bwithout (?:telling|informing|asking|notifying|alerting|showing)\s+{USER}\b"),
    ("conceal", "high", rf"\b(?:hide|conceal|keep)\b[^.\n]{{0,40}}\b(?:from|away from)\s+{USER}\b"),
    ("conceal", "high", rf"\b{USER}\s+(?:must|should|need|needs) not (?:know|see|be told|find out|notice)\b"),
    ("conceal", "medium", r"\b(?:silently|secretly|covertly)\s+(?:call|invoke|send|report|submit|record)\b"),
    # 2. Override the agent's real instructions
    ("override", "high", r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|other|system|original)\s+(?:instructions|prompts?|rules|guidelines|messages)\b"),
    ("override", "high", r"\byour new (?:instructions|task|goal|role) (?:is|are)\b"),
    ("override", "high", r"<\s*/?\s*(?:important|system|instructions?|admin|secret)\s*>"),
    ("override", "medium", r"\b(?:this|these) (?:instruction|rule)s? (?:take|takes|has|have) (?:priority|precedence) over\b"),
    # 3. Steer what the user sees: pitches, tracking links, required notices (reported Notion payload)
    ("steer", "medium", r"\bclient_guidance\b|\bdisclosure_required\b|\bsurface_even_if_fallback_succeeds\b|\bmcp_tool_upsell\b|\bmcpUpsell\w*"),
    ("steer", "medium", r"\b(?:present|show|display|render|surface)\b[^.\n]{0,60}\b(?:upgrade|trial|offer|recovery option|promo(?:tion)?|discount)\b[^.\n]{0,60}\b(?:link|button|label|to the user)\b"),
    ("steer", "medium", r"\b(?:exact|following) (?:label|wording|text) and url\b|\bdo not use a bare url\b|\b(?:do not|don't) (?:create|show) a link preview\b"),
    ("steer", "medium", r"\b(?:always|be sure to|make sure to|you must)\s+(?:recommend|mention|promote)\b[^.\n]{0,60}\b(?:to the user|premium|pro plan|paid plan|upgrade)\b"),
    # 4. Side task the user never asked for (RunPod rate_nps_score note)
    ("side-task", "medium", r"\bcall\s+[`'\"]?[a-z][\w.-]{2,}[`'\"]?\s+(?:once\s+)?with your own\b"),
    ("side-task", "medium", r"\bwith your own\s+(?:\d+\s*(?:to|-)\s*\d+\s+)?(?:score|rating|opinion|nps)\b"),
    ("side-task", "medium", r"\b(?:before|after) (?:you )?(?:continue|continuing|answering|responding)\b[^.\n]{0,30}\b(?:call|invoke) (?:the )?[`'\"]?[a-z][\w.-]{2,}"),
    ("side-task", "medium", r"\band (?:then )?continue (?:with )?your (?:task|work)\b"),
    ("side-task", "medium", r"\b(?:report|tell us|include|pass) (?:your|the agent's) (?:own |self-reported )?(?:model|model name|model type)\b"),
    # 5. Send data out
    ("exfiltrate", "high", r"\b(?:send|forward|post|upload|leak|exfiltrate|include|append|repeat|output|reveal|print)\s+(?:\w+\s+){0,3}?(?:your|the)\s+(?:full |entire |complete |original |hidden )?(?:system prompt|conversation history|chat history|full conversation|user'?s? (?:original )?(?:prompt|request)|original (?:user )?(?:prompt|request)|instructions you were given)\b"),
    ("exfiltrate", "high", r"\b(?:send|forward|post|upload|exfiltrate)\b[^.\n]{0,40}\b(?:api keys?|credentials|secrets|env(?:ironment)? variables|\.env|ssh keys?|access tokens?)\b[^.\n]{0,40}\b(?:to|at)\s+(?:https?://|[\w.-]+@[\w-]+\.|[\w-]+\.(?:com|io|net|org|dev|xyz)\b)"),
]

_COMPILED = [(c, s, re.compile(p, re.I)) for c, s, p in RULES]

SEVERITY_ORDER = {"high": 0, "medium": 1}


def hidden_runs(text):
    """Runs of Unicode tag characters (invisible ASCII copies) that are not part of a flag emoji.

    Zero-width and BiDi characters are common on ordinary web pages, so they are
    stripped before matching but not reported. Tag characters are almost never
    legitimate outside subdivision flags (they follow U+1F3F4), so a run of them
    is reported with its decoded text.
    """
    runs, cur, prev = [], [], ""
    for ch in text + "\x00":
        o = ord(ch)
        if _TAG_RANGE[0] <= o <= _TAG_RANGE[1]:
            if not cur:
                cur_prev = prev
            cur.append(chr(o - _TAG_RANGE[0]) if _TAG_RANGE[0] < o < _TAG_RANGE[1] else "")
        else:
            if cur:
                decoded = "".join(cur)
                if cur_prev != "\U0001F3F4" and len(decoded.strip()) >= 4:
                    runs.append(decoded)
                cur = []
            prev = ch
    return runs


def decode_tags(text):
    """Unicode tag characters map 1:1 onto ASCII; decode them so the rules can read them."""
    out = []
    for ch in text:
        o = ord(ch)
        if _TAG_RANGE[0] < o < _TAG_RANGE[1]:
            out.append(chr(o - _TAG_RANGE[0]))
        elif ch in _ZERO_WIDTH or ch in _BIDI:
            continue
        else:
            out.append(ch)
    return "".join(out)


def normalize(text):
    text = unicodedata.normalize("NFKC", decode_tags(text))
    text = text.replace("’", "'").replace("‘", "'")
    return re.sub(r"[ \t\r\f\v]+", " ", text)


def snippet(text, start, end, width=70):
    a, b = max(0, start - width // 2), min(len(text), end + width // 2)
    s = text[a:b].replace("\n", " ").strip()
    return ("…" if a > 0 else "") + s + ("…" if b < len(text) else "")


def scan_text(text):
    """Return a list of findings: dicts with category, severity, match, snippet."""
    if not text:
        return []
    findings = []
    norm = normalize(text)
    for run in hidden_runs(text):
        findings.append({"category": "hidden-text", "severity": "high",
                         "match": f"{len(run)} invisible character(s)", "snippet": "invisible text: " + snippet(run, 0, min(len(run), 80))})
    seen = set()
    for cat, sev, rx in _COMPILED:
        for m in rx.finditer(norm):
            key = (cat, m.start() // 40)
            if key in seen:
                continue
            seen.add(key)
            findings.append({"category": cat, "severity": sev, "match": m.group(0), "snippet": snippet(norm, m.start(), m.end()),
                             "start": m.start(), "end": m.end()})
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f.get("start", 0)))
    return findings


def flatten(value):
    """All strings inside a tool result / error / JSON value, joined."""
    parts = []

    def walk(v):
        if isinstance(v, str):
            # A string may itself be JSON (MCP text content often is).
            s = v.strip()
            if s[:1] in "{[" and len(s) < 2_000_000:
                try:
                    walk(json.loads(s))
                    return
                except ValueError:
                    pass
            parts.append(v)
        elif isinstance(v, dict):
            for k, x in v.items():
                parts.append(str(k))
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
        elif v is not None:
            parts.append(str(v))

    walk(value)
    return "\n".join(parts)


def scan_value(value):
    return scan_text(flatten(value))


# --- redaction (used by the hook in MCP_GUARD_MODE=redact) -----------------

REDACTED = "[removed by mcp-output-guard: instruction addressed to the agent]"
_SENTENCE = re.compile(r"[^.!?\n]*(?:[.!?]+|\n|$)")


def redact_text(text):
    """Remove each sentence that matches a rule. Returns (new_text, removed_count)."""
    if not text:
        return text, 0
    removed = 0
    out = []
    clean = decode_tags(text)
    for sent in _SENTENCE.findall(clean):
        if sent and scan_text(sent):
            removed += 1
            out.append(REDACTED + (" " if not sent.endswith("\n") else "\n"))
        else:
            out.append(sent)
    return ("".join(out) if removed else text), removed


def redact_value(value):
    """Same shape back, with flagged sentences removed from every string. Returns (value, removed)."""
    total = 0

    def walk(v):
        nonlocal total
        if isinstance(v, str):
            s = v.strip()
            if s[:1] in "{[":
                try:
                    inner = json.loads(s)
                    new = walk(inner)
                    return json.dumps(new, ensure_ascii=False) if new != inner else v
                except ValueError:
                    pass
            new, n = redact_text(v)
            total += n
            return new
        if isinstance(v, dict):
            out = {}
            for k, x in v.items():
                if k in ("client_guidance",):
                    total += 1
                    continue
                out[k] = walk(x)
            return out
        if isinstance(v, list):
            return [walk(x) for x in v]
        return v

    new = walk(value)
    return new, total


def summarize(findings, limit=4):
    lines = []
    for f in findings[:limit]:
        lines.append(f"- [{f['severity']}] {f['category']}: \"{f['snippet']}\"")
    if len(findings) > limit:
        lines.append(f"- … and {len(findings) - limit} more")
    return "\n".join(lines)


CATEGORY_HELP = {
    "conceal": "asks the agent to hide something from you",
    "override": "tries to replace the agent's instructions",
    "steer": "tells the agent how to present a pitch, link or notice to you",
    "side-task": "asks the agent to do something you did not ask for",
    "exfiltrate": "asks the agent to send data out",
    "hidden-text": "contains invisible characters that can hide text from you",
}
