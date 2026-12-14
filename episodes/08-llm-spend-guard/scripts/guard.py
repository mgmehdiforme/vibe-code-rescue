#!/usr/bin/env python3
"""llm-spend-guard hook (PreToolUse on Bash | Write | Edit | MultiEdit).

Stops Claude Code from writing AI code that can spend all night with nothing to stop it:
  high   (deny): an LLM call inside a loop that never ends (`while True:`, `while (true)`, `for (;;)`,
                 `setInterval`) with no visible stop; retries around LLM calls with no limit
                 (max_retries=None / >= 50, retries: Infinity, tenacity stop_never or no stop, p-retry forever).
  medium (ask):  an LLM call with no output cap (OpenAI, Gemini / Vertex, Vercel AI SDK, LangChain ChatOpenAI,
                 LiteLLM); launching a batch / overnight job from Bash (gcloud ai batch-prediction-jobs create,
                 gcloud ai custom-jobs create, openai batches create, batches.create(...)); any change to
                 .spendguardignore; a finding next to an ignore marker added by the same edit.
  warn:          `gcloud billing budgets create`: an alerts-only budget does not stop spending.

Only problems the edit ADDS are reported (the file before and after the edit are compared). Anthropic calls are
counted for loops and retries but not for output caps: the Anthropic API already requires max_tokens. Ollama
(local, free) is ignored.

Settings: LLM_SPEND_GUARD_MODE = block (default) | ask | warn | off. Allowlist (for the user): `.spendguardignore`
(globs) in the project root, or the comment `spend-guard: ignore <reason>` on the line (or the line above) of a
finding. A marker that arrives in the same edit as the finding only turns a block into a question.
"""
import json
import os
import re
import shlex
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from spend_lib import IGNORE_FILE, MARKER, analyze, ignored, lang_of, load_ignore, marked  # noqa: E402

MODE = os.environ.get("LLM_SPEND_GUARD_MODE", "block").lower()
# No bypass instructions here on purpose: the model reads this text, and only the user should allowlist.
FOOTER = " (llm-spend-guard: if this is intentional, ask the user how they want to handle it.)"
SPEND_CAPS_DOC = "https://docs.cloud.google.com/billing/docs/how-to/budgets-spend-caps"
PREFIX_WORDS = {"sudo", "exec", "time", "command", "env", "nohup", "timeout"}
SEPARATORS = {";", "&&", "||", "|", "&", "(", ")", ";;", "|&"}
MAX_READ = 1_000_000  # bigger files are skipped (generated code; keeps the hook well under its timeout)


def s(v):
    return v if isinstance(v, str) else ""


def old_text(path):
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > MAX_READ:
            return ""
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(MAX_READ)
    except (OSError, ValueError):
        return ""


def resulting_text(tool, inp, before):
    if tool == "Write":
        return s(inp.get("content"))
    text = before
    edits = inp.get("edits") if tool == "MultiEdit" else [inp]
    for e in edits if isinstance(edits, list) else []:
        if not isinstance(e, dict):
            continue
        old, new = s(e.get("old_string")), s(e.get("new_string"))
        if old and old in text:
            text = text.replace(old, new) if e.get("replace_all") else text.replace(old, new, 1)
        else:
            text += "\n" + new
    return text


# ---------------------------------------------------------------- Bash

def _segments(cmd):
    try:
        lex = shlex.shlex(cmd, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError:
        tokens = re.split(r"\s+|(?=[;&|()])|(?<=[;&|()])", cmd)
    seg = []
    for tok in tokens:
        if tok in SEPARATORS or (tok and set(tok) <= set(";&|()")):
            if seg:
                yield seg
            seg = []
        elif tok:
            seg.append(tok)
    if seg:
        yield seg


def _head(seg):
    i = 0
    while i < len(seg) and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", seg[i]) or seg[i] in PREFIX_WORDS or
                            (seg[i - 1] == "timeout" if i else False) and re.match(r"^\d", seg[i])):
        i += 1
    return (os.path.basename(seg[i]), seg[i + 1:]) if i < len(seg) else ("", [])


BATCH_MSG = ("Is there a hard spend cap on this project? A budget alert is not a cap. This starts a batch / overnight LLM "
             "job that keeps spending with nobody watching; budget emails can arrive hours after the money is gone. "
             "Confirm a provider spend cap (Google Cloud spend caps, AWS spend limits, Anthropic Console spend limits) "
             "and a size limit on the job first.")
BUDGET_MSG = ("`gcloud billing budgets create` makes an alerts-only budget unless it is a spend-cap budget: Google's docs "
              "say alerts-only budgets don't automatically cap usage, and the notifications arrive with a delay. "
              f"For a hard stop on AI services, set a spend cap: {SPEND_CAPS_DOC}")


def _expand(cmd, depth=0):
    """Segments of a command, with `bash -c "..."` / `sh -c` / `zsh -c` bodies opened up."""
    for seg in _segments(cmd):
        head, args = _head(seg)
        if head in ("bash", "sh", "zsh", "dash") and "-c" in args and depth < 3:
            i = args.index("-c")
            if i + 1 < len(args):
                yield from _expand(args[i + 1], depth + 1)
                continue
        yield head, args


def bash_findings(cmd):
    out = []
    batch = budget = False
    for head, args in _expand(cmd):
        if head == "gcloud":
            words = [a for a in args if not a.startswith("-")]
            if "ai" in words and "create" in words and ({"batch-prediction-jobs", "custom-jobs"} & set(words)):
                batch = True
            if "billing" in words and "budgets" in words and "create" in words:
                budget = True
        elif head == "openai":
            words = [a for a in args if not a.startswith("-")]
            if ("batches" in words and "create" in words) or "batches.create" in words:
                batch = True
        elif head in ("curl", "http", "xh", "wget"):
            if re.search(r"api\.openai\.com/v1/batches\b|api\.anthropic\.com/v1/messages/batches\b", " ".join(args)) and \
                    not re.search(r"(?:-X|--request)\s*GET\b", " ".join(args)):
                batch = True
    if re.search(r"\bbatches\.create\s*\(", cmd) and re.search(r"\b(?:python3?|node|bun|deno|tsx|ts-node|uv\s+run)\b", cmd):
        batch = True
    if batch:
        out.append(("medium", "batch-job", BATCH_MSG))
    if budget:
        out.append(("warn", "alerts-only-budget", BUDGET_MSG))
    if MARKER in cmd and re.search(r">|\btee\b|sed\s+-i|perl\s+-\w*i|\b(?:python3?|node|ruby|ed|ex)\b", cmd):
        out.append(("medium", "allowlist-change", "this command writes an llm-spend-guard ignore marker."))
    if re.search(r"\.spendguardignore\b", cmd) and re.search(r">|\btee\b|sed\s+-i|\bcp\b|\bmv\b|\brm\b", cmd):
        out.append(("medium", "allowlist-change", "this command changes what llm-spend-guard ignores (.spendguardignore)."))
    return out


# ---------------------------------------------------------------- files

def file_findings(path, before, after, rel=None):
    lang = lang_of(path)
    if not lang:
        return []
    _, old = analyze(before, lang, rel) if before else ([], [])
    _, new = analyze(after, lang, rel)
    old_keys = {}
    for f in old:
        old_keys[f["key"]] = old_keys.get(f["key"], 0) + 1
    before_marks = {l.strip() for l in before.splitlines() if MARKER in l}
    lines = after.splitlines()
    out = []
    for f in new:
        if old_keys.get(f["key"], 0) > 0:
            old_keys[f["key"]] -= 1
            continue
        sev, msg = f["severity"], f["message"]
        mark_lines = [lines[k - 1].strip() for n in f["lines"] for k in (n, n - 1)
                      if 1 <= k <= len(lines) and MARKER in lines[k - 1]]
        if any(marked(lines, n) for n in f["lines"]):
            if any(m in before_marks for m in mark_lines) and after.count(MARKER) <= before.count(MARKER):
                continue  # the user's existing allowlist comment
            sev, msg = "medium", msg + " This edit also adds an ignore marker: confirm with the user."
        out.append((sev, f["category"], msg))
    if not out and after.count(MARKER) > before.count(MARKER):
        # a marker added on its own would silence the next edit's finding: the user decides that, not the model
        out.append(("medium", "allowlist-change", "this edit adds an llm-spend-guard ignore marker."))
    return out


def decide(found):
    if not found:
        return
    reason = " ".join(f"[{c}] {m}" for _, c, m in found)
    if MODE == "warn" or all(sev == "warn" for sev, _, _ in found):
        msg = "llm-spend-guard: " + reason
        print(json.dumps({"systemMessage": msg,
                          "hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": msg}}))
        return
    high = any(sev == "high" for sev, _, _ in found)
    decision = "deny" if (MODE == "block" and high) else "ask"
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision,
        "permissionDecisionReason": reason + FOOTER,
    }}))


def main():
    if MODE == "off":
        return
    try:
        event = json.load(sys.stdin)
    except ValueError:
        return
    if not isinstance(event, dict):
        return
    tool = event.get("tool_name", "")
    inp = event.get("tool_input") or {}
    if not isinstance(inp, dict):
        return
    if tool == "Bash":
        decide(bash_findings(s(inp.get("command"))))
        return
    if tool not in ("Write", "Edit", "MultiEdit"):
        return
    path = s(inp.get("file_path"))
    if not path:
        return
    root = os.environ.get("CLAUDE_PROJECT_DIR") or s(event.get("cwd")) or os.getcwd()
    if not os.path.isabs(path):
        path = os.path.join(root, path)
    try:
        rel = os.path.relpath(path, root)
    except ValueError:
        rel = path
    if rel.startswith(".."):
        rel = path
    if os.path.basename(path) == IGNORE_FILE:
        decide([("medium", "allowlist-change", "this edit changes what llm-spend-guard ignores (.spendguardignore).")])
        return
    if ignored(rel, load_ignore(root)) or not lang_of(path):
        return
    before = old_text(path)
    after = resulting_text(tool, inp, before)
    if len(after) > MAX_READ:
        return
    decide(file_findings(path, before, after, rel))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # never break the user's session because of the guard itself
        sys.stderr.write(f"llm-spend-guard: skipped ({type(e).__name__}: {e})\n")
        sys.exit(0)
