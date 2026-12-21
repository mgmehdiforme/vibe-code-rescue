#!/usr/bin/env python3
"""realtime-leak-guard hook (PreToolUse on Write | Edit | MultiEdit).

Stops Claude Code from writing live updates that anyone can receive (the Gemini chat-titles lesson: the user ID in
a subscription is a filter, not an access check):
  high   (deny): a per-user Supabase Realtime channel without `private: true`; a socket.io / Flask-SocketIO room the
                 client named, joined with no access check; a per-user public Pusher channel; an RLS policy on
                 realtime.messages that allows `true`; Firebase rules that let anyone read.
  medium (ask):  a postgres_changes `filter` on user / owner (RLS decides, not the filter); user data sent to every
                 socket (io.emit); content (title, prompt, email) in a channel name; any change to
                 .realtimeguardignore; an ignore marker added in the same edit as a finding.

Only problems the edit ADDS are reported (before and after are compared).
Settings: REALTIME_LEAK_GUARD_MODE = block (default) | ask | warn | off. Allowlist (for the user):
`.realtimeguardignore` (globs) in the project root, or `realtime-guard: ignore <reason>` on the line or the line above.
"""
import json
import os
import sys


sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
IGNORE_FILE, MARKER = ".realtimeguardignore", "realtime-guard: ignore"

MODE = os.environ.get("REALTIME_LEAK_GUARD_MODE", "block").lower()
# No bypass instructions here on purpose: the model reads this text, and only the user should allowlist.
FOOTER = " (realtime-leak-guard: if this is intentional, ask the user how they want to handle it.)"
MAX_READ = 1_000_000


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


def file_findings(path, before, after):
    lang = lang_of(path)
    if not lang:
        return []
    old_keys = {}
    for f in analyze(before, lang) if before else []:
        old_keys[f["key"]] = old_keys.get(f["key"], 0) + 1
    before_marks = {l.strip() for l in before.splitlines() if MARKER in l}
    before_lines = {l.strip() for l in before.splitlines()}
    lines = after.splitlines()
    out = []
    for f in analyze(after, lang):
        if old_keys.get(f["key"], 0) > 0:
            old_keys[f["key"]] -= 1
            continue
        sev, msg = f["severity"], f["message"]
        if marked(lines, f["line"]):
            marks = [lines[k - 1].strip() for k in (f["line"], f["line"] - 1)
                     if 1 <= k <= len(lines) and MARKER in lines[k - 1]]
            covered = lines[f["line"] - 1].strip() if 1 <= f["line"] <= len(lines) else ""
            unchanged = covered in before_lines
            if any(m in before_marks for m in marks) and unchanged and after.count(MARKER) <= before.count(MARKER):
                continue  # the user's existing allowlist comment, on a line that did not change
            sev, msg = "medium", msg + " This edit also adds an ignore marker: confirm with the user."
        out.append((sev, f["category"], msg))
    if not out and after.count(MARKER) > before.count(MARKER):
        out.append(("medium", "allowlist-change", "this edit adds a realtime-leak-guard ignore marker."))
    return out


def decide(found):
    if not found:
        return
    reason = " ".join(f"[{c}] {m}" for _, c, m in found)
    if MODE == "warn":
        msg = "realtime-leak-guard: " + reason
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
    global analyze, ignored, lang_of, load_ignore, marked
    from rt_lib import analyze, ignored, lang_of, load_ignore, marked  # inside the safety net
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
        cmd = s(inp.get("command"))
        if IGNORE_FILE in cmd or MARKER in cmd:
            decide([("medium", "allowlist-change", "this command changes what realtime-leak-guard ignores "
                                                   "(.realtimeguardignore or an ignore marker).")])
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
        decide([("medium", "allowlist-change", "this edit changes what realtime-leak-guard ignores (.realtimeguardignore).")])
        return
    if ignored(rel, load_ignore(root)) or not lang_of(path):
        return
    before = old_text(path)
    after = resulting_text(tool, inp, before)
    if len(after) > MAX_READ:
        return
    decide(file_findings(path, before, after))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # never break the user's session because of the guard itself
        sys.stderr.write(f"realtime-leak-guard: skipped ({type(e).__name__}: {e})\n")
        sys.exit(0)
