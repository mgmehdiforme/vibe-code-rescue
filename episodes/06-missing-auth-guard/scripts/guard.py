#!/usr/bin/env python3
"""missing-auth-guard hook (PreToolUse on Write | Edit | MultiEdit).

Stops Claude Code from writing backend code that answers callers it never checked:
  high   (deny): edge function with `verify_jwt = false` / `--no-verify-jwt`; service_role key in an
                 endpoint with no caller check; a login/admin gate that only exists in browser code.
  medium (ask):  an API route that touches data with no caller check; a record loaded by an id from
                 the request with no owner filter (IDOR).

Only problems the edit ADDS are reported, so an old file does not block every small change.

Settings: AUTH_GUARD_MODE = block (default: high -> deny, medium -> ask) | ask (all ask) | warn | off
Allowlist: `.authguardignore` in the project root (globs), or the comment `auth-guard: public <reason>`
in a file (or on the config.toml line) for an endpoint you meant to leave open.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mag_lib import ignored, is_edge_function, key, load_ignore, middleware_protects_api, scan_text  # noqa: E402

MODE = os.environ.get("AUTH_GUARD_MODE", "block").lower()
FOOTER = (" (missing-auth-guard: mark an endpoint you meant to leave open with `auth-guard: public <reason>`,"
          " or set AUTH_GUARD_MODE=ask)")


def old_text(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return ""


def resulting_text(tool, inp, before):
    if tool == "Write":
        return inp.get("content", "")
    text = before
    edits = inp.get("edits") if tool == "MultiEdit" else [inp]
    for e in edits or []:
        old, new = e.get("old_string", ""), e.get("new_string", "")
        if old and old in text:
            text = text.replace(old, new) if e.get("replace_all") else text.replace(old, new, 1)
        else:
            text += "\n" + new
    return text


def main():
    if MODE == "off":
        return
    try:
        event = json.load(sys.stdin)
    except ValueError:
        return
    tool = event.get("tool_name", "")
    inp = event.get("tool_input", {}) or {}
    path = inp.get("file_path", "")
    if tool not in ("Write", "Edit", "MultiEdit") or not path:
        return
    root = os.environ.get("CLAUDE_PROJECT_DIR") or event.get("cwd") or os.getcwd()
    rel = os.path.relpath(path, root) if os.path.isabs(path) else path
    if ignored(rel, load_ignore(root)):
        return
    before = old_text(path)
    after = resulting_text(tool, inp, before)
    old_keys = {key(f) for f in scan_text(rel, before)}
    new = [f for f in scan_text(rel, after) if key(f) not in old_keys]
    if new and middleware_protects_api(root):
        new = [f for f in new if not (f["category"] == "route-no-auth" and not is_edge_function(rel))]
    if not new:
        return
    reason = " ".join(f"[{f['category']}] {rel}:{f['line']}: {f['message']}" for f in new) + FOOTER
    if MODE == "warn":
        print(json.dumps({"systemMessage": "missing-auth-guard: " + reason,
                          "hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": reason}}))
        return
    high = any(f["severity"] == "high" for f in new)
    decision = "deny" if (MODE == "block" and high) else "ask"
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision,
        "permissionDecisionReason": reason,
    }}))


if __name__ == "__main__":
    main()
