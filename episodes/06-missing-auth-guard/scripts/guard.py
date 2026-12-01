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
from mag_lib import functions_dir_for, ignored, is_edge_function, key, load_ignore, middleware_protects_api, scan_text  # noqa: E402

MODE = os.environ.get("AUTH_GUARD_MODE", "block").lower()
FOOTER = (" (missing-auth-guard: mark an endpoint you meant to leave open with `auth-guard: public <reason>`,"
          " or set AUTH_GUARD_MODE=ask)")


def old_text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except (OSError, ValueError):
        return ""


def s(v):
    return v if isinstance(v, str) else ""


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
    path = s(inp.get("file_path")) if isinstance(inp, dict) else ""
    if tool not in ("Write", "Edit", "MultiEdit") or not path:
        return
    root = os.environ.get("CLAUDE_PROJECT_DIR") or s(event.get("cwd")) or os.getcwd()
    if not os.path.isabs(path):
        path = os.path.join(root, path)
    try:
        rel = os.path.relpath(path, root)
    except ValueError:  # Windows: different drive
        rel = path
    if rel.startswith(".."):
        rel = path
    if ignored(rel, load_ignore(root)):
        return
    before = old_text(path)
    after = resulting_text(tool, inp, before)
    fdir = functions_dir_for(path) if os.path.basename(path) == "config.toml" else None
    old_keys = {key(f) for f in scan_text(rel, before, fdir)}
    new = [f for f in scan_text(rel, after, fdir) if key(f) not in old_keys]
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
    try:
        main()
    except Exception as e:  # never break the user's session because of the guard itself
        sys.stderr.write(f"missing-auth-guard: skipped ({type(e).__name__}: {e})\n")
        sys.exit(0)
