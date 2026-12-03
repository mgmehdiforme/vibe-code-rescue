#!/usr/bin/env python3
"""react2keys-guard hook (PreToolUse on Bash | Write | Edit | MultiEdit).

Stops Claude Code from putting an app back in the React2Keys blast radius:
  high   (deny): installing or pinning a next / react-server-dom-* version in the React2Shell range
                 (CVE-2025-55182); a NEXT_PUBLIC_/VITE_/... variable that carries a secret (it ships to
                 every browser); a literal provider key (sk-ant-, sk-proj-, AIza..., AKIA...) written into code.
  medium (ask):  a version range whose floor is inside the vulnerable range; a version below the latest patch for
                 its line; any change to .r2kignore; a finding next to an ignore marker added by the same edit.

Only problems the edit ADDS are reported. .env files may hold server keys (that is where they belong),
but public-prefixed secrets in them are still blocked.

Settings: R2K_GUARD_MODE = block (default) | ask | warn | off. Allowlist (for the user): `.r2kignore` (globs) in
the project root, or the comment `r2k-guard: ignore <reason>` on the line (or the line above) of a finding. A marker
that arrives in the same edit as the finding only turns a block into a question.
"""
import json
import os
import re
import shlex
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from r2k_lib import (DOC_EXT, ENV_RX, advisory_for, check_version, follow_up_patch, ignored,  # noqa: E402
                     literal_keys, load_ignore, package_json_deps, public_secret_names, range_base)

MODE = os.environ.get("R2K_GUARD_MODE", "block").lower()
# No bypass instructions here on purpose: the model reads this text, and only the user should allowlist.
FOOTER = " (react2keys-guard: if this is intentional, ask the user how they want to handle it.)"
MARKER = "r2k-guard: ignore"
MANAGERS = {"npm", "pnpm", "yarn", "bun", "npx", "pnpx", "bunx"}
PREFIX_WORDS = {"sudo", "exec", "time", "command", "env", "nohup"}
SEPARATORS = {";", "&&", "||", "|", "&", "(", ")", ";;", "|&"}
MAX_READ = 2_000_000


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


def _spec_targets(tok):
    """`next@15.2.3`, `create-next-app@15.2.3`, `alias@npm:next@15.2.3` -> [("next", "15.2.3")]."""
    tok = tok.strip("'\"")
    if "@npm:" in tok:
        tok = tok.split("@npm:", 1)[1]
    m = re.match(r"^(next|react-server-dom-(?:webpack|turbopack|parcel)|create-next-app|next-app)@(.+)$", tok)
    if not m:
        return []
    pkg = "next" if m.group(1) in ("create-next-app", "next-app") else m.group(1)
    return [(pkg, m.group(2), tok)]


def bash_findings(cmd):
    """React2Shell versions in an npm / pnpm / yarn / bun install, add, up, create or npx command."""
    out = []
    for seg in _segments(cmd):
        i = 0
        while i < len(seg) and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", seg[i]) or seg[i] in PREFIX_WORDS):
            i += 1
        if i >= len(seg) or os.path.basename(seg[i]) not in MANAGERS:
            continue
        for tok in seg[i + 1:]:
            for pkg, spec, shown in _spec_targets(tok):
                rb = range_base(spec)
                if not rb:
                    continue
                op, base = rb
                fixed = check_version(pkg, base)
                if fixed and op in ("", "="):
                    out.append(("high", "vulnerable-version",
                                f"`{shown}` installs a version in the React2Shell range (CVE-2025-55182, CVSS 10: one "
                                f"unauthenticated request runs code on your server). Use {pkg}@{fixed} or later, "
                                f"ideally the latest patch for its line ({advisory_for(pkg)})."))
                elif fixed:
                    out.append(("medium", "unlocked-range",
                                f"`{shown}` allows versions from {base}, inside the React2Shell range; an existing "
                                f"lockfile can keep one. Use {pkg}@^{fixed} or later."))
                elif op in ("", "=") and follow_up_patch(pkg, base):
                    out.append(("medium", "outdated-patch",
                                f"`{shown}` is safe from React2Shell but older than {follow_up_patch(pkg, base)}, the "
                                f"latest patch for its line (follow-up denial-of-service and source-exposure CVEs)."))
    if out and MARKER in cmd:
        out = [("medium", c, m + " The command carries an ignore marker: confirm with the user.") for _, c, m in out]
    return out


def text_findings(rel, text):
    """[(severity, category, message, dedupe_key, line)] for a file's full text (line 0 = whole file)."""
    out = []
    base = os.path.basename(rel)
    if base == "package.json":
        for pkg, spec in package_json_deps(text).items():
            rb = range_base(spec)
            if not rb:
                continue
            fixed = check_version(pkg, rb[1])
            if fixed and rb[0] in ("", "="):
                out.append(("high", "vulnerable-version",
                            f"package.json pins {pkg} to {rb[1]}, in the React2Shell range (CVE-2025-55182). "
                            f"Use {fixed} or later, ideally the latest patch for its line ({advisory_for(pkg)}).",
                            ("pin", pkg, spec), 0))
            elif fixed:
                out.append(("medium", "unlocked-range",
                            f"package.json allows {pkg} \"{spec}\": its floor is inside the React2Shell range, and an "
                            f"old lockfile can keep it there. Raise it to \"^{fixed}\" or later.", ("range", pkg, spec), 0))
            elif rb[0] in ("", "=") and follow_up_patch(pkg, rb[1]):
                out.append(("medium", "outdated-patch",
                            f"package.json pins {pkg} to {rb[1]}: safe from React2Shell but below "
                            f"{follow_up_patch(pkg, rb[1])}, the latest patch for its line.", ("old", pkg, spec), 0))
        # package.json can also hold keys (scripts, config)
    if not base.lower().endswith(DOC_EXT):
        for name, line in public_secret_names(text):
            out.append(("high", "public-secret",
                        f"{name} (line {line}) has a public prefix, so the build ships its value to every browser. "
                        f"Keep the key server-side (no NEXT_PUBLIC_/VITE_ prefix) and call the provider from a server route.",
                        ("pub", name), line))
    if not ENV_RX.match(base):
        for label, masked, line, kid in literal_keys(text, with_id=True):
            out.append(("high", "hardcoded-key",
                        f"a {label} ({masked}, line {line}) is written into {rel}. Keys in files end up in git history "
                        f"and in every copy of the repo. Put it in a server env var and rotate it.",
                        ("lit", label, kid), line))
    return out


def _marked(lines, line):
    """True if `line` (1-based) or the line above carries the ignore marker."""
    for n in (line, line - 1):
        if 1 <= n <= len(lines) and MARKER in lines[n - 1]:
            return True
    return False


def file_findings(rel, before, after):
    old_keys = {f[3] for f in text_findings(rel, before)}
    before_marks = {l.strip() for l in before.splitlines() if MARKER in l}
    lines = after.splitlines()
    out = []
    for sev, cat, msg, k, line in text_findings(rel, after):
        if k in old_keys:
            continue
        if line and _marked(lines, line):
            mark_lines = [lines[n - 1].strip() for n in (line, line - 1) if 1 <= n <= len(lines) and MARKER in lines[n - 1]]
            if any(m in before_marks for m in mark_lines):
                continue  # the user's existing allowlist comment
            sev, msg = "medium", msg + " This edit also adds an ignore marker: confirm with the user."
        out.append((sev, cat, msg))
    return out


def decide(found):
    if not found:
        return
    reason = " ".join(f"[{c}] {m}" for _, c, m in found) + FOOTER
    if MODE == "warn":
        print(json.dumps({"systemMessage": "react2keys-guard: " + reason,
                          "hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": reason}}))
        return
    high = any(sev == "high" for sev, _, _ in found)
    decision = "deny" if (MODE == "block" and high) else "ask"
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision,
        "permissionDecisionReason": reason,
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
        cmd = s(inp.get("command"))
        found = bash_findings(cmd)
        if re.search(r"\.r2kignore\b", cmd) and re.search(r">|tee\b|sed\s+-i|cp\b|mv\b", cmd):
            found.append(("medium", "allowlist-change", "this command changes what react2keys-guard ignores (.r2kignore)."))
        decide(found)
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
    if ignored(rel, load_ignore(root)):
        return
    if os.path.basename(path) == ".r2kignore":
        decide([("medium", "allowlist-change", "this edit changes what react2keys-guard ignores (.r2kignore).")])
        return
    before = old_text(path)
    after = resulting_text(tool, inp, before)
    decide(file_findings(rel, before, after))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # never break the user's session because of the guard itself
        sys.stderr.write(f"react2keys-guard: skipped ({type(e).__name__}: {e})\n")
        sys.exit(0)
