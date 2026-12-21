#!/usr/bin/env python3
"""realtime-leak-guard scanner (python3 stdlib only, nothing leaves your machine).

  python3 scan.py project [folder] [--json]

Finds live-update code where the BROWSER decides what it receives (the Gemini chat-titles lesson):
  high    public-user-channel    Supabase Realtime per-user / per-chat channel without private: true
  high    client-chosen-room     socket.io / Flask-SocketIO room taken from the client, no access check
  high    public-pusher-channel  per-user Pusher channel that is not private- / presence-
  high    open-realtime-policy   policy on realtime.messages that allows `true`
  high    open-rules             Firebase rules anyone can read
  high    table-without-rls      a table the app listens to (postgres_changes) with no RLS in supabase/migrations
  medium  filter-not-access      postgres_changes filter on user / owner (RLS decides, not the filter)
  medium  broadcast-to-all       user data sent to every connected client
  medium  content-in-topic       a title / prompt / email inside a channel name
  medium  no-realtime-policy     private channels but no policy on realtime.messages

Exit code 1 when something high is found (works in CI), 0 otherwise.
The scanner cannot see dashboard settings ('Allow public access' in Supabase Realtime Settings): check them, then
run the three-browser test in the README.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rt_lib import scan_tree  # noqa: E402

ORDER = {"high": 0, "medium": 1, "low": 2}


def cmd_project(args):
    as_json = "--json" in args
    rest = [a for a in args if a != "--json"]
    root = rest[0] if rest else "."
    if not os.path.isdir(root):
        print(f"not a folder: {root}", file=sys.stderr)
        return 2
    findings, summary = scan_tree(root)
    findings.sort(key=lambda f: (ORDER.get(f["severity"], 9), f["file"], f["line"]))
    high = any(f["severity"] == "high" for f in findings)
    if as_json:
        print(json.dumps({"findings": findings, **summary}, indent=2))
        return 1 if high else 0
    print(f"realtime-leak-guard scan: {summary['root']}\n")
    print(f"Supabase channels: {summary['channels']} ({summary['private_channels']} private) · "
          f"live tables: {', '.join(summary['live_tables']) or 'none'} · "
          f"policies on realtime.messages: {summary['realtime_policies']}\n")
    if not findings:
        print("No findings in the code. Now check what the code cannot show:")
        print("  1. Supabase Dashboard > Realtime > Settings: 'Allow public access' is OFF.")
        print("  2. The three-browser test: owner, second account, signed out. Only the owner may receive the event.")
        return 0
    print(f"Findings ({len(findings)}):")
    for f in findings:
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        print(f"  [{f['severity'].upper():<6}] {f['category']:<21} {loc}\n           {f['message']}")
    print("\nFix recipes: skills/realtime-audit/SKILL.md · then run the three-browser test (README).")
    return 1 if high else 0


def main(argv):
    try:
        sys.stdout.reconfigure(errors="replace")  # Windows CI consoles (cp1252)
    except (AttributeError, ValueError):
        pass
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    if argv[1] == "project":
        return cmd_project(argv[2:])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
