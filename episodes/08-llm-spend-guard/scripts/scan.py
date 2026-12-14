#!/usr/bin/env python3
"""llm-spend-guard scanner (python3 stdlib only, nothing leaves your machine).

  python3 scan.py project [folder] [--json]

Lists every LLM call site (file:line, provider, output cap?, inside a loop?, behind a budget check?) and reports:
  high    unbounded-loop     an LLM call in a loop that never ends, with no visible stop
  high    unbounded-retries  retries around LLM calls with no limit
  high    no-app-budget      nothing in the code refuses calls when a daily / monthly budget is used up
  high    public-llm-key     an AI key behind NEXT_PUBLIC_ / VITE_ / EXPO_PUBLIC_ (anyone can spend on it)
  medium  no-output-cap      an LLM call with no max output tokens
  medium  no-rate-limit      an HTTP route that calls an LLM, in a project with no rate limiter

Exit code 1 when something high is found (works in CI), 0 otherwise. Key values are never printed.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from spend_lib import scan_tree  # noqa: E402

ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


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
    print(f"llm-spend-guard scan: {summary['root']}\n")
    sites = summary["call_sites"]
    if sites:
        w = max(30, *(len(f"{c['file']}:{c['line']}") for c in sites))
        print(f"LLM call sites ({len(sites)}):")
        print(f"  {'file:line':<{w}} {'provider':<10} {'output cap':<10} {'in loop':<8} budget check")
        for c in sites:
            loc = f"{c['file']}:{c['line']}"
            print(f"  {loc:<{w}} {c['provider']:<10} {c['output_cap']:<10} {('yes' if c['in_loop'] else 'no'):<8} "
                  f"{'yes' if c['budget_gate'] else 'no'}")
    else:
        print("LLM call sites: none found (OpenAI, Anthropic, Gemini / Vertex, Vercel AI SDK, LangChain, LiteLLM).")
    print()
    if not findings:
        print("No findings. Calls are capped, loops and retries are bounded, a budget check sits in front of the calls.")
        print("Still check the provider side: a hard spend cap, lowered quotas, and one test of the kill switch.")
        return 0
    print(f"Findings ({len(findings)}):")
    for f in findings:
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        print(f"  [{f['severity'].upper():<6}] {f['category']:<18} {loc}\n           {f['message']}")
    print("\nFix recipes: skills/spend-audit/SKILL.md  ·  app-side cap: recipes/spend_cap.py, recipes/spendCap.ts")
    return 1 if high else 0


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    if argv[1] == "project":
        return cmd_project(argv[2:])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
