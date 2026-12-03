#!/usr/bin/env python3
"""react2keys-guard scanner (python3 stdlib only, nothing leaves your machine).

  python3 scan.py project [folder] [--json]   lockfiles + package.json: React2Shell versions (CVE-2025-55182);
                                              env files: the keys to rotate; public-prefixed secrets; keys in code;
                                              Dockerfiles that run as root.
  python3 scan.py host [authorized_keys ...]  on YOUR server: look for the React2Keys SSH key (IOC published by
                                              CloudSEK) and list every key that can log in.

Exit code 1 when something high is found (works in CI), 0 otherwise.
"""
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from r2k_lib import authorized_keys_report, scan_tree  # noqa: E402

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
    print(f"react2keys-guard scan: {summary['root']}\n")
    if summary["versions"]:
        print("Installed versions (from lockfiles):")
        for v in summary["versions"]:
            mark = "VULNERABLE" if v["vulnerable"] else "ok"
            print(f"  {v['package']}@{v['version']:<22} {mark:<10} {v['file']}")
    else:
        print("Installed versions: no lockfile with next / react-server-dom-* found.")
    if summary["static_export"]:
        print("  note: next.config uses output: 'export' (static files, no server to break into).")
    print()
    if summary["secrets"]:
        print("Server secrets in env files (rotate these if the app was ever vulnerable):")
        for sct in summary["secrets"]:
            tag = "AI " if sct["ai"] else "   "
            print(f"  {tag}{sct['name']:<34} {sct['kind']:<26} {sct['masked']:<22} {sct['file']}:{sct['line']}")
        print()
    if not findings:
        print("No findings. Patched versions, no public-prefixed secrets, no keys in code.")
        return 0
    print(f"Findings ({len(findings)}):")
    for f in findings:
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        print(f"  [{f['severity'].upper():<6}] {f['category']:<18} {loc}\n           {f['message']}")
    print("\nFix recipes: skills/keys-audit/SKILL.md  ·  advisory: https://github.com/advisories/GHSA-9qr9-h5gf-34mp")
    return 1 if high else 0


def default_key_files():
    cands = [os.path.expanduser("~/.ssh/authorized_keys"), os.path.expanduser("~/.ssh/authorized_keys2"),
             "/root/.ssh/authorized_keys"]
    cands += glob.glob("/home/*/.ssh/authorized_keys")
    seen, out = set(), []
    for c in cands:
        r = os.path.realpath(c)
        if r not in seen and os.path.isfile(c):
            seen.add(r)
            out.append(c)
    return out


def cmd_host(args):
    files = args or default_key_files()
    if not files:
        print("No authorized_keys files found (or not readable). Run on the server, with sudo to see other users.")
        return 0
    hit = False
    for path in files:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError as e:
            print(f"{path}: cannot read ({e.strerror}); try sudo")
            continue
        ioc, keys = authorized_keys_report(text)
        print(f"{path}: {len(keys)} key(s)")
        for ktype, comment in keys:
            print(f"    {ktype:<26} {comment}")
        if ioc:
            hit = True
            print("    !! the React2Keys SSH key (CloudSEK IOC) is in this file: this server is compromised.\n"
                  "       Remove the line, rotate every secret the server held, review cron jobs and SSH logins.")
    if not hit:
        print("\nThe React2Keys SSH key was not found. Check that you recognise every key listed above.")
    return 1 if hit else 0


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    if argv[1] == "project":
        return cmd_project(argv[2:])
    if argv[1] == "host":
        return cmd_host(argv[2:])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
