#!/usr/bin/env python3
"""missing-auth-guard scanner. Exit code 1 when something is found (use it in CI).

  python3 scan.py project [DIR]            scan a code base (default: current folder)
  python3 scan.py project DIR --json       same, JSON output
  python3 scan.py probe URL                call YOUR endpoint with no login: does it answer?
  python3 scan.py probe 'URL/{id}' --ids 1-5
                                           call it for several ids with no login: does it hand out
                                           other records? (max 20 ids, 1 request per id)
  python3 scan.py probe URL --header 'apikey: <anon key>'
                                           add a public header (e.g. the Supabase anon key) but
                                           still no user login

Only probe apps you own or are allowed to test.
"""
import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mag_lib import scan_tree  # noqa: E402

MAX_IDS = 20
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
FORBIDDEN_HEADERS = ("authorization", "cookie", "proxy-authorization")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: a redirect to /login means "protected", and following it would send our
    headers to whatever host the redirect names."""
    def redirect_request(self, *a, **k):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def secret_value(v):
    """True for keys that bypass RLS: sb_secret_..., or a JWT whose role is service_role."""
    if "sb_secret_" in v:
        return True
    for part in v.replace("Bearer ", "").split():
        bits = part.split(".")
        if len(bits) == 3:
            try:
                payload = json.loads(base64.urlsafe_b64decode(bits[1] + "=" * (-len(bits[1]) % 4)))
                if payload.get("role") == "service_role":
                    return True
            except (ValueError, TypeError):
                pass
    return False


def cmd_project(args):
    root = os.path.abspath(args.dir)
    findings, files = scan_tree(root)
    if args.json:
        print(json.dumps({"root": root, "files": files, "findings": findings}, indent=2))
    else:
        print(f"missing-auth-guard: scanned {files} files in {root}")
        if not findings:
            print("OK: no endpoint without a caller check found.")
        for f in findings:
            print(f"\n[{f['severity'].upper()}] {f['category']}  {f['path']}:{f['line']}\n  {f['message']}")
        if findings:
            high = sum(f["severity"] == "high" for f in findings)
            print(f"\n{len(findings)} finding(s), {high} high. Fix recipes: skills/auth-audit/SKILL.md")
    return 1 if findings else 0


def parse_ids(spec):
    ids = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part and part.replace("-", "").isdigit():
            a, b = part.split("-", 1)
            a, b = int(a), int(b)
            ids.extend(str(i) for i in range(a, min(b, a + MAX_IDS - 1) + 1))
        elif part:
            ids.append(part)
        if len(ids) >= MAX_IDS:
            break
    return ids[:MAX_IDS]


def call(url, headers, method, timeout):
    req = urllib.request.Request(url, method=method, headers={"User-Agent": "missing-auth-guard-probe/1.0", **headers})
    try:
        with OPENER.open(req, timeout=timeout) as r:
            return r.status, r.read(200_000)
    except urllib.error.HTTPError as e:
        return e.code, e.read(2000) if hasattr(e, "read") else b""
    except (urllib.error.URLError, OSError) as e:
        return None, str(e).encode()


def cmd_probe(args):
    method = args.method.upper()
    if method not in SAFE_METHODS:
        print(f"probe: only {', '.join(SAFE_METHODS)} are allowed (a {method} without a login could change real data).")
        return 2
    if not args.url.lower().startswith(("http://", "https://")):
        print("probe: only http:// and https:// URLs.")
        return 2
    headers = {}
    for h in args.header or []:
        k, _, v = h.partition(":")
        if k.strip().lower() in FORBIDDEN_HEADERS or secret_value(v):
            print("probe: refusing login headers and secret/service_role keys: the point is to call it WITHOUT a login.")
            return 2
        headers[k.strip()] = v.strip()
    urls = [args.url.replace("{id}", i) for i in parse_ids(args.ids)] if args.ids and "{id}" in args.url else [args.url]
    open_hits, errors = [], 0
    print(f"missing-auth-guard probe: {len(urls)} request(s), {method}, no Authorization, no cookies, no redirects followed")
    for u in urls:
        status, body = call(u, headers, method, args.timeout)
        size = len(body or b"")
        if status is None:
            verdict = "no answer"
            errors += 1
        elif 200 <= status < 300:
            verdict = "ANSWERS WITHOUT LOGIN"
        elif 300 <= status < 400:
            verdict = "redirected (likely to a login page: protected)"
        else:
            verdict = "refused (good)"
        print(f"  {status if status else '---'}  {size:>7} bytes  {verdict}  {u}")
        if status and 200 <= status < 300:
            open_hits.append((u, body))
    if not open_hits:
        if errors == len(urls):
            print("No answer from any URL: check the address.")
            return 2
        print("OK: every request without a login was refused or redirected.")
        return 0
    if len(urls) > 1:
        distinct = len({b for _, b in open_hits})
        print(f"\nFOUND: {len(open_hits)} of {len(urls)} ids answered without a login ({distinct} different bodies).")
        if distinct > 1:
            print("Different records come back for different ids: anyone can count through them (IDOR). "
                  "Check the caller and filter by owner on the server.")
    else:
        print("\nFOUND: this endpoint answers without a login. If it returns user or company data, add a caller check "
              "(or turn the Supabase JWT gateway back on).")
    return 1


def main(argv=None):
    p = argparse.ArgumentParser(prog="scan.py", description="Find endpoints in AI-built apps that never check who is calling.")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("project", help="scan a code base")
    a.add_argument("dir", nargs="?", default=".")
    a.add_argument("--json", action="store_true")
    b = sub.add_parser("probe", help="call your own endpoint without a login")
    b.add_argument("url")
    b.add_argument("--ids", help="e.g. 1-5 or 7,8,abc (replaces {id} in the URL; max 20)")
    b.add_argument("--header", action="append", help="extra public header, e.g. 'apikey: <anon key>'")
    b.add_argument("--method", default="GET")
    b.add_argument("--timeout", type=float, default=10)
    args = p.parse_args(argv)
    return cmd_project(args) if args.cmd == "project" else cmd_probe(args)


if __name__ == "__main__":
    sys.exit(main())
