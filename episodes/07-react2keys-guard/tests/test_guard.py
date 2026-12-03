#!/usr/bin/env python3
"""Tests for react2keys-guard. Run: python3 tests/test_guard.py"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
FIX = os.path.join(HERE, "fixtures")
sys.path.insert(0, SCRIPTS)
from r2k_lib import (IOC_SSH_KEY, authorized_keys_report, check_version, dockerfile_runs_as_root,  # noqa: E402
                     env_secrets, literal_keys, lock_versions, public_secret_names, range_base, scan_tree)

# built at runtime so no key-shaped string sits in the repo as a literal
ANT = "sk-ant-" + "api03-" + "Qw7Rt2Yu8Io3Pa9Sd4Fg6Hj1Kl5Zx0Cv"
OAI = "sk-" + "proj-" + "Dm9vQx2LrT7hYw4KcN1sFb8ZaJ3uEo6GiPq5VtXy"
AWS = "AKIA" + "Q3EGRT7HYW4KCN1S"


def run_hook(event, env=None, cwd=None):
    e = dict(os.environ)
    e.pop("R2K_GUARD_MODE", None)
    e.pop("CLAUDE_PROJECT_DIR", None)
    e.update(env or {})
    r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "guard.py")], input=json.dumps(event),
                       capture_output=True, text=True, env=e, cwd=cwd)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout) if r.stdout.strip() else None


def decision(out):
    return out and out.get("hookSpecificOutput", {}).get("permissionDecision")


def run_scan(*args):
    r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "scan.py"), *args], capture_output=True, text=True,
                       timeout=60)
    return r.returncode, r.stdout + r.stderr


class Versions(unittest.TestCase):
    def test_next_ranges(self):
        vuln = {"14.3.0-canary.77": "15.0.5", "15.0.0": "15.0.5", "15.0.4": "15.0.5", "15.1.0": "15.1.9",
                "15.1.8": "15.1.9", "15.2.3": "15.2.6", "15.2.5": "15.2.6", "15.3.0-canary.3": "15.3.6",
                "15.3.5": "15.3.6", "15.4.7": "15.4.8", "15.5.6": "15.5.7", "16.0.0": "16.0.7",
                "16.0.6": "16.0.7", "16.0.0-canary.1": "16.0.7", "15.0.0-rc.1": "15.0.5",
                "15.6.0-canary.57": "15.6.0-canary.58", "16.1.0-canary.11": "16.1.0-canary.12"}
        for v, fixed in vuln.items():
            self.assertEqual(check_version("next", v), fixed, v)
        for v in ("14.2.30", "14.3.0-canary.76", "15.0.5", "15.1.9", "15.2.6", "15.3.6", "15.4.8", "15.5.7",
                  "16.0.7", "16.1.0", "13.5.6", "15.6.0-canary.58", "16.1.0-canary.12", "garbage", "", "^15.2.3"):
            self.assertIsNone(check_version("next", v), v)

    def test_react_server_dom(self):
        for pkg in ("react-server-dom-webpack", "react-server-dom-turbopack", "react-server-dom-parcel"):
            self.assertEqual(check_version(pkg, "19.0.0"), "19.0.1")
            self.assertEqual(check_version(pkg, "19.1.0"), "19.1.2")
            self.assertEqual(check_version(pkg, "19.1.1"), "19.1.2")
            self.assertEqual(check_version(pkg, "19.2.0"), "19.2.1")
            for ok in ("19.0.1", "19.1.2", "19.2.1", "18.3.1", "19.3.0"):
                self.assertIsNone(check_version(pkg, ok), ok)
        self.assertIsNone(check_version("react", "19.0.0"))

    def test_follow_up_patch(self):
        from r2k_lib import follow_up_patch
        self.assertEqual(follow_up_patch("next", "15.2.6"), "15.2.9")
        self.assertEqual(follow_up_patch("next", "16.0.7"), "16.0.11")
        self.assertEqual(follow_up_patch("next", "14.2.30"), "14.2.35")
        self.assertEqual(follow_up_patch("next", "13.4.19"), "14.2.35")
        self.assertEqual(follow_up_patch("next", "15.6.0-canary.58"), "15.6.0-canary.60")
        for v in ("15.2.9", "15.5.10", "16.1.5", "16.2.0", "13.2.0", "15.2.3", "14.2.35"):
            self.assertIsNone(follow_up_patch("next", v), v)
        self.assertIsNone(follow_up_patch("react-server-dom-webpack", "19.0.1"))

    def test_range_base(self):
        self.assertEqual(range_base("^15.2.3"), ("^", "15.2.3"))
        self.assertEqual(range_base("~15.2.3"), ("~", "15.2.3"))
        self.assertEqual(range_base("15.2.3"), ("", "15.2.3"))
        self.assertEqual(range_base("npm:next@15.2.3"), ("", "15.2.3"))
        for x in ("latest", "15", "^15", "github:vercel/next.js", "15.x", ">=15 <16"):
            self.assertIsNone(range_base(x), x)


class Lockfiles(unittest.TestCase):
    def test_package_lock_v3_nested(self):
        t = json.dumps({"packages": {"": {}, "node_modules/next": {"version": "15.2.3"},
                                     "node_modules/foo/node_modules/react-server-dom-webpack": {"version": "19.1.0"}}})
        self.assertEqual(sorted(lock_versions("package-lock.json", t)),
                         [("next", "15.2.3"), ("react-server-dom-webpack", "19.1.0")])

    def test_package_lock_v1(self):
        t = json.dumps({"lockfileVersion": 1, "dependencies": {"next": {"version": "15.1.0",
                        "dependencies": {"react-server-dom-turbopack": {"version": "19.0.0"}}}}})
        self.assertEqual(sorted(lock_versions("package-lock.json", t)),
                         [("next", "15.1.0"), ("react-server-dom-turbopack", "19.0.0")])

    def test_pnpm(self):
        v9 = ("lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      next:\n        specifier: 15.2.3\n"
              "        version: 15.2.3(react-dom@19.0.0(react@19.0.0))(react@19.0.0)\npackages:\n  next@15.2.3:\n"
              "    resolution: {integrity: sha512-x}\nsnapshots:\n  next@15.2.3(react-dom@19.0.0(react@19.0.0))(react@19.0.0):\n"
              "    dependencies:\n      react: 19.0.0\n")
        self.assertEqual(lock_versions("pnpm-lock.yaml", v9), [("next", "15.2.3")])
        v5 = "packages:\n  /next/16.0.3:\n    resolution: {integrity: sha512-y}\n"
        self.assertEqual(lock_versions("pnpm-lock.yaml", v5), [("next", "16.0.3")])

    def test_yarn(self):
        classic = 'next@^15.2.0, next@^15.2.3:\n  version "15.2.3"\n  resolved "https://x"\n\nreact@19.0.0:\n  version "19.0.0"\n'
        self.assertEqual(lock_versions("yarn.lock", classic), [("next", "15.2.3")])
        berry = '"next@npm:^16.0.0":\n  version: 16.0.6\n  resolution: "next@npm:16.0.6"\n'
        self.assertEqual(lock_versions("yarn.lock", berry), [("next", "16.0.6")])

    def test_bun(self):
        t = '{\n  "packages": {\n    "next": ["next@15.5.6", "", {}, "sha512-z"],\n    "react": ["react@19.1.0"]\n  }\n}'
        self.assertEqual(lock_versions("bun.lock", t), [("next", "15.5.6")])


class Secrets(unittest.TestCase):
    def test_public_prefix(self):
        t = ("NEXT_PUBLIC_OPENAI_API_KEY=x\nVITE_GEMINI_API_KEY=y\nNEXT_PUBLIC_SUPABASE_ANON_KEY=z\n"
             "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk\nNEXT_PUBLIC_SUPABASE_URL=https://a.supabase.co\n"
             "EXPO_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=s\nNEXT_PUBLIC_SITE_URL=https://x\nNEXT_PUBLIC_GA_MEASUREMENT_ID=G-1\n")
        names = [n for n, _ in public_secret_names(t)]
        self.assertEqual(names, ["NEXT_PUBLIC_OPENAI_API_KEY", "VITE_GEMINI_API_KEY",
                                 "EXPO_PUBLIC_SUPABASE_SERVICE_ROLE_KEY"])

    def test_env_secrets(self):
        t = (f"# comment\nexport OPENAI_API_KEY=\"{OAI}\"\nANTHROPIC_API_KEY=\nGEMINI_API_KEY=your-key-here\n"
             "DATABASE_URL=postgres://localhost:5432/app\nREDIS_URL=redis://:pw@cache:6379\n"
             "NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJ\nSTRIPE_PUBLISHABLE_KEY=pk_live_x\nOPENAI_MODEL=gpt-5\n"
             "JWT_SECRET=s3cr3t-value-123\nPORT=3000\n")
        got = {n: k for n, _, k, _ in env_secrets(t)}
        self.assertEqual(got, {"OPENAI_API_KEY": "OpenAI API key", "REDIS_URL": "secret", "JWT_SECRET": "secret"})

    def test_mask_never_prints_key(self):
        for _, masked, _, _ in env_secrets(f"OPENAI_API_KEY={OAI}\n"):
            self.assertNotIn(OAI[8:], masked)

    def test_literal_keys(self):
        labels = [l for l, _, _ in literal_keys(f'const a = "{ANT}";\nconst b = "{AWS}";\n')]
        self.assertEqual(sorted(labels), ["AWS access key id", "Anthropic API key"])
        self.assertEqual(literal_keys('const k = "sk-ant-api03-example-not-a-real-key-000000";'), [])
        self.assertEqual(literal_keys('const k = process.env.OPENAI_API_KEY;'), [])
        self.assertEqual(literal_keys("const KEY = 'sk-proj-test" + "abcdefghijklmnopqrstuvwxyz12';"), [])


class HostChecks(unittest.TestCase):
    def test_dockerfile(self):
        self.assertTrue(dockerfile_runs_as_root("FROM node:22\nCMD npm start\n"))
        self.assertTrue(dockerfile_runs_as_root("FROM node:22\nUSER node\nFROM node:22\nCMD x\n"))
        self.assertTrue(dockerfile_runs_as_root("FROM node:22\nUSER root\n"))
        self.assertFalse(dockerfile_runs_as_root("FROM node:22 AS b\nRUN x\nFROM node:22\nUSER node:node\n"))
        self.assertFalse(dockerfile_runs_as_root("FROM gcr.io/distroless/nodejs22-debian12:nonroot\nCMD [\"s.js\"]\n"))

    def test_is_dockerfile(self):
        from r2k_lib import is_dockerfile
        for f in ("Dockerfile", "Dockerfile.prod", "web.dockerfile", "Containerfile"):
            self.assertTrue(is_dockerfile(f), f)
        for f in ("dockerfile.js", "Dockerfile.md", "docker-compose.yml", "dockerfile.ts"):
            self.assertFalse(is_dockerfile(f), f)

    def test_authorized_keys(self):
        clean = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc me@laptop\n# old\nfrom=\"10.0.0.1\" ssh-rsa AAAAB3x deploy\n"
        ioc, keys = authorized_keys_report(clean)
        self.assertFalse(ioc)
        self.assertEqual(keys, [("ssh-ed25519", "me@laptop"), ("ssh-rsa", "deploy")])
        ioc, keys = authorized_keys_report(clean + f"ssh-ed25519 {IOC_SSH_KEY} bluelocale-foothold\n")
        self.assertTrue(ioc)
        self.assertEqual(len(keys), 3)


class ScanFixtures(unittest.TestCase):
    def test_vulnerable_app(self):
        findings, summary = scan_tree(os.path.join(FIX, "vulnerable-app"))
        cats = sorted(f["category"] for f in findings)
        self.assertEqual(cats, ["hardcoded-key", "public-secret", "public-secret", "rotate-list", "runs-as-root",
                                "vulnerable-version", "vulnerable-version"])
        self.assertTrue(summary["vulnerable"])
        self.assertEqual(sorted(s["name"] for s in summary["secrets"]),
                         ["DATABASE_URL", "OPENAI_API_KEY", "STRIPE_SECRET_KEY"])
        rot = [f for f in findings if f["category"] == "rotate-list"][0]
        self.assertEqual(rot["severity"], "high")
        self.assertEqual(sum(1 for f in findings if f["severity"] == "high"), 6)

    def test_fixed_app(self):
        findings, summary = scan_tree(os.path.join(FIX, "fixed-app"))
        self.assertEqual(findings, [])
        self.assertFalse(summary["vulnerable"])

    def test_unlocked_range_and_info_rotate(self):
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, "package.json"), "w") as f:
                json.dump({"dependencies": {"next": "^15.2.3"}}, f)
            with open(os.path.join(d, ".env.production"), "w") as f:
                f.write(f"ANTHROPIC_API_KEY={ANT}\n")
            findings, _ = scan_tree(d)
            got = {(f["category"], f["severity"]) for f in findings}
            self.assertEqual(got, {("unlocked-range", "medium"), ("rotate-list", "info")})
            # a lockfile with a patched version answers the question: no range warning
            with open(os.path.join(d, "package-lock.json"), "w") as f:
                json.dump({"packages": {"node_modules/next": {"version": "15.2.6"}}}, f)
            findings, _ = scan_tree(d)
            self.assertEqual({f["category"] for f in findings}, {"rotate-list", "outdated-patch"})
            with open(os.path.join(d, "package-lock.json"), "w") as f:
                json.dump({"packages": {"node_modules/next": {"version": "15.2.9"}}}, f)
            findings, _ = scan_tree(d)
            self.assertEqual({f["category"] for f in findings}, {"rotate-list"})
        finally:
            shutil.rmtree(d)

    def test_skips_node_modules_and_ignore(self):
        d = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(d, "node_modules", "x"))
            with open(os.path.join(d, "node_modules", "x", "k.js"), "w") as f:
                f.write(f'"{ANT}"')
            os.makedirs(os.path.join(d, "scripts"))
            with open(os.path.join(d, "scripts", "seed.js"), "w") as f:
                f.write(f'"{AWS}"')
            self.assertEqual(len(scan_tree(d)[0]), 1)
            with open(os.path.join(d, ".r2kignore"), "w") as f:
                f.write("scripts/*\n")
            self.assertEqual(scan_tree(d)[0], [])
        finally:
            shutil.rmtree(d)

    def test_monorepo_github_and_bad_lockfiles(self):
        d = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(d, "apps", "web"))
            with open(os.path.join(d, "package-lock.json"), "w") as f:
                json.dump({"packages": {"node_modules/next": {"version": "15.5.10"}}}, f)
            with open(os.path.join(d, "apps", "web", "package.json"), "w") as f:
                json.dump({"dependencies": {"next": "^15.2.3"}}, f)
            os.makedirs(os.path.join(d, ".github", "workflows"))
            with open(os.path.join(d, ".github", "workflows", "deploy.yml"), "w") as f:
                f.write(f"env:\n  KEY: {ANT}\n")
            os.makedirs(os.path.join(d, "old"))
            with open(os.path.join(d, "old", "package-lock.json"), "w") as f:
                f.write("[]")
            with open(os.path.join(d, "bun.lockb"), "wb") as f:
                f.write(b"\x00bun")
            findings, _ = scan_tree(d)
            self.assertEqual(sorted(f["category"] for f in findings), ["binary-lockfile", "hardcoded-key"])
        finally:
            shutil.rmtree(d)

    def test_cli(self):
        code, out = run_scan("project", os.path.join(FIX, "vulnerable-app"))
        self.assertEqual(code, 1)
        self.assertIn("next@15.2.3", out)
        self.assertIn("VULNERABLE", out)
        self.assertNotIn(OAI[10:], out)  # keys are masked
        code, out = run_scan("project", os.path.join(FIX, "fixed-app"))
        self.assertEqual(code, 0, out)
        code, out = run_scan("project", os.path.join(FIX, "vulnerable-app"), "--json")
        self.assertEqual(code, 1)
        self.assertTrue(json.loads(out)["vulnerable"])

    def test_cli_host(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "authorized_keys")
            with open(p, "w") as f:
                f.write("ssh-ed25519 AAAAC3Nzabc me@laptop\n")
            code, out = run_scan("host", p)
            self.assertEqual(code, 0, out)
            self.assertIn("me@laptop", out)
            with open(p, "a") as f:
                f.write(f"ssh-ed25519 {IOC_SSH_KEY} x\n")
            code, out = run_scan("host", p)
            self.assertEqual(code, 1)
            self.assertIn("compromised", out)
        finally:
            shutil.rmtree(d)


class Hook(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def bash(self, cmd, **kw):
        return run_hook({"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": self.d}, **kw)

    def write(self, rel, content, **kw):
        return run_hook({"tool_name": "Write", "cwd": self.d,
                         "tool_input": {"file_path": os.path.join(self.d, rel), "content": content}}, **kw)

    def test_bash_install(self):
        for cmd in ("npm install next@15.2.3", "pnpm add next@16.0.6 react@19.2.0", "yarn add react-server-dom-webpack@19.1.0",
                    "bun add next@15.5.6", "npm i -E 'next@15.1.0'", "npm i next@15.2.3;", "npm i next@15.2.3&&ls",
                    "npx create-next-app@15.2.3 app", "npm create next-app@15.2.3", "npm i web@npm:next@15.2.3",
                    "FOO=1 pnpm add next@15.2.3", "sudo npm i next@15.2.3 --save-exact"):
            self.assertEqual(decision(self.bash(cmd)), "deny", cmd)
        self.assertEqual(decision(self.bash("npm install next@15.2.6")), "ask")
        for cmd in ("npm i next@^15.2.3", "cd web && npm install next@~15.4.7"):
            self.assertEqual(decision(self.bash(cmd)), "ask", cmd)
        for cmd in ("npm install next@15.2.9", "pnpm add next@latest", "npm install next", "echo next@15.2.3",
                    "npm install next@16.1.5", "npm install next@16.2.0", "git commit -m 'npm: bump next@15.2.3'", "git commit -m 'bump next@15.2.3 -> 15.2.6'", "ls"):
            self.assertIsNone(self.bash(cmd), cmd)

    def test_bash_modes(self):
        self.assertEqual(decision(self.bash("npm i next@15.2.3", env={"R2K_GUARD_MODE": "ask"})), "ask")
        self.assertIsNone(self.bash("npm i next@15.2.3", env={"R2K_GUARD_MODE": "off"}))
        out = self.bash("npm i next@15.2.3", env={"R2K_GUARD_MODE": "warn"})
        self.assertIn("systemMessage", out)
        # a marker in the command never silently passes: it becomes a question for the user
        self.assertEqual(decision(self.bash("npm i next@15.2.3  # r2k-guard: ignore pinned for a repro")), "ask")
        self.assertEqual(decision(self.bash("echo 'x/*' >> .r2kignore")), "ask")

    def test_package_json(self):
        out = self.write("package.json", json.dumps({"dependencies": {"next": "15.2.3"}}))
        self.assertEqual(decision(out), "deny")
        self.assertIn("15.2.6", out["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertEqual(decision(self.write("package.json", json.dumps({"dependencies": {"next": "^15.2.3"}}))), "ask")
        self.assertIsNone(self.write("package.json", json.dumps({"dependencies": {"next": "^15.2.6"}})))
        self.assertEqual(decision(self.write("package.json", json.dumps({"overrides": {"react-server-dom-webpack": "19.1.1"}}))),
                         "deny")

    def test_only_new_problems(self):
        p = os.path.join(self.d, "package.json")
        with open(p, "w") as f:
            f.write('{\n  "dependencies": { "next": "15.2.3" },\n  "scripts": { "dev": "next dev" }\n}\n')
        out = run_hook({"tool_name": "Edit", "cwd": self.d, "tool_input": {
            "file_path": p, "old_string": '"dev": "next dev"', "new_string": '"dev": "next dev --turbo"'}})
        self.assertIsNone(out)
        out = run_hook({"tool_name": "Edit", "cwd": self.d, "tool_input": {
            "file_path": p, "old_string": '"next": "15.2.3"', "new_string": '"next": "15.2.9"'}})
        self.assertIsNone(out)
        out = run_hook({"tool_name": "Edit", "cwd": self.d, "tool_input": {
            "file_path": p, "old_string": '"next": "15.2.3"', "new_string": '"next": "15.2.6"'}})
        self.assertEqual(decision(out), "ask")

    def test_public_secret(self):
        self.assertEqual(decision(self.write(".env.local", f"NEXT_PUBLIC_OPENAI_API_KEY={OAI}\n")), "deny")
        self.assertEqual(decision(self.write("components/Chat.tsx",
                                             "const k = process.env.NEXT_PUBLIC_ANTHROPIC_API_KEY;")), "deny")
        self.assertEqual(decision(self.write("src/ai.ts", "const k = import.meta.env.VITE_OPENAI_API_KEY;")), "deny")
        self.assertIsNone(self.write(".env.local", f"OPENAI_API_KEY={OAI}\nNEXT_PUBLIC_SUPABASE_ANON_KEY=eyJ\n"))
        self.assertIsNone(self.write("app/api/chat/route.ts", "const k = process.env.OPENAI_API_KEY;"))

    def test_literal_key_in_code(self):
        self.assertEqual(decision(self.write("lib/claude.ts", f'export const KEY = "{ANT}";')), "deny")
        self.assertEqual(decision(self.write("deploy.yml", f"aws_key: {AWS}\n")), "deny")
        # a marker added in the same edit only turns the block into a question
        self.assertEqual(decision(self.write("lib/claude.ts", f'// r2k-guard: ignore test fixture\nexport const KEY = "{ANT}";')),
                         "ask")
        # an existing marker (the user's) covers its own line only
        os.makedirs(os.path.join(self.d, "lib"), exist_ok=True)
        p = os.path.join(self.d, "lib", "fixture.ts")
        with open(p, "w") as f:
            f.write("// r2k-guard: ignore demo fixture\nexport const A = 1;\n")
        out = run_hook({"tool_name": "Edit", "cwd": self.d, "tool_input": {
            "file_path": p, "old_string": "export const A = 1;", "new_string": f'export const A = "{ANT}";'}})
        self.assertIsNone(out)
        out = run_hook({"tool_name": "Edit", "cwd": self.d, "tool_input": {
            "file_path": p, "old_string": "export const A = 1;", "new_string": f'export const A = 1;\n\n\nconst B = "{ANT}";'}})
        self.assertEqual(decision(out), "deny")

    def test_second_key_same_shape(self):
        p = os.path.join(self.d, "keys.ts")
        with open(p, "w") as f:
            f.write(f'const A = "{ANT}";\n')
        other = ANT[:-4] + "Zz9Y"
        out = run_hook({"tool_name": "Edit", "cwd": self.d, "tool_input": {
            "file_path": p, "old_string": f'const A = "{ANT}";', "new_string": f'const A = "{ANT}";\nconst B = "{other}";'}})
        self.assertEqual(decision(out), "deny")
        self.assertNotIn(other[8:], json.dumps(out))

    def test_public_by_design(self):
        fb = 'const firebaseConfig = {\n  apiKey: "AIza' + "SyD4kQ7xRb2Lm9Nc3Vt8Wp1Hj6Gf5Ed0Sa" + '",\n  authDomain: "app.firebaseapp.com",\n};'
        self.assertIsNone(self.write("lib/firebase.ts", fb))
        for name in ("NEXT_PUBLIC_FIREBASE_API_KEY", "VITE_FIREBASE_API_KEY", "NEXT_PUBLIC_OPENAI_MODEL",
                     "NEXT_PUBLIC_HUGGINGFACE_SPACE", "NEXT_PUBLIC_MAPBOX_ACCESS_TOKEN",
                     "NEXT_PUBLIC_ALGOLIA_SEARCH_API_KEY", "NEXT_PUBLIC_LIVEBLOCKS_PUBLIC_API_KEY",
                     "NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY", "NEXT_PUBLIC_SUPABASE_URL", "NEXT_PUBLIC_POSTHOG_KEY"):
            self.assertIsNone(self.write("src/env.ts", f"const v = process.env.{name};"), name)
        self.assertIsNone(self.write("README.md", "Never name a var NEXT_PUBLIC_OPENAI_API_KEY."))
        for name in ("NEXT_PUBLIC_DATABASE_URL", "NEXT_PUBLIC_REDIS_URL", "NEXT_PUBLIC_STRIPE_SECRET_KEY"):
            self.assertEqual(decision(self.write("src/env.ts", f"const v = process.env.{name};")), "deny", name)

    def test_special_files_and_allowlist_writes(self):
        out = run_hook({"tool_name": "Edit", "cwd": self.d, "tool_input": {
            "file_path": "/dev/zero", "old_string": "a", "new_string": "b"}})
        self.assertIsNone(out)
        self.assertEqual(decision(self.write(".r2kignore", "lib/*\n")), "ask")

    def test_r2kignore(self):
        with open(os.path.join(self.d, ".r2kignore"), "w") as f:
            f.write("fixtures/**\n")
        self.assertIsNone(self.write("fixtures/demo/claude.ts", f'"{ANT}"'))

    def test_multiedit_and_bad_input(self):
        p = os.path.join(self.d, "lib.ts")
        with open(p, "w") as f:
            f.write("const a = 1;\n")
        out = run_hook({"tool_name": "MultiEdit", "cwd": self.d, "tool_input": {"file_path": p, "edits": [
            {"old_string": "const a = 1;", "new_string": f'const a = "{ANT}";'}]}})
        self.assertEqual(decision(out), "deny")
        r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "guard.py")], input="not json",
                           capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (0, ""))
        self.assertIsNone(run_hook({"tool_name": "Read", "tool_input": {"file_path": "x"}}))


if __name__ == "__main__":
    unittest.main(verbosity=1)
