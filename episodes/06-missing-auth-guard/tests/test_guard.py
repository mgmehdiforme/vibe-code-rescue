#!/usr/bin/env python3
"""Tests for missing-auth-guard. Run: python3 tests/test_guard.py"""
import base64
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
FIX = os.path.join(HERE, "fixtures")
sys.path.insert(0, SCRIPTS)
from mag_lib import scan_text, scan_tree  # noqa: E402


def cats(findings):
    return sorted({f["category"] for f in findings})


def run_hook(event, env=None, cwd=None):
    e = dict(os.environ)
    e.pop("AUTH_GUARD_MODE", None)
    e.pop("CLAUDE_PROJECT_DIR", None)
    e.update(env or {})
    r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "guard.py")], input=json.dumps(event),
                       capture_output=True, text=True, env=e, cwd=cwd)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout) if r.stdout.strip() else None


def run_scan(*args):
    r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "scan.py"), *args], capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout + r.stderr


def read(*p):
    with open(os.path.join(FIX, *p), encoding="utf-8") as fh:
        return fh.read()


EDGE_OPEN = read("vulnerable-app", "supabase", "functions", "get-project", "index.ts")
EDGE_FIXED = read("fixed-app", "supabase", "functions", "get-project", "index.ts")
ROUTE_OPEN = read("vulnerable-app", "app", "api", "projects", "[id]", "route.ts")
ROUTE_FIXED = read("fixed-app", "app", "api", "projects", "[id]", "route.ts")
GATE_OPEN = read("vulnerable-app", "src", "components", "AdminGate.tsx")


class TestChecks(unittest.TestCase):
    def test_config_jwt_off(self):
        f = scan_text("supabase/config.toml", read("vulnerable-app", "supabase", "config.toml"))
        self.assertEqual([x["category"] for x in f], ["jwt-off", "jwt-off"])
        self.assertIn("get-project", f[0]["message"])
        self.assertEqual(f[0]["line"], 4)

    def test_config_public_mark_and_true(self):
        self.assertEqual(scan_text("supabase/config.toml", read("fixed-app", "supabase", "config.toml")), [])

    def test_deploy_flag(self):
        self.assertEqual(cats(scan_text("package.json", read("vulnerable-app", "package.json"))), ["jwt-off"])
        self.assertEqual(scan_text("package.json", read("fixed-app", "package.json")), [])
        self.assertEqual(cats(scan_text("deploy.sh", "supabase functions deploy hook --no-verify-jwt\n")), ["jwt-off"])

    def test_edge_service_role_without_caller(self):
        f = scan_text("supabase/functions/get-project/index.ts", EDGE_OPEN)
        self.assertEqual(cats(f), ["id-no-owner", "service-role-no-auth"])

    def test_edge_fixed(self):
        self.assertEqual(scan_text("supabase/functions/get-project/index.ts", EDGE_FIXED), [])

    def test_edge_forwarded_auth_header_is_rls(self):
        code = '''import { createClient } from "npm:@supabase/supabase-js@2";
Deno.serve(async (req) => {
  const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!,
    { global: { headers: { Authorization: req.headers.get("Authorization")! } } });
  const { data } = await supabase.from("notes").select("*");
  return Response.json(data);
});'''
        self.assertEqual(scan_text("supabase/functions/notes/index.ts", code), [])

    def test_shared_folder_ignored(self):
        code = 'export const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);'
        self.assertEqual(scan_text("supabase/functions/_shared/admin.ts", code), [])

    def test_next_route_open(self):
        self.assertEqual(cats(scan_text("app/api/projects/[id]/route.ts", ROUTE_OPEN)), ["id-no-owner", "route-no-auth"])

    def test_next_route_fixed(self):
        self.assertEqual(scan_text("app/api/projects/[id]/route.ts", ROUTE_FIXED), [])

    def test_auth_but_no_owner_is_idor(self):
        code = '''import { auth } from "@/auth";
export async function GET(req: Request, { params }) {
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });
  return Response.json(await prisma.invoice.findUnique({ where: { id: params.invoiceId } }));
}'''
        self.assertEqual(cats(scan_text("app/api/invoices/[invoiceId]/route.ts", code)), ["id-no-owner"])

    def test_route_without_data_is_fine(self):
        code = 'export async function GET() { return Response.json({ ok: true, time: Date.now() }); }'
        self.assertEqual(scan_text("app/api/health/route.ts", code), [])

    def test_express_route(self):
        code = '''const express = require("express"); const app = express();
app.get("/api/orders/:id", async (req, res) => {
  const order = await db.query("select * from orders where id = $1", [req.params.id]);
  res.json(order.rows[0]);
});'''
        self.assertEqual(cats(scan_text("server/index.js", code)), ["id-no-owner", "route-no-auth"])

    def test_express_route_with_middleware(self):
        code = '''app.get("/api/orders/:id", requireAuth, async (req, res) => {
  const order = await db.query("select * from orders where id = $1 and user_id = $2", [req.params.id, req.user.id]);
  res.json(order.rows[0]);
});'''
        self.assertEqual(scan_text("server/index.js", code), [])

    def test_http_client_call_is_not_a_route(self):
        code = '"use client";\nexport async function save(values) { const saved = await api.put("/settings", values); await router.push("/done"); return saved; }'
        self.assertEqual(scan_text("frontend/src/features/settings/settings-page.tsx", code), [])
        self.assertEqual(scan_text("src/lib/client.ts", 'export const load = (id) => api.get("/orders/" + id).then((r) => r.data.find((x) => x));'), [])

    def test_pages_api(self):
        code = 'export default async function handler(req, res) { const { data } = await supabase.from("leads").select("*"); res.json(data); }'
        self.assertEqual(cats(scan_text("pages/api/leads.ts", code)), ["route-no-auth"])

    def test_public_marker_skips_file(self):
        code = '// auth-guard: public read-only price list\nexport async function GET() { return Response.json(await prisma.price.findMany()); }'
        self.assertEqual(scan_text("app/api/prices/route.ts", code), [])

    def test_commented_out_code_does_not_count(self):
        code = 'export async function GET() {\n  // const x = await prisma.user.findMany();\n  return Response.json({ ok: 1 });\n}'
        self.assertEqual(scan_text("app/api/x/route.ts", code), [])

    def test_client_only_auth(self):
        f = scan_text("src/components/AdminGate.tsx", GATE_OPEN)
        self.assertEqual(cats(f), ["client-only-auth"])
        self.assertEqual(len(f), 2)

    def test_client_public_password_env(self):
        code = 'export const ok = (p) => p === import.meta.env.VITE_ADMIN_PASSWORD;'
        self.assertEqual(cats(scan_text("src/lib/gate.ts", code)), ["client-only-auth"])

    def test_client_benign(self):
        code = '''"use client";
export function Signup() {
  const [password, setPassword] = useState(""); const [confirm, setConfirm] = useState("");
  const mismatch = password !== confirm;
  const theme = localStorage.getItem("theme");
  if (user.role === "admin") return <AdminLink />;
  return <form />;
}'''
        self.assertEqual(scan_text("src/components/Signup.tsx", code), [])

    def test_server_file_password_compare_not_client(self):
        code = 'import "server-only";\nexport function check(p) { return p === process.env.ADMIN_PASSWORD; }'
        self.assertEqual(scan_text("src/lib/check.ts", code), [])


class TestTree(unittest.TestCase):
    def test_vulnerable_app(self):
        f, n = scan_tree(os.path.join(FIX, "vulnerable-app"))
        self.assertEqual(n, 6)
        self.assertEqual(len(f), 10)
        self.assertEqual(sum(x["severity"] == "high" for x in f), 7)
        self.assertEqual(f[0]["severity"], "high")

    def test_fixed_app(self):
        f, _ = scan_tree(os.path.join(FIX, "fixed-app"))
        self.assertEqual(f, [])

    def test_ignore_file_and_middleware(self):
        d = tempfile.mkdtemp()
        try:
            shutil.copytree(os.path.join(FIX, "vulnerable-app"), os.path.join(d, "app"))
            root = os.path.join(d, "app")
            with open(os.path.join(root, ".authguardignore"), "w") as fh:
                fh.write("src/*\npackage.json\n")
            with open(os.path.join(root, "middleware.ts"), "w") as fh:
                fh.write('export default auth((req) => {}); export const config = { matcher: ["/api/:path*"] };')
            f, _ = scan_tree(root)
            got = cats(f)
            self.assertNotIn("client-only-auth", got)
            self.assertNotIn("route-no-auth", got)
            self.assertIn("id-no-owner", got)  # middleware checks login, not ownership
        finally:
            shutil.rmtree(d)

    def test_cli_exit_codes(self):
        code, out = run_scan("project", os.path.join(FIX, "vulnerable-app"))
        self.assertEqual(code, 1)
        self.assertIn("10 finding(s), 7 high", out)
        code, out = run_scan("project", os.path.join(FIX, "fixed-app"))
        self.assertEqual(code, 0)
        self.assertIn("OK", out)
        code, out = run_scan("project", os.path.join(FIX, "vulnerable-app"), "--json")
        self.assertEqual(len(json.loads(out)["findings"]), 10)


class TestHook(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.env = {"CLAUDE_PROJECT_DIR": self.d}

    def tearDown(self):
        shutil.rmtree(self.d)

    def p(self, rel):
        full = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        return full

    def test_write_open_edge_function_denied(self):
        out = run_hook({"tool_name": "Write", "tool_input": {"file_path": self.p("supabase/functions/get-project/index.ts"), "content": EDGE_OPEN}}, self.env)
        hs = out["hookSpecificOutput"]
        self.assertEqual(hs["permissionDecision"], "deny")
        self.assertIn("service-role-no-auth", hs["permissionDecisionReason"])

    def test_write_fixed_edge_function_allowed(self):
        self.assertIsNone(run_hook({"tool_name": "Write", "tool_input": {"file_path": self.p("supabase/functions/get-project/index.ts"), "content": EDGE_FIXED}}, self.env))

    def test_edit_turning_jwt_off_denied(self):
        path = self.p("supabase/config.toml")
        with open(path, "w") as fh:
            fh.write("[functions.get-project]\nverify_jwt = true\n")
        out = run_hook({"tool_name": "Edit", "tool_input": {"file_path": path, "old_string": "verify_jwt = true", "new_string": "verify_jwt = false"}}, self.env)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("jwt-off", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_edit_with_public_mark_allowed(self):
        path = self.p("supabase/config.toml")
        with open(path, "w") as fh:
            fh.write("[functions.stripe-webhook]\nverify_jwt = true\n")
        self.assertIsNone(run_hook({"tool_name": "Edit", "tool_input": {"file_path": path, "old_string": "verify_jwt = true",
                          "new_string": "verify_jwt = false # auth-guard: public stripe signature checked"}}, self.env))

    def test_medium_only_asks(self):
        out = run_hook({"tool_name": "Write", "tool_input": {"file_path": self.p("app/api/projects/[id]/route.ts"), "content": ROUTE_OPEN}}, self.env)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "ask")

    def test_only_new_problems(self):
        path = self.p("app/api/projects/[id]/route.ts")
        with open(path, "w") as fh:
            fh.write(ROUTE_OPEN)
        out = run_hook({"tool_name": "Edit", "tool_input": {"file_path": path, "old_string": "return NextResponse.json(project);",
                        "new_string": "return NextResponse.json(project ?? {});"}}, self.env)
        self.assertIsNone(out)

    def test_multiedit(self):
        path = self.p("src/components/Gate.tsx")
        with open(path, "w") as fh:
            fh.write('"use client";\nexport function Gate({ pw }) { return pw; }\n')
        out = run_hook({"tool_name": "MultiEdit", "tool_input": {"file_path": path, "edits": [
            {"old_string": "return pw;", "new_string": 'if (pw === "letmein") return <Admin />; return null;'}]}}, self.env)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_modes(self):
        ev = {"tool_name": "Write", "tool_input": {"file_path": self.p("supabase/functions/a/index.ts"), "content": EDGE_OPEN}}
        self.assertEqual(run_hook(ev, {**self.env, "AUTH_GUARD_MODE": "ask"})["hookSpecificOutput"]["permissionDecision"], "ask")
        self.assertIsNone(run_hook(ev, {**self.env, "AUTH_GUARD_MODE": "off"}))
        warn = run_hook(ev, {**self.env, "AUTH_GUARD_MODE": "warn"})
        self.assertIn("systemMessage", warn)
        self.assertNotIn("permissionDecision", warn["hookSpecificOutput"])

    def test_ignore_file(self):
        with open(os.path.join(self.d, ".authguardignore"), "w") as fh:
            fh.write("supabase/functions/*\n")
        self.assertIsNone(run_hook({"tool_name": "Write", "tool_input": {"file_path": self.p("supabase/functions/a/index.ts"), "content": EDGE_OPEN}}, self.env))

    def test_other_tools_and_bad_input(self):
        self.assertIsNone(run_hook({"tool_name": "Bash", "tool_input": {"command": "ls"}}, self.env))
        r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "guard.py")], input="not json", capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)


class TestReviewRegressions(unittest.TestCase):
    """Cases from the independent review (1 Dec 2026)."""

    def test_second_handler_without_auth_in_same_file(self):
        code = """import { createClient } from "@supabase/supabase-js";
export async function GET(req: Request) {
  const { data: { user } } = await supa.auth.getUser();
  if (!user) return new Response(null, { status: 401 });
  return Response.json(await supa.from("notes").select("*").eq("user_id", user.id));
}
export async function DELETE(req: Request) {
  const admin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
  await admin.from("notes").delete().neq("id", 0);
  return new Response(null, { status: 204 });
}"""
        f = scan_text("app/api/notes/route.ts", code)
        self.assertEqual(cats(f), ["service-role-no-auth"])
        self.assertEqual(f[0]["line"], 8)

    def test_express_one_protected_one_open(self):
        code = """app.get("/api/me", requireAuth, async (req, res) => { res.json(await db.query("select * from users where id = $1", [req.user.id])); });
app.get("/api/invoices/:id", async (req, res) => {
  const r = await db.query("select * from invoices where id = $1", [req.params.id]);
  res.json(r.rows[0]);
});"""
        f = scan_text("server/routes.js", code)
        self.assertEqual(cats(f), ["id-no-owner", "route-no-auth"])
        self.assertTrue(all(x["line"] >= 2 for x in f))

    def test_express_global_middleware(self):
        code = """app.use(authMiddleware);
app.get("/api/notes", async (req, res) => { res.json(await db.query("select * from notes where user_id = $1", [req.user.id])); });"""
        self.assertEqual(scan_text("server/index.js", code), [])

    def test_hono_jwt_and_fastapi_depends(self):
        hono = """app.use("/api/*", jwt({ secret: env.JWT_SECRET }));
app.get("/api/notes", async (c) => c.json(await db.select().from(notes)));"""
        self.assertEqual(scan_text("src/server.ts", hono), [])
        fastapi = """@app.get("/items")
async def items(user = Depends(get_current_active_user)):
    return session.query(Item).filter(Item.owner_id == user.id).all()"""
        self.assertEqual(scan_text("api/main.py", fastapi), [])

    def test_lovable_forwarded_header_variable(self):
        code = """Deno.serve(async (req) => {
  const authHeader = req.headers.get('Authorization')!;
  const supabase = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_ANON_KEY')!, { global: { headers: { Authorization: authHeader } } });
  const { data } = await supabase.from('notes').select('*');
  return new Response(JSON.stringify(data));
});"""
        self.assertEqual(scan_text("supabase/functions/notes/index.ts", code), [])

    def test_with_supabase_wrapper(self):
        code = """import { withSupabase } from 'npm:@supabase/server@1'
export default { fetch: withSupabase({ auth: 'secret' }, async (_req, ctx) => {
  const { data } = await ctx.supabaseAdmin.from('jobs').select('*'); return Response.json(data) }) }"""
        self.assertEqual(scan_text("supabase/functions/cron-job/index.ts", code), [])
        none = code.replace("'secret'", "'none'")
        self.assertEqual(cats(scan_text("supabase/functions/cron-job/index.ts", none)), ["service-role-no-auth"])

    def test_verify_jwt_false_ok_when_function_checks_caller(self):
        d = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(d, "supabase", "functions", "cron-job"))
            with open(os.path.join(d, "supabase", "functions", "cron-job", "index.ts"), "w") as fh:
                fh.write("export default { fetch: withSupabase({ auth: 'secret' }, async (_r, ctx) => Response.json(1)) }")
            os.makedirs(os.path.join(d, "supabase", "functions", "open-one"))
            with open(os.path.join(d, "supabase", "functions", "open-one", "index.ts"), "w") as fh:
                fh.write("Deno.serve(async () => Response.json(1));")
            with open(os.path.join(d, "supabase", "config.toml"), "w") as fh:
                fh.write("[functions.cron-job]\nverify_jwt = false\n\n[functions.open-one]\nverify_jwt = false\n")
            f, _ = scan_tree(d)
            self.assertEqual([(x["category"], x["line"]) for x in f], [("jwt-off", 5)])
        finally:
            shutil.rmtree(d)

    def test_array_find_and_cookie_delete_are_not_db(self):
        code = """import { cookies } from "next/headers";
const PLANS = [{ id: "pro" }];
export async function POST(req: Request, { params }) { cookies().delete("session"); return Response.json(PLANS.find((p) => p.id === params.id)); }"""
        self.assertEqual(scan_text("app/api/plans/[id]/route.ts", code), [])

    def test_idor_multi_key_destructuring_and_select_list(self):
        code = """Deno.serve(async (req) => {
  const { data: { user } } = await supabase.auth.getUser(req.headers.get('Authorization')!.replace('Bearer ', ''));
  if (!user) return new Response('no', { status: 401 });
  const { id, name } = await req.json();
  const { data } = await supabase.from('projects').select('id, name, user_id').eq('id', id);
  return Response.json(data);
});"""
        self.assertEqual(cats(scan_text("supabase/functions/p/index.ts", code)), ["id-no-owner"])
        fixed = code.replace(".eq('id', id)", ".eq('id', id).eq('user_id', user.id)")
        self.assertEqual(scan_text("supabase/functions/p/index.ts", fixed), [])

    def test_python_comment_does_not_count_as_auth(self):
        code = """@app.get("/orders/{order_id}")
def get_order(order_id: int):
    # login_required TODO
    return session.query(Order).get(order_id)"""
        self.assertIn("route-no-auth", cats(scan_text("api/orders.py", code)))

    def test_route_tsx_and_cra_client(self):
        code = 'export async function GET() { return Response.json(await prisma.user.findMany()); }'
        self.assertEqual(cats(scan_text("app/api/users/route.tsx", code)), ["route-no-auth"])
        cra = 'const dev = process.env.NODE_ENV; export const ok = (password) => password === "hunter22";'
        self.assertEqual(cats(scan_text("src/Login.js", cra)), ["client-only-auth"])
        self.assertEqual(scan_text("src/Nav.tsx", 'const role = localStorage.getItem("role"); export const Nav = () => <b>{role}</b>;'), [])

    def test_markdown_docs_not_blocked(self):
        self.assertEqual(scan_text("README.md", "supabase functions deploy stripe-webhook --no-verify-jwt"), [])

    def test_middleware_detection(self):
        d = tempfile.mkdtemp()
        try:
            for body, expect in [
                ('export default clerkMiddleware(); export const config = { matcher: ["/((?!_next|.*\\..*).*)", "/(api|trpc)(.*)"] };', True),
                ('export async function middleware(req) { return await updateSession(req) } export const config = { matcher: ["/api/:path*", "/dashboard/:path*"] };', True),
                ('export default auth(); export const config = { matcher: ["/((?!api|_next/static|_next/image|favicon.ico).*)"] };', False),
            ]:
                with open(os.path.join(d, "middleware.ts"), "w") as fh:
                    fh.write(body)
                from mag_lib import middleware_protects_api
                self.assertEqual(middleware_protects_api(d), expect, body)
        finally:
            shutil.rmtree(d)


class TestHookRobustness(unittest.TestCase):
    def test_non_utf8_file_and_null_strings(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "app", "api", "x", "route.ts")
            os.makedirs(os.path.dirname(p))
            with open(p, "wb") as fh:
                fh.write(b"\xff\xfe export async function GET() {}")
            r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "guard.py")],
                               input=json.dumps({"tool_name": "Edit", "tool_input": {"file_path": p, "old_string": None, "new_string": None}}),
                               capture_output=True, text=True, env={**os.environ, "CLAUDE_PROJECT_DIR": d})
            self.assertEqual(r.returncode, 0, r.stderr)
            r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "guard.py")],
                               input=json.dumps({"tool_name": "MultiEdit", "tool_input": {"file_path": "app/api/x/route.ts", "edits": "nope"}}),
                               capture_output=True, text=True, env={**os.environ, "CLAUDE_PROJECT_DIR": d})
            self.assertEqual(r.returncode, 0, r.stderr)
        finally:
            shutil.rmtree(d)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/open/"):
            body = json.dumps({"id": self.path.rsplit("/", 1)[-1], "db_key": "k-" + self.path[-1]}).encode()
            self.send_response(200)
        elif self.path.startswith("/redir"):
            self.send_response(307)
            self.send_header("Location", "/login")
            self.end_headers()
            return
        elif self.path == "/same":
            body = b'{"public": true}'
            self.send_response(200)
        else:
            body = b'{"error":"Unauthorized"}'
            self.send_response(401 if self.headers.get("Authorization") is None else 200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)


class TestProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_refused(self):
        code, out = run_scan("probe", self.base + "/locked")
        self.assertEqual(code, 0)
        self.assertIn("refused (good)", out)

    def test_open_ids(self):
        code, out = run_scan("probe", self.base + "/open/{id}", "--ids", "1-3")
        self.assertEqual(code, 1)
        self.assertIn("3 of 3 ids answered without a login", out)
        self.assertIn("IDOR", out)

    def test_open_single(self):
        code, out = run_scan("probe", self.base + "/same")
        self.assertEqual(code, 1)
        self.assertIn("ANSWERS WITHOUT LOGIN", out)

    def test_refuses_auth_header(self):
        code, out = run_scan("probe", self.base + "/locked", "--header", "Authorization: Bearer x")
        self.assertEqual(code, 2)

    def test_redirect_is_protected_not_open(self):
        code, out = run_scan("probe", self.base + "/redir/{id}", "--ids", "1-3")
        self.assertEqual(code, 0)
        self.assertIn("redirected", out)

    def test_unsafe_method_and_secret_refused(self):
        self.assertEqual(run_scan("probe", self.base + "/open/1", "--method", "DELETE")[0], 2)
        self.assertEqual(run_scan("probe", self.base + "/open/1", "--header", "apikey: sb_secret_abcdefgh")[0], 2)
        jwt = "eyJhbGciOiJIUzI1NiJ9." + base64.urlsafe_b64encode(json.dumps({"role": "service_role"}).encode()).decode().rstrip("=") + ".sig"
        self.assertEqual(run_scan("probe", self.base + "/open/1", "--header", "apikey: " + jwt)[0], 2)
        self.assertEqual(run_scan("probe", "file:///etc/passwd")[0], 2)

    def test_huge_range_is_fast(self):
        import time
        t0 = time.time()
        code, out = run_scan("probe", self.base + "/locked/{id}", "--ids", "1-300000000")
        self.assertLess(time.time() - t0, 10)
        self.assertIn("20 request(s)", out)

    def test_id_cap(self):
        code, out = run_scan("probe", self.base + "/open/{id}", "--ids", "1-100")
        self.assertIn("20 request(s)", out)


if __name__ == "__main__":
    unittest.main(verbosity=1)
