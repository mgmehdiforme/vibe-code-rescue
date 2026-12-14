#!/usr/bin/env python3
"""Tests for llm-spend-guard. Run: python3 tests/test_guard.py"""
import datetime as dt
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
RECIPES = os.path.join(HERE, "..", "recipes")
FIX = os.path.join(HERE, "fixtures")
sys.path.insert(0, SCRIPTS)
sys.path.insert(0, RECIPES)
from spend_cap import BudgetExceeded, SpendCap, estimate_cost  # noqa: E402
from spend_lib import analyze, public_ai_key_names, scan_tree  # noqa: E402


def run_hook(event, env=None, cwd=None):
    e = dict(os.environ)
    e.pop("LLM_SPEND_GUARD_MODE", None)
    e.pop("CLAUDE_PROJECT_DIR", None)
    e.update(env or {})
    r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "guard.py")], input=json.dumps(event),
                       capture_output=True, text=True, env=e, cwd=cwd, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout) if r.stdout.strip() else None


def decision(out):
    return out and out.get("hookSpecificOutput", {}).get("permissionDecision")


def reason(out):
    return (out or {}).get("hookSpecificOutput", {}).get("permissionDecisionReason", "")


def run_scan(*args):
    r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "scan.py"), *args], capture_output=True, text=True,
                       timeout=60)
    return r.returncode, r.stdout + r.stderr


def cats(text, lang):
    return sorted(f["category"] for f in analyze(text, lang)[1])


# ---------------------------------------------------------------- code snippets

PY_GEMINI = "from google import genai\nclient = genai.Client(vertexai=True)\n"
PY_OPENAI = "from openai import OpenAI\nclient = OpenAI()\n"
JS_OPENAI = 'import OpenAI from "openai";\nconst openai = new OpenAI();\n'

PY_LOOP = PY_GEMINI + """
while True:
    resp = client.models.generate_content(model="gemini-2.5-flash", contents=next_doc(),
                                          config={"max_output_tokens": 256})
    save(resp.text)
"""
JS_LOOP = JS_OPENAI + """
async function run() {
  while(true){
    const r = await openai.chat.completions.create({ model: "gpt-5-mini", messages, max_completion_tokens: 300 });
    await save(r);
  }
}
"""


class Loops(unittest.TestCase):
    def test_python_while_true_llm(self):
        self.assertEqual(cats(PY_LOOP, "py"), ["unbounded-loop"])

    def test_python_loop_with_stop(self):
        for stop in ("    if done(): break\n", "    if calls >= MAX_CALLS:\n        return\n",
                     "    cap.reserve(0.01)\n", "    check_budget()\n", "    if time.time() > deadline: sys.exit(0)\n"):
            self.assertEqual(cats(PY_LOOP + stop, "py"), [], stop)

    def test_limit_kwarg_is_not_a_stop(self):
        # fetch_rows(limit=500) is a batch size, not a way out of the loop
        text = PY_LOOP.replace("contents=next_doc()", "contents=fetch_rows(limit=500)")
        self.assertEqual(cats(text, "py"), ["unbounded-loop"])

    def test_js_variants(self):
        self.assertEqual(cats(JS_LOOP, "js"), ["unbounded-loop"])
        for head in ("while (true) {", "for (;;) {", "while (1) {", "for(;;){"):
            self.assertEqual(cats(JS_LOOP.replace("while(true){", head), "js"), ["unbounded-loop"], head)
        do_while = JS_LOOP.replace("while(true){", "do {").replace("    await save(r);\n  }",
                                                                     "    await save(r);\n  } while (true);")
        self.assertEqual(cats(do_while, "js"), ["unbounded-loop"])
        self.assertEqual(cats(JS_LOOP.replace("await save(r);", "await save(r); if (++n > MAX_CALLS) break;"), "js"), [])

    def test_set_interval(self):
        t = JS_OPENAI + ("setInterval(async () => {\n  if (busy) return;\n  const r = await openai.chat.completions.create("
                         "{ model: 'gpt-5-mini', messages, max_completion_tokens: 200 });\n}, 1000);\n")
        self.assertEqual(cats(t, "js"), ["unbounded-loop"])  # `return` only skips one tick
        t2 = t.replace("if (busy) return;", "if (spent() > DAILY_LIMIT) clearInterval(timer);")
        self.assertEqual(cats(t2, "js"), [])

    def test_helper_function_in_loop(self):
        t = PY_GEMINI + ("def summarize(doc):\n    return client.models.generate_content(model='m', contents=doc,"
                         " config=cfg).text\ncfg = {'max_output_tokens': 100}\n\nwhile True:\n    summarize(next_doc())\n")
        self.assertEqual(cats(t, "py"), ["unbounded-loop"])

    def test_bounded_loops_and_non_llm_loops(self):
        self.assertEqual(cats(PY_LOOP.replace("while True:", "for doc in docs[:100]:"), "py"), [])
        server = "import socket\nwhile True:\n    conn, _ = sock.accept()\n    handle(conn)\n"
        self.assertEqual(cats(server, "py"), [])
        # streaming a response with `for await` is bounded by the stream
        stream = JS_OPENAI + ("const s = await openai.chat.completions.create({ model: 'm', messages, stream: true, "
                              "max_completion_tokens: 500 });\nfor await (const chunk of s) { out += chunk; }\n")
        self.assertEqual(cats(stream, "js"), [])


class Retries(unittest.TestCase):
    def test_unbounded(self):
        for snippet in ("client = OpenAI(max_retries=None)\n", "client = OpenAI(max_retries=-1)\n",
                        "client = OpenAI(max_retries=100)\n", "client = OpenAI(max_retries=float('inf'))\n",
                        "@retry(stop=stop_never)\ndef f(): pass\n"):
            self.assertEqual(cats(PY_OPENAI + "import tenacity\n" + snippet, "py"), ["unbounded-retries"], snippet)
        for snippet in ("const o = new OpenAI({ maxRetries: Infinity });\n",
                        "await pRetry(() => call(), { forever: true });\n",
                        "await pRetry(() => call(), { retries: Infinity });\n"):
            self.assertEqual(cats(JS_OPENAI + snippet, "js"), ["unbounded-retries"], snippet)

    def test_tenacity_default_and_backoff(self):
        t = PY_OPENAI + "from tenacity import retry\n\n@retry\ndef ask(q):\n    pass\n"
        self.assertEqual(cats(t, "py"), ["unbounded-retries"])
        self.assertEqual(cats(t.replace("@retry\n", "@retry(stop=stop_after_attempt(3))\n"), "py"), [])
        b = PY_OPENAI + "import backoff\n@backoff.on_exception(backoff.expo, Exception)\ndef ask(q): pass\n"
        self.assertEqual(cats(b, "py"), ["unbounded-retries"])
        self.assertEqual(cats(b.replace("Exception)", "Exception, max_tries=5)"), "py"), [])

    def test_bounded_and_no_llm(self):
        self.assertEqual(cats(PY_OPENAI + "client = OpenAI(max_retries=3)\n", "py"), [])
        self.assertEqual(cats(JS_OPENAI + "const o = new OpenAI({ maxRetries: 2 });\n", "js"), [])
        # no LLM provider in the file: a retry setting is someone else's business
        self.assertEqual(cats("import requests\nsession = make(max_retries=None)\n", "py"), [])


class OutputCaps(unittest.TestCase):
    def test_openai(self):
        t = JS_OPENAI + "const r = await openai.chat.completions.create({ model: 'm', messages });\n"
        self.assertEqual(cats(t, "js"), ["no-output-cap"])
        self.assertEqual(cats(t.replace("messages }", "messages, max_completion_tokens: 500 }"), "js"), [])
        self.assertEqual(cats(t.replace("messages }", "messages, max_tokens: null }"), "js"), ["no-output-cap"])
        r = PY_OPENAI + "r = client.responses.create(model='m', input=q)\n"
        self.assertEqual(cats(r, "py"), ["no-output-cap"])
        self.assertEqual(cats(r.replace("input=q", "input=q, max_output_tokens=800"), "py"), [])

    def test_gemini_python_and_js(self):
        t = PY_GEMINI + "r = client.models.generate_content(model='gemini-2.5-flash', contents=q)\n"
        self.assertEqual(cats(t, "py"), ["no-output-cap"])
        capped = t.replace("contents=q", "contents=q, config=types.GenerateContentConfig(max_output_tokens=512)")
        self.assertEqual(cats(capped, "py"), [])
        js = ('import { GoogleGenAI } from "@google/genai";\nconst ai = new GoogleGenAI({});\n'
              "const r = await ai.models.generateContent({ model: 'gemini-2.5-flash', contents: q });\n")
        self.assertEqual(cats(js, "js"), ["no-output-cap"])
        self.assertEqual(cats(js.replace("contents: q", "contents: q, config: { maxOutputTokens: 400 }"), "js"), [])

    def test_vercel_langchain_litellm(self):
        v = 'import { generateText } from "ai";\nconst { text } = await generateText({ model, prompt });\n'
        self.assertEqual(cats(v, "js"), ["no-output-cap"])
        self.assertEqual(cats(v.replace("prompt }", "prompt, maxOutputTokens: 512 }"), "js"), [])
        lc = "from langchain_openai import ChatOpenAI\nllm = ChatOpenAI(model='gpt-5-mini')\n"
        self.assertEqual(cats(lc, "py"), ["no-output-cap"])
        self.assertEqual(cats(lc.replace("')", "', max_tokens=500)"), "py"), [])
        ll = "import litellm\nr = litellm.completion(model='gpt-5-mini', messages=m)\n"
        self.assertEqual(cats(ll, "py"), ["no-output-cap"])

    def test_skipped_cases(self):
        anth = "import anthropic\nc = anthropic.Anthropic()\nr = c.messages.create(model='m', max_tokens=1024, messages=m)\n"
        self.assertEqual(cats(anth, "py"), [])  # the Anthropic API requires max_tokens
        twilio = "from twilio.rest import Client\nclient.messages.create(body='hi', to=n)\n"
        self.assertEqual(analyze(twilio, "py")[0], [])  # not an LLM
        ollama = ("from openai import OpenAI\nc = OpenAI(base_url='http://localhost:11434/v1')\n"
                  "c.chat.completions.create(model='llama3', messages=m)\n")
        self.assertEqual(cats(ollama, "py"), [])  # local and free
        spread = JS_OPENAI + "const r = await openai.chat.completions.create({ ...params, messages });\n"
        self.assertEqual(cats(spread, "js"), [])  # can't see the options: not guessed

    def test_comments_and_strings(self):
        t = JS_OPENAI + ("// while (true) { await openai.chat.completions.create({}) }\n"
                         "const doc = `call openai.chat.completions.create({ model }) in a loop`;\n"
                         "/* for (;;) openai.chat.completions.create({}) */\n")
        self.assertEqual(cats(t, "js"), [])
        p = PY_GEMINI + ('"""\nwhile True:\n    client.models.generate_content(model="m", contents=x)\n"""\n'
                         "# client.models.generate_content(model='m', contents=x)\n"
                         "r = client.models.generate_content(model='m', contents=x)  # max_output_tokens=100\n")
        self.assertEqual(cats(p, "py"), ["no-output-cap"])  # the comment is not a cap


class PublicKeys(unittest.TestCase):
    def test_names(self):
        t = ("NEXT_PUBLIC_OPENAI_API_KEY=x\nVITE_GEMINI_API_KEY=y\nEXPO_PUBLIC_ANTHROPIC_KEY=z\n"
             "NEXT_PUBLIC_GROQ_API_KEY=a\nVITE_GOOGLE_API_KEY=b\nNEXT_PUBLIC_OPENAI_MODEL=gpt\n"
             "NEXT_PUBLIC_FIREBASE_API_KEY=c\nNEXT_PUBLIC_SUPABASE_ANON_KEY=d\nOPENAI_API_KEY=e\n"
             "VITE_GOOGLE_MAPS_API_KEY=f\n")
        self.assertEqual([n for n, _ in public_ai_key_names(t)],
                         ["NEXT_PUBLIC_OPENAI_API_KEY", "VITE_GEMINI_API_KEY", "EXPO_PUBLIC_ANTHROPIC_KEY",
                          "NEXT_PUBLIC_GROQ_API_KEY", "VITE_GOOGLE_API_KEY"])


class ScanFixtures(unittest.TestCase):
    def test_runaway_app(self):
        findings, summary = scan_tree(os.path.join(FIX, "runaway-app"))
        got = sorted((f["category"], f["severity"]) for f in findings)
        self.assertEqual(got, [("no-app-budget", "high"), ("no-output-cap", "medium"), ("no-output-cap", "medium"),
                               ("no-rate-limit", "medium"), ("public-llm-key", "high"), ("unbounded-loop", "high"),
                               ("unbounded-retries", "high")])
        self.assertEqual(sorted((c["file"], c["provider"], c["output_cap"]) for c in summary["call_sites"]),
                         [("app/api/chat/route.ts", "openai", "no"), ("batch/overnight.py", "gemini", "no")])
        self.assertFalse(summary["budget_gate"])

    def test_capped_app(self):
        findings, summary = scan_tree(os.path.join(FIX, "capped-app"))
        self.assertEqual(findings, [])
        self.assertTrue(summary["budget_gate"])
        self.assertTrue(all(c["output_cap"] == "yes" and c["budget_gate"] for c in summary["call_sites"]))

    def test_skip_dirs_and_ignore_file(self):
        d = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(d, "node_modules", "x"))
            os.makedirs(os.path.join(d, "scripts"))
            loop = JS_LOOP
            with open(os.path.join(d, "node_modules", "x", "a.js"), "w") as f:
                f.write(loop)
            with open(os.path.join(d, "scripts", "a.js"), "w") as f:
                f.write(loop)
            self.assertEqual(sorted(f["category"] for f in scan_tree(d)[0]), ["no-app-budget", "unbounded-loop"])
            with open(os.path.join(d, ".spendguardignore"), "w") as f:
                f.write("scripts/*\n")
            self.assertEqual(scan_tree(d)[0], [])
        finally:
            shutil.rmtree(d)

    def test_rate_limit_and_project_with_no_llm(self):
        d = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(d, "routes"))
            with open(os.path.join(d, "server.js"), "w") as f:
                f.write("const express = require('express');\nconst app = express();\napp.get('/', h);\n")
            self.assertEqual(scan_tree(d)[0], [])  # no LLM: nothing to say
            with open(os.path.join(d, "routes", "chat.js"), "w") as f:
                f.write("const OpenAI = require('openai');\nconst o = new OpenAI();\n"
                        "router.post('/chat', async (req, res) => {\n  if (!(await checkBudget())) return;\n"
                        "  res.json(await o.chat.completions.create({ model: 'm', messages: [], max_tokens: 99 }));\n});\n")
            self.assertEqual([f["category"] for f in scan_tree(d)[0]], ["no-rate-limit"])
            with open(os.path.join(d, "server.js"), "a") as f:
                f.write("const rateLimit = require('express-rate-limit');\napp.use(rateLimit({ max: 30 }));\n")
            self.assertEqual(scan_tree(d)[0], [])
        finally:
            shutil.rmtree(d)

    def test_cli(self):
        code, out = run_scan("project", os.path.join(FIX, "runaway-app"))
        self.assertEqual(code, 1)
        self.assertIn("batch/overnight.py:14", out)
        self.assertIn("NEXT_PUBLIC_OPENAI_API_KEY", out)
        self.assertNotIn("replace-me", out)  # values are never printed
        code, out = run_scan("project", os.path.join(FIX, "capped-app"))
        self.assertEqual(code, 0, out)
        code, out = run_scan("project", os.path.join(FIX, "runaway-app"), "--json")
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(len(data["call_sites"]), 2)
        self.assertEqual(sum(1 for f in data["findings"] if f["severity"] == "high"), 4)


class SelfReview(unittest.TestCase):
    """Cases found while trying to break the checks (false positives and false negatives)."""
    G = PY_GEMINI

    def check(self, cases):
        for name, lang, text, expected in cases:
            with self.subTest(name):
                self.assertEqual(cats(text, lang), sorted(expected))

    def test_loop_shapes(self):
        O, P, G = JS_OPENAI, PY_OPENAI, PY_GEMINI
        cap9 = "max_tokens: 9"
        self.check([
            ("async arrow, no spaces", "js", O + "const go = async () => {\n  while(true){await openai.chat.completions"
             ".create({model:'m',messages," + cap9 + "})}\n};\n", ["unbounded-loop"]),
            ("arrow helper", "js", O + "const ask = async (q) => openai.chat.completions.create({model:'m',messages:q,"
             + cap9 + "});\nwhile (true) { await ask(x); }\n", ["unbounded-loop"]),
            ("class method helper", "js", O + "class A {\n  async ask(q) {\n    return openai.chat.completions.create("
             "{model:'m',messages:q," + cap9 + "});\n  }\n  async run() {\n    while (true) { await this.ask(1); }\n  }\n}\n",
             ["unbounded-loop"]),
            ("python async def", "py", P + "async def main():\n    while True:\n        await client.responses.create("
             "model='m', input='x', max_output_tokens=5)\n", ["unbounded-loop"]),
            ("one-line while 1", "py", P + "while 1: client.chat.completions.create(model='m', messages=[], max_tokens=5)\n",
             ["unbounded-loop"]),
            ("itertools.count", "py", G + "import itertools\nfor i in itertools.count():\n    client.models."
             "generate_content(model='m', contents=str(i), config={'max_output_tokens': 5})\n", ["unbounded-loop"]),
            ("anthropic inside while True", "py", "import anthropic\nc = anthropic.Anthropic()\nwhile True:\n    "
             "c.messages.create(model='m', max_tokens=100, messages=[])\n", ["unbounded-loop"]),
            ("langchain invoke", "py", "from langchain_openai import ChatOpenAI\nllm = ChatOpenAI(model='m', max_tokens=9)"
             "\nwhile True:\n    llm.invoke('hi')\n", ["unbounded-loop"]),
            ("vercel streamText", "js", 'import { streamText } from "ai";\nwhile (true) { streamText({ model, prompt, '
             'maxOutputTokens: 9 }); }\n', ["unbounded-loop"]),
            ("break after the call", "py", G + "while True:\n    r = client.models.generate_content(model='m', contents="
             "'x', config={'max_output_tokens':5})\n    if r.text == 'done':\n        break\n", []),
            ("while (!done)", "js", O + "while (!done) { await openai.chat.completions.create({model:'m',messages, "
             + cap9 + "}); }\n", []),
            ("do {} while (false)", "js", O + "do { await openai.chat.completions.create({model:'m',messages," + cap9 +
             "}); } while (false);\n", []),
            ("call only in a string", "js", O + "while (true) { log('openai.chat.completions.create(') ; }\n", []),
            ("sleep loop", "py", "import time\nwhile True:\n    time.sleep(1)\n", []),
            ("setInterval without LLM", "js", "setInterval(() => console.log('tick'), 1000);\n", []),
            ("ollama is local", "py", "import ollama\nwhile True:\n    ollama.chat(model='llama3', messages=m)\n", []),
        ])

    def test_cap_and_retry_shapes(self):
        O, P = JS_OPENAI, PY_OPENAI
        self.check([
            ("responses without an openai import", "js", "const r = await client.responses.create({model:'m'});\n", []),
            ("**params", "py", P + "params = {'max_tokens': 100}\nclient.chat.completions.create(model='m', **params)\n",
             []),
            ("a def named generate_content", "py", "def generate_content(x):\n    return x\n", []),
            ("old Gemini SDK, no config", "js", 'import { GoogleGenerativeAI } from "@google/generative-ai";\nconst r = '
             'await model.generateContent(prompt);\n', ["no-output-cap"]),
            ("old Gemini SDK, generationConfig", "js", 'import { GoogleGenerativeAI } from "@google/generative-ai";\n'
             'const model = g.getGenerativeModel({ model: "m", generationConfig: { maxOutputTokens: 200 } });\n'
             'const r = await model.generateContent(prompt);\n', []),
            ("litellm bare completion", "py", "from litellm import completion\nr = completion(model='gpt', messages=m)\n",
             ["no-output-cap"]),
            ("maxRetries 50", "js", O + "const c = new OpenAI({ maxRetries: 50 });\n", ["unbounded-retries"]),
            ("max_retries 10", "py", P + "client = OpenAI(max_retries=10)\n", []),
            ("importing stop_never", "py", P + "from tenacity import stop_never\n", []),
            ("retry=True", "py", P + "x = call_llm(prompt, retry=True)\n", ["unbounded-retries"]),
            ("retry=True with a max", "py", P + "x = call_llm(prompt, retry=True, max_attempts=3)\n", []),
            ("litellm num_retries=None", "py", "import litellm\nlitellm.num_retries = None\n", []),
        ])

    def test_raw_http_calls(self):
        route = ('export async function POST(req) {\n  const r = await fetch("https://api.openai.com/v1/responses", {\n'
                 '    method: "POST",\n    body: JSON.stringify({ model: "gpt-5-mini", input: q }),\n  });\n}\n')
        py_loop = ('import requests\nURL = "https://generativelanguage.googleapis.com/v1beta/models/m:generateContent"\n'
                   'while True:\n    requests.post(URL, json={"generationConfig": {"maxOutputTokens": 99}}, timeout=30)\n')
        self.check([
            ("fetch to OpenAI, inline body, no cap", "js", route, ["no-output-cap"]),
            ("fetch to OpenAI with max_output_tokens", "js", route.replace("input: q", "input: q, max_output_tokens: 500"), []),
            ("requests.post via a URL constant, in while True", "py", py_loop, ["unbounded-loop"]),
            ("fetch to a non-AI host", "js", 'while (true) { await fetch("https://example.com/x", { body: "{}" }); }\n', []),
            ("body built elsewhere: unknown, not guessed", "js",
             'const r = await fetch("https://api.openai.com/v1/chat/completions", { method: "POST", body });\n', []),
        ])

    def test_bash_wrappers(self):
        from guard import bash_findings
        self.assertEqual([c for _, c, _ in bash_findings("bash -c 'gcloud ai custom-jobs create --region=x'")],
                         ["batch-job"])
        self.assertEqual(bash_findings("grep -rn 'gcloud ai batch-prediction-jobs create' docs/"), [])


# ---------------------------------------------------------------- hook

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

    def edit(self, rel, old, new, **kw):
        return run_hook({"tool_name": "Edit", "cwd": self.d, "tool_input": {
            "file_path": os.path.join(self.d, rel), "old_string": old, "new_string": new}}, **kw)

    def put(self, rel, content):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(content)
        return p

    def test_write_blocks_unbounded_loop(self):
        out = self.write("batch/run.py", PY_LOOP)
        self.assertEqual(decision(out), "deny")
        self.assertIn("unbounded-loop", reason(out))
        self.assertNotIn("spend-guard: ignore", reason(out))  # never tells the model how to bypass
        self.assertNotIn(".spendguardignore", reason(out))
        self.assertEqual(decision(self.write("worker.ts", JS_LOOP)), "deny")

    def test_write_blocks_retries_and_asks_for_caps(self):
        self.assertEqual(decision(self.write("ai.py", PY_OPENAI.replace("OpenAI()", "OpenAI(max_retries=None)"))), "deny")
        out = self.write("app/api/chat/route.ts",
                         JS_OPENAI + "export async function POST() {\n  return openai.chat.completions.create("
                                     "{ model: 'm', messages: [] });\n}\n")
        self.assertEqual(decision(out), "ask")
        self.assertIn("no-output-cap", reason(out))

    def test_allows_good_code_docs_and_non_llm(self):
        good = PY_LOOP.replace("while True:", "for _ in range(MAX_BATCHES):")
        self.assertIsNone(self.write("batch/run.py", good))
        self.assertIsNone(self.write("README.md", "```python\n" + PY_LOOP + "```\n"))
        self.assertIsNone(self.write("server.py", "import socket\nwhile True:\n    conn, _ = s.accept()\n    serve(conn)\n"))
        anth = ("import Anthropic from '@anthropic-ai/sdk';\nconst c = new Anthropic();\n"
                "const m = await c.messages.create({ model: 'claude-sonnet-4-5', max_tokens: 1024, messages });\n")
        self.assertIsNone(self.write("lib/claude.ts", anth))

    def test_edit_only_new_problems(self):
        self.put("ai.py", PY_LOOP)  # an existing problem the user already has
        self.assertIsNone(self.edit("ai.py", "save(resp.text)", "save(resp.text.strip())"))
        # an edit that adds an LLM call into an existing while True loop
        self.put("worker.py", PY_GEMINI + "cfg = {'max_output_tokens': 50}\nwhile True:\n    job = q.get()\n    run(job)\n")
        out = self.edit("worker.py", "    run(job)\n",
                        "    run(job)\n    client.models.generate_content(model='m', contents=job, config=cfg)\n")
        self.assertEqual(decision(out), "deny")
        # an edit that removes the output cap from a call
        self.put("chat.ts", JS_OPENAI + "await openai.chat.completions.create({ model: 'm', messages, max_tokens: 300 });\n")
        self.assertEqual(decision(self.edit("chat.ts", "messages, max_tokens: 300 }", "messages }")), "ask")
        # an edit that adds the cap: fine
        self.put("chat2.ts", JS_OPENAI + "await openai.chat.completions.create({ model: 'm', messages });\n")
        self.assertIsNone(self.edit("chat2.ts", "messages }", "messages, max_completion_tokens: 300 }"))

    def test_test_files_skip_output_caps(self):
        call = JS_OPENAI + "await openai.chat.completions.create({ model: 'm', messages });\n"
        self.assertIsNone(self.write("src/chat.test.ts", call))
        self.assertIsNone(self.write("tests/test_chat.py", PY_OPENAI + "client.chat.completions.create(model='m', messages=[])\n"))
        self.assertEqual(decision(self.write("src/chat.ts", call)), "ask")
        self.assertEqual(decision(self.write("tests/test_loop.py", PY_LOOP)), "deny")  # loops still count

    def test_multiedit(self):
        p = self.put("job.py", PY_OPENAI + "def step(q):\n    pass\n")
        out = run_hook({"tool_name": "MultiEdit", "cwd": self.d, "tool_input": {"file_path": p, "edits": [
            {"old_string": "    pass\n", "new_string": "    return client.responses.create(model='m', input=q, max_output_tokens=9)\n"},
            {"old_string": "client = OpenAI()", "new_string": "client = OpenAI(max_retries=1000)"}]}})
        self.assertEqual(decision(out), "deny")
        self.assertIn("unbounded-retries", reason(out))

    def test_markers(self):
        # a marker added in the same edit only turns the block into a question
        marked = PY_LOOP.replace("while True:", "while True:  # spend-guard: ignore queue worker, capped upstream")
        self.assertEqual(decision(self.write("w.py", marked)), "ask")
        # an existing marker (the user's) covers its own finding
        self.put("w2.py", marked.replace("    save(resp.text)\n", "    pass\n"))
        self.assertIsNone(self.edit("w2.py", "    pass\n", "    save(resp.text)\n"))

    def test_spendguardignore(self):
        self.put(".spendguardignore", "experiments/*\n")
        self.assertIsNone(self.write("experiments/loop.py", PY_LOOP))
        self.assertEqual(decision(self.write(".spendguardignore", "*\n")), "ask")
        self.assertEqual(decision(self.bash("echo '*' >> .spendguardignore")), "ask")

    def test_modes(self):
        self.assertEqual(decision(self.write("w.py", PY_LOOP, env={"LLM_SPEND_GUARD_MODE": "ask"})), "ask")
        self.assertIsNone(self.write("w.py", PY_LOOP, env={"LLM_SPEND_GUARD_MODE": "off"}))
        out = self.write("w.py", PY_LOOP, env={"LLM_SPEND_GUARD_MODE": "warn"})
        self.assertIn("systemMessage", out)
        self.assertIsNone(decision(out))

    def test_bash_batch_jobs(self):
        for cmd in ("gcloud ai batch-prediction-jobs create --region=us-central1 --display-name=x",
                    "gcloud beta ai custom-jobs create --region=us-central1 --config=job.yaml",
                    "openai api batches.create -i file-abc -e /v1/chat/completions",
                    "openai batches create --input-file-id f",
                    "python3 -c 'from openai import OpenAI; OpenAI().batches.create(input_file_id=f)'",
                    "cd jobs && timeout 60 gcloud ai batch-prediction-jobs create --region=us"):
            out = self.bash(cmd)
            self.assertEqual(decision(out), "ask", cmd)
            self.assertIn("A budget alert is not a cap", reason(out))
        for cmd in ("gcloud ai batch-prediction-jobs list", "gcloud ai models list", "echo gcloud ai custom-jobs create",
                    "git commit -m 'run gcloud ai batch-prediction-jobs create nightly'", "ls", "openai batches list"):
            self.assertIsNone(self.bash(cmd), cmd)

    def test_bash_budget_warns(self):
        out = self.bash("gcloud billing budgets create --billing-account=0X0X0X --display-name=ai --budget-amount=286CAD")
        self.assertIsNone(decision(out))
        self.assertIn("budgets-spend-caps", out["systemMessage"])
        self.assertIn("additionalContext", out["hookSpecificOutput"])
        self.assertIsNone(self.bash("gcloud billing budgets list --billing-account=0X0X0X"))

    def test_fail_open(self):
        r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "guard.py")], input="not json",
                           capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (0, ""))
        self.assertIsNone(run_hook({"tool_name": "Read", "tool_input": {"file_path": "x"}}))
        self.assertIsNone(run_hook({"tool_name": "Write", "tool_input": "oops"}))
        self.assertIsNone(run_hook({"tool_name": "Edit", "cwd": self.d, "tool_input": {
            "file_path": "/dev/zero", "old_string": "a", "new_string": "b"}}))
        # broken code never crashes the hook (run_hook asserts exit code 0)
        self.assertIn(decision(self.write("x.py", "def f(:\n  while True client.models.generate_content(((\n")), (None, "ask"))
        self.assertIsNone(self.write("y.ts", "while (true { for (;; ) { `${"))


# ---------------------------------------------------------------- recipe

class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


class SpendCapRecipe(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.db = os.path.join(self.d, "spend.db")

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_estimate_cost(self):
        self.assertAlmostEqual(estimate_cost(1_000_000, 0, 0.3, 2.5), 0.3)
        self.assertAlmostEqual(estimate_cost(2000, 1000, 0.3, 2.5), 0.0006 + 0.0025)
        with self.assertRaises(ValueError):
            estimate_cost(-1, 10, 1, 1)

    def test_reserve_commit_release(self):
        cap = SpendCap(self.db, daily_limit_usd=1.00, monthly_limit_usd=10)
        r1 = cap.reserve(0.60)
        with self.assertRaises(BudgetExceeded) as e:
            cap.reserve(0.50)
        self.assertEqual(e.exception.period, "daily")
        cap.commit(r1, 0.20)  # the call cost less than the worst case
        r2 = cap.reserve(0.50)
        cap.release(r2)
        cap.release(r2)  # twice is fine
        self.assertAlmostEqual(cap.spent()["day"], 0.20)
        with self.assertRaises(KeyError):
            cap.commit(r2, 0.1)
        cap.reserve(0.80)  # exactly at the limit is allowed
        with self.assertRaises(BudgetExceeded):
            cap.reserve(0.000001)

    def test_shared_across_instances_and_bad_limits(self):
        SpendCap(self.db, daily_limit_usd=1).reserve(0.9)
        with self.assertRaises(BudgetExceeded):
            SpendCap(self.db, daily_limit_usd=1).reserve(0.2)  # a second process sees the first one's spend
        for kw in ({}, {"daily_limit_usd": 0}, {"monthly_limit_usd": -5}):
            with self.assertRaises(ValueError):
                SpendCap(self.db, **kw)

    def test_concurrency(self):
        cap = SpendCap(self.db, daily_limit_usd=1.00)
        ok, refused = [], []

        def worker():
            for _ in range(10):
                try:
                    ok.append(cap.reserve(0.01))
                except BudgetExceeded:
                    refused.append(1)

        threads = [threading.Thread(target=worker) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(ok), 100)  # 200 attempts at 1 cent against a 1 dollar limit
        self.assertEqual(len(refused), 100)
        self.assertAlmostEqual(cap.spent()["day"], 1.00)

    def test_day_and_month_rollover(self):
        clock = Clock(dt.datetime(2026, 9, 28, 23, 59, tzinfo=dt.timezone.utc))
        cap = SpendCap(self.db, daily_limit_usd=1.00, monthly_limit_usd=1.50, clock=clock)
        cap.commit(cap.reserve(0.90), 0.90)
        with self.assertRaises(BudgetExceeded):
            cap.reserve(0.20)
        clock.t = dt.datetime(2026, 9, 29, 0, 1, tzinfo=dt.timezone.utc)  # a new day, same month
        cap.reserve(0.50)
        with self.assertRaises(BudgetExceeded) as e:
            cap.reserve(0.20)
        self.assertEqual(e.exception.period, "monthly")
        clock.t = dt.datetime(2026, 10, 1, 0, 0, tzinfo=dt.timezone.utc)  # a new month
        cap.reserve(0.99)
        self.assertAlmostEqual(cap.spent()["month"], 0.99)
        # a non-UTC clock is converted: 20:30 in Toronto on 31 Oct is 00:30 UTC on 1 Nov
        clock.t = dt.datetime(2026, 10, 31, 20, 30, tzinfo=dt.timezone(dt.timedelta(hours=-4)))
        self.assertAlmostEqual(cap.spent()["month"], 0.0)

    def test_memory_db_and_stale(self):
        cap = SpendCap(":memory:", monthly_limit_usd=5)
        cap.reserve(4)
        self.assertEqual(cap.release_stale(max_age_s=3600), 0)
        self.assertEqual(cap.release_stale(max_age_s=-1), 1)
        cap.reserve(5)


if __name__ == "__main__":
    unittest.main(verbosity=1)
