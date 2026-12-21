#!/usr/bin/env python3
"""Tests for realtime-leak-guard. Run: python3 tests/test_guard.py"""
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
from rt_lib import analyze, lang_of, scan_tree  # noqa: E402


def wr(path, text):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def rd(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def run_hook(event, env=None, cwd=None):
    e = dict(os.environ)
    e.pop("REALTIME_LEAK_GUARD_MODE", None)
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


def cats(text, lang):
    return sorted(f["category"] for f in analyze(text, lang))


SUPA = "import { createClient } from '@supabase/supabase-js'\nconst supabase = createClient(u, k)\n"


class SupabaseChecks(unittest.TestCase):
    def test_per_user_broadcast_channel_without_private_is_high(self):
        t = SUPA + "supabase.channel(`tasks:${userId}`).on('broadcast', { event: 'x' }, cb).subscribe()"
        self.assertEqual(cats(t, "js"), ["public-user-channel"])

    def test_private_channel_is_fine(self):
        t = SUPA + "supabase.channel(`tasks:${userId}`, { config: { private: true } }).on('broadcast', {event:'x'}, cb).subscribe()"
        self.assertEqual(cats(t, "js"), [])

    def test_literal_topic_is_fine(self):
        t = SUPA + "supabase.channel('lobby').on('presence', { event: 'sync' }, cb).subscribe()"
        self.assertEqual(cats(t, "js"), [])

    def test_concatenated_topic_is_detected(self):
        t = SUPA + "supabase.channel('room-' + room.id).on('broadcast', {event:'m'}, cb).subscribe()"
        self.assertEqual(cats(t, "js"), ["public-user-channel"])

    def test_postgres_changes_only_channel_is_not_public_user_channel(self):
        t = SUPA + ("supabase.channel(`db:${userId}`).on('postgres_changes', { event: '*', schema: 'public', "
                    "table: 'todos' }, cb).subscribe()")
        self.assertEqual(cats(t, "js"), [])

    def test_filter_on_user_is_not_access(self):
        t = SUPA + ("supabase.channel('feed').on('postgres_changes', { event: '*', schema: 'public', table: 'messages', "
                    "filter: `user_id=eq.${uid}` }, cb).subscribe()")
        found = analyze(t, "js")
        self.assertEqual([f["category"] for f in found], ["filter-not-access"])
        self.assertIn("messages", found[0]["message"])
        self.assertEqual(found[0]["severity"], "medium")

    def test_title_in_topic(self):
        t = SUPA + "supabase.channel(`chat:${chat.title}`, { config: { private: true } }).on('broadcast', {event:'m'}, cb).subscribe()"
        self.assertEqual(cats(t, "js"), ["content-in-topic"])

    def test_commented_out_code_is_ignored(self):
        t = SUPA + "// supabase.channel(`tasks:${userId}`).on('broadcast', {event:'x'}, cb).subscribe()"
        self.assertEqual(cats(t, "js"), [])

    def test_not_supabase_file_is_ignored(self):
        self.assertEqual(cats("const c = tv.channel(`news:${id}`)", "js"), [])


class SocketChecks(unittest.TestCase):
    IO = "const { Server } = require('socket.io')\nconst io = new Server(3000)\n"

    def test_client_chosen_room(self):
        t = self.IO + "io.on('connection', (socket) => { socket.on('sub', ({ userId }) => { socket.join(`user:${userId}`) }) })"
        self.assertEqual(cats(t, "js"), ["client-chosen-room"])

    def test_function_handler_param(self):
        t = self.IO + "io.on('connection', function (socket) { socket.on('sub', function (room) { socket.join(room) }) })"
        self.assertEqual(cats(t, "js"), ["client-chosen-room"])

    def test_room_from_handshake_query(self):
        t = self.IO + "io.on('connection', (socket) => { socket.join(socket.handshake.query.room) })"
        self.assertEqual(cats(t, "js"), ["client-chosen-room"])

    def test_room_from_session_is_fine(self):
        t = self.IO + "io.on('connection', (socket) => { socket.join(`user:${socket.data.user.id}`) })"
        self.assertEqual(cats(t, "js"), [])

    def test_access_check_before_join_is_fine(self):
        t = self.IO + ("io.on('connection', (socket) => { socket.on('open', async ({ chatId }) => {"
                       " if (!(await canJoinChat(socket.data.user.id, chatId))) return; socket.join(`chat:${chatId}`) }) })")
        self.assertEqual(cats(t, "js"), [])

    def test_array_and_path_join_are_not_rooms(self):
        t = self.IO + "io.on('connection', (socket) => { socket.on('x', (names) => { const a = names.join(', '); path.join(names) }) })"
        self.assertEqual(cats(t, "js"), [])

    def test_emit_to_everyone_with_user_data(self):
        t = self.IO + "io.emit('update', { title: job.title, userId: job.userId })"
        self.assertEqual(cats(t, "js"), ["broadcast-to-all"])

    def test_emit_to_room_is_fine(self):
        t = self.IO + "io.to(`user:${id}`).emit('update', { title: job.title })"
        self.assertEqual(cats(t, "js"), [])

    def test_ws_clients_foreach_send(self):
        t = self.IO + "wss.clients.forEach((c) => c.send(JSON.stringify({ message: m })))"
        self.assertEqual(cats(t, "js"), ["broadcast-to-all"])

    def test_python_join_room_from_payload(self):
        t = "from flask_socketio import SocketIO, join_room\n@socketio.on('join')\ndef on_join(data):\n    join_room(data['room'])\n"
        self.assertEqual(cats(t, "py"), ["client-chosen-room"])

    def test_python_enter_room_from_payload(self):
        t = "import socketio\nsio = socketio.AsyncServer()\n@sio.event\nasync def join(sid, data):\n    await sio.enter_room(sid, data['room'])\n"
        self.assertEqual(cats(t, "py"), ["client-chosen-room"])

    def test_python_checked_join_is_fine(self):
        t = ("from flask_socketio import join_room\n@socketio.on('join')\ndef on_join(data):\n"
             "    if not is_member(current_user.id, data['room']):\n        return\n    join_room(data['room'])\n")
        self.assertEqual(cats(t, "py"), [])

    def test_python_emit_without_room(self):
        t = "from flask_socketio import SocketIO\nsocketio = SocketIO()\nsocketio.emit('t', {'title': c.title})\n"
        self.assertEqual(cats(t, "py"), ["broadcast-to-all"])
        t2 = "from flask_socketio import SocketIO\nsocketio = SocketIO()\nsocketio.emit('t', {'title': c.title}, to=room)\n"
        self.assertEqual(cats(t2, "py"), [])


class OtherChecks(unittest.TestCase):
    def test_pusher_public_per_user_channel(self):
        t = "import Pusher from 'pusher-js'\nconst p = new Pusher(k)\np.subscribe(`user-${user.id}`)"
        self.assertEqual(cats(t, "js"), ["public-pusher-channel"])

    def test_pusher_private_channel_is_fine(self):
        t = "import Pusher from 'pusher-js'\nconst p = new Pusher(k)\np.subscribe(`private-user-${user.id}`)"
        self.assertEqual(cats(t, "js"), [])

    def test_open_realtime_policy(self):
        t = "create policy \"all\" on realtime.messages for select to authenticated using (true);"
        self.assertEqual(cats(t, "sql"), ["open-realtime-policy"])

    def test_scoped_realtime_policy_is_fine(self):
        t = ("create policy \"own\" on realtime.messages for select to authenticated "
             "using (realtime.topic() = 'tasks:' || (select auth.uid())::text);")
        self.assertEqual(cats(t, "sql"), [])

    def test_open_table_policy_is_not_this_tool(self):
        self.assertEqual(cats("create policy p on public.todos for select using (true);", "sql"), [])

    def test_firestore_rules(self):
        self.assertEqual(cats("match /a/{b} { allow read: if true; }", "rules"), ["open-rules"])
        self.assertEqual(cats("match /a/{b} { allow read, write; }", "rules"), ["open-rules"])
        self.assertEqual(cats("match /a/{b} { allow read: if request.auth != null; }", "rules"), [])
        self.assertEqual(cats("match /a/{b} { allow write: if true; }", "rules"), [])

    def test_rtdb_rules(self):
        self.assertEqual(cats('{"rules": {".read": true}}', "rtdb"), ["open-rules"])
        self.assertEqual(cats('{"rules": {".read": "auth != null"}}', "rtdb"), [])

    def test_lang_of(self):
        self.assertEqual(lang_of("a/b.tsx"), "js")
        self.assertEqual(lang_of("firestore.rules"), "rules")
        self.assertEqual(lang_of("database.rules.json"), "rtdb")
        self.assertEqual(lang_of("package.json"), None)
        self.assertEqual(lang_of("README.md"), None)


class Scanner(unittest.TestCase):
    def run_scan(self, *args):
        r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "scan.py"), *args], capture_output=True, text=True,
                           timeout=60)
        return r.returncode, r.stdout + r.stderr

    def test_leaky_fixture(self):
        findings, summary = scan_tree(os.path.join(FIX, "leaky-app"))
        got = sorted((f["category"], f["file"]) for f in findings)
        expected = sorted([
            ("public-user-channel", "lib/taskUpdates.ts"), ("public-user-channel", "lib/taskUpdates.ts"),
            ("content-in-topic", "lib/taskUpdates.ts"), ("filter-not-access", "lib/taskUpdates.ts"),
            ("client-chosen-room", "server/socket.js"), ("broadcast-to-all", "server/socket.js"),
            ("client-chosen-room", "server/events.py"), ("broadcast-to-all", "server/events.py"),
            ("open-rules", "firestore.rules"), ("open-rules", "database.rules.json"),
            ("open-realtime-policy", "supabase/migrations/20261201_init.sql"),
            ("table-without-rls", "supabase/migrations"), ("public-pusher-channel", "lib/pusher.js"),
        ])
        self.assertEqual(got, expected)
        self.assertEqual(summary["live_tables"], ["messages"])

    def test_safe_fixture_is_clean(self):
        findings, summary = scan_tree(os.path.join(FIX, "safe-app"))
        self.assertEqual(findings, [])
        self.assertEqual(summary["rls_tables"], ["messages"])
        self.assertEqual(summary["realtime_policies"], 1)

    def test_exit_codes_and_json(self):
        code, out = self.run_scan("project", os.path.join(FIX, "leaky-app"))
        self.assertEqual(code, 1)
        self.assertIn("public-user-channel", out)
        code, out = self.run_scan("project", os.path.join(FIX, "safe-app"))
        self.assertEqual(code, 0)
        self.assertIn("three-browser test", out)
        code, out = self.run_scan("project", os.path.join(FIX, "leaky-app"), "--json")
        self.assertEqual(code, 1)
        self.assertEqual(len(json.loads(out)["findings"]), 13)
        code, _ = self.run_scan("project", "/no/such/folder")
        self.assertEqual(code, 2)

    def test_ignore_file_and_marker(self):
        d = tempfile.mkdtemp()
        try:
            shutil.copytree(os.path.join(FIX, "leaky-app"), os.path.join(d, "app"))
            root = os.path.join(d, "app")
            wr(os.path.join(root, ".realtimeguardignore"), "*.rules\ndatabase.rules.json\n")
            p = os.path.join(root, "lib", "pusher.js")
            t = rd(p).replace("export const listen", "// realtime-guard: ignore demo channel\nexport const listen")
            wr(p, t)
            cats_ = [f["category"] for f in scan_tree(root)[0]]
            self.assertNotIn("open-rules", cats_)
            self.assertNotIn("public-pusher-channel", cats_)
            self.assertIn("public-user-channel", cats_)
        finally:
            shutil.rmtree(d)

    def test_no_migrations_folder_no_project_findings(self):
        d = tempfile.mkdtemp()
        try:
            wr(os.path.join(d, "a.ts"), SUPA + "supabase.channel('f').on('postgres_changes', {event:'*', "
                                                           "schema:'public', table:'todos'}, cb).subscribe()")
            self.assertEqual(scan_tree(d)[0], [])
        finally:
            shutil.rmtree(d)


class Hook(unittest.TestCase):
    LEAK = SUPA + "export const w = (userId) => supabase.channel(`tasks:${userId}`).on('broadcast', {event:'x'}, cb).subscribe()\n"
    SAFE = SUPA + "export const w = (userId) => supabase.channel(`tasks:${userId}`, { config: { private: true } }).on('broadcast', {event:'x'}, cb).subscribe()\n"

    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def ev(self, tool, **inp):
        return {"tool_name": tool, "tool_input": inp, "cwd": self.d}

    def test_write_leak_is_denied(self):
        out = run_hook(self.ev("Write", file_path=os.path.join(self.d, "lib/rt.ts"), content=self.LEAK))
        self.assertEqual(decision(out), "deny")
        self.assertIn("public-user-channel", reason(out))
        self.assertIn("ask the user", reason(out))

    def test_write_safe_passes(self):
        self.assertIsNone(run_hook(self.ev("Write", file_path=os.path.join(self.d, "rt.ts"), content=self.SAFE)))

    def test_medium_asks(self):
        t = "const { Server } = require('socket.io')\nio.emit('u', { title: t })\n"
        out = run_hook(self.ev("Write", file_path=os.path.join(self.d, "s.js"), content=t))
        self.assertEqual(decision(out), "ask")

    def test_edit_only_reports_new_problems(self):
        p = os.path.join(self.d, "rt.ts")
        wr(p, self.LEAK)
        out = run_hook(self.ev("Edit", file_path=p, old_string="export const w", new_string="export const watch"))
        self.assertIsNone(out)

    def test_edit_that_fixes_passes_and_edit_that_breaks_is_denied(self):
        p = os.path.join(self.d, "rt.ts")
        wr(p, self.SAFE)
        out = run_hook(self.ev("Edit", file_path=p, old_string=", { config: { private: true } }", new_string=""))
        self.assertEqual(decision(out), "deny")
        out = run_hook(self.ev("MultiEdit", file_path=p, edits=[{"old_string": "export const w", "new_string": "export const v"}]))
        self.assertIsNone(out)

    def test_modes(self):
        e = self.ev("Write", file_path=os.path.join(self.d, "rt.ts"), content=self.LEAK)
        self.assertEqual(decision(run_hook(e, {"REALTIME_LEAK_GUARD_MODE": "ask"})), "ask")
        warn = run_hook(e, {"REALTIME_LEAK_GUARD_MODE": "warn"})
        self.assertIn("systemMessage", warn)
        self.assertIsNone(run_hook(e, {"REALTIME_LEAK_GUARD_MODE": "off"}))

    def test_marker_added_with_finding_asks(self):
        t = self.LEAK.replace("export const w", "// realtime-guard: ignore demo\nexport const w")
        out = run_hook(self.ev("Write", file_path=os.path.join(self.d, "rt.ts"), content=t))
        self.assertEqual(decision(out), "ask")
        self.assertIn("ignore marker", reason(out))

    def test_existing_marker_is_respected(self):
        p = os.path.join(self.d, "rt.ts")
        t = self.LEAK.replace("export const w", "// realtime-guard: ignore demo\nexport const w")
        wr(p, t)
        out = run_hook(self.ev("Edit", file_path=p, old_string="cb).subscribe()", new_string="cb2).subscribe()"))
        self.assertIsNone(out)

    def test_ignore_file_edit_asks_and_ignored_path_passes(self):
        out = run_hook(self.ev("Write", file_path=os.path.join(self.d, ".realtimeguardignore"), content="*.ts\n"))
        self.assertEqual(decision(out), "ask")
        wr(os.path.join(self.d, ".realtimeguardignore"), "demo/*\n")
        self.assertIsNone(run_hook(self.ev("Write", file_path=os.path.join(self.d, "demo", "rt.ts"), content=self.LEAK)))

    def test_relative_path_and_other_tools(self):
        out = run_hook(self.ev("Write", file_path="rt.ts", content=self.LEAK))
        self.assertEqual(decision(out), "deny")
        self.assertIsNone(run_hook(self.ev("Bash", command="echo hi")))
        self.assertIsNone(run_hook(self.ev("Write", file_path=os.path.join(self.d, "notes.md"), content=self.LEAK)))

    def test_bad_input_never_breaks(self):
        r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "guard.py")], input="not json", capture_output=True,
                           text=True, timeout=30)
        self.assertEqual(r.returncode, 0)
        self.assertIsNone(run_hook({"tool_name": "Write", "tool_input": "x"}))
        self.assertIsNone(run_hook([1, 2]))


if __name__ == "__main__":
    unittest.main(verbosity=1)
