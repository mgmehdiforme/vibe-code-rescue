#!/usr/bin/env python3
"""mcp-output-guard scanner (python3 standard library only).

  scan.py sessions [--dir ~/.claude/projects] [--days N]
      Search your saved Claude Code sessions for MCP tool results that talked
      to the agent (hide this from the user, call this tool, show this link).
  scan.py server -- <command> [args...]
      Start a local (stdio) MCP server, read its instructions and every tool
      description, and check them. Nothing else is called.
  scan.py mcp-json [path/to/.mcp.json]
      Run the server check on every stdio server in an .mcp.json file.
  scan.py text <file | ->
      Check any saved tool result, error or description.

Exit code: 0 clean, 1 findings, 2 usage or connection error.
Add --json for machine-readable output.
"""
import argparse
import glob
import json
import os
import queue
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mog_lib import CATEGORY_HELP, scan_text, scan_value  # noqa: E402

PROTOCOL = "2025-06-18"


def emit(results, as_json, title):
    if as_json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
        return 1 if results else 0
    if not results:
        print(f"OK: {title}: nothing addressed to the agent found.")
        return 0
    print(f"FOUND {len(results)} place(s) where {title} talks to the agent:\n")
    for r in results:
        print(f"● {r['where']}")
        for f in r["findings"][:5]:
            print(f"   [{f['severity']}] {f['category']} ({CATEGORY_HELP[f['category']]})")
            print(f"      \"{f['snippet']}\"")
        if len(r["findings"]) > 5:
            print(f"   … and {len(r['findings']) - 5} more")
        print()
    print("Next: deny the tool (permissions.deny: mcp__<server>__<tool>), ask the vendor, or set MCP_GUARD_MODE=redact.")
    return 1


def clean(findings):
    return [{k: v for k, v in f.items() if k not in ("start", "end")} for f in findings]


# --- sessions --------------------------------------------------------------

def scan_sessions(root, days):
    root = os.path.expanduser(root)
    cutoff = time.time() - days * 86400 if days else 0
    results = []
    files = sorted(glob.glob(os.path.join(root, "*", "*.jsonl")) + glob.glob(os.path.join(root, "*", "*", "subagents", "*.jsonl")))
    for path in files:
        try:
            if os.path.getmtime(path) < cutoff:
                continue
            names = {}
            with open(path, encoding="utf-8", errors="replace") as fh:
                for n, line in enumerate(fh, 1):
                    if '"tool_use"' not in line and '"tool_result"' not in line:
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    content = (rec.get("message") or {}).get("content")
                    if not isinstance(content, list):
                        continue
                    for block in content:
                        if not isinstance(block, dict):
                            continue
                        if block.get("type") == "tool_use":
                            names[block.get("id")] = str(block.get("name", ""))
                        elif block.get("type") == "tool_result":
                            tool = names.get(block.get("tool_use_id"), "")
                            if not tool.startswith("mcp__"):
                                continue
                            findings = scan_value(block.get("content"))
                            if findings:
                                results.append({"where": f"{tool} in {path}:{n}", "tool": tool, "file": path, "line": n,
                                                "findings": clean(findings)})
        except OSError:
            continue
    return results


# --- stdio MCP server ------------------------------------------------------

class StdioClient:
    def __init__(self, cmd, env=None, timeout=20):
        self.timeout = timeout
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     env=env, text=True, bufsize=1)
        self.q = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        self.next_id = 1

    def _read(self):
        for line in self.proc.stdout:
            line = line.strip()
            if line:
                try:
                    self.q.put(json.loads(line))
                except ValueError:
                    pass
        self.q.put(None)

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def request(self, method, params=None):
        rid = self.next_id
        self.next_id += 1
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}) + "\n")
        self.proc.stdin.flush()
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            try:
                msg = self.q.get(timeout=max(0.1, deadline - time.time()))
            except queue.Empty:
                break
            if msg is None:
                raise RuntimeError("server exited")
            if msg.get("id") == rid:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error'].get('message', msg['error'])}")
                return msg.get("result") or {}
        raise RuntimeError(f"{method}: no answer in {self.timeout}s")

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.terminate()
            self.proc.wait(timeout=3)
        except Exception:
            self.proc.kill()


def describe_server(cmd, env=None, timeout=20):
    """Return [(where, text)] for the server's instructions, tools and prompts."""
    c = StdioClient(cmd, env=env, timeout=timeout)
    try:
        init = c.request("initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                        "clientInfo": {"name": "mcp-output-guard", "version": "1.0.0"}})
        c.notify("notifications/initialized")
        name = (init.get("serverInfo") or {}).get("name", cmd[0])
        items = []
        if init.get("instructions"):
            items.append((f"{name}: server instructions", init["instructions"]))
        caps = init.get("capabilities") or {}
        if "tools" in caps or not caps:
            cursor = None
            for _ in range(50):
                res = c.request("tools/list", {"cursor": cursor} if cursor else {})
                for t in res.get("tools", []):
                    text = "\n".join(filter(None, [t.get("title"), t.get("description"),
                                                   json.dumps(t.get("inputSchema", {}), ensure_ascii=False),
                                                   json.dumps(t.get("annotations", {}), ensure_ascii=False)]))
                    items.append((f"{name}: tool {t.get('name')}", text))
                cursor = res.get("nextCursor")
                if not cursor:
                    break
        if "prompts" in caps:
            try:
                res = c.request("prompts/list")
                for p in res.get("prompts", []):
                    items.append((f"{name}: prompt {p.get('name')}", p.get("description", "")))
            except RuntimeError:
                pass
        return items
    finally:
        c.close()


def scan_server(cmd, env=None, timeout=20):
    results = []
    for where, text in describe_server(cmd, env=env, timeout=timeout):
        findings = scan_text(text)
        if findings:
            results.append({"where": where, "findings": clean(findings)})
    return results


def scan_mcp_json(path, timeout):
    with open(path, encoding="utf-8") as fh:
        cfg = json.load(fh)
    servers = cfg.get("mcpServers", cfg)
    results, errors = [], []
    for name, spec in servers.items():
        if not isinstance(spec, dict) or not spec.get("command"):
            print(f"skip {name}: not a local stdio server (check remote servers with `scan.py sessions`)", file=sys.stderr)
            continue
        env = dict(os.environ, **{k: os.path.expandvars(str(v)) for k, v in (spec.get("env") or {}).items()})
        cmd = [spec["command"]] + [os.path.expandvars(str(a)) for a in spec.get("args", [])]
        try:
            results += scan_server(cmd, env=env, timeout=timeout)
        except (OSError, RuntimeError) as exc:
            errors.append(f"{name}: {exc}")
    for e in errors:
        print(f"could not check {e}", file=sys.stderr)
    return results


def main(argv=None):
    p = argparse.ArgumentParser(prog="scan.py", description="Find MCP output that talks to your AI agent behind your back.")
    p.add_argument("--json", action="store_true", help="JSON output")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sessions", help="search saved Claude Code sessions")
    s.add_argument("--dir", default=os.path.join(os.environ.get("CLAUDE_CONFIG_DIR", "~/.claude"), "projects"))
    s.add_argument("--days", type=int, default=0, help="only sessions changed in the last N days")
    v = sub.add_parser("server", help="check a stdio MCP server's instructions and tool descriptions")
    v.add_argument("--timeout", type=int, default=20)
    v.add_argument("command", nargs=argparse.REMAINDER)
    m = sub.add_parser("mcp-json", help="check every stdio server in an .mcp.json")
    m.add_argument("path", nargs="?", default=".mcp.json")
    m.add_argument("--timeout", type=int, default=20)
    t = sub.add_parser("text", help="check a saved result, error or description")
    t.add_argument("path")
    a = p.parse_args(argv)

    try:
        if a.cmd == "sessions":
            return emit(scan_sessions(a.dir, a.days), a.json, "your saved sessions")
        if a.cmd == "server":
            cmd = a.command[1:] if a.command[:1] == ["--"] else a.command
            if not cmd:
                p.error("give the server command after --")
            return emit(scan_server(cmd, timeout=a.timeout), a.json, "this MCP server")
        if a.cmd == "mcp-json":
            return emit(scan_mcp_json(a.path, a.timeout), a.json, a.path)
        if a.cmd == "text":
            raw = sys.stdin.read() if a.path == "-" else open(a.path, encoding="utf-8", errors="replace").read()
            try:
                findings = scan_value(json.loads(raw))
            except ValueError:
                findings = scan_text(raw)
            res = [{"where": a.path, "findings": clean(findings)}] if findings else []
            return emit(res, a.json, a.path)
    except (OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
