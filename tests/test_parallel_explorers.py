#!/usr/bin/env python3
"""explore(tasks=[...]) runs sub-agents in parallel, each with its own client.

A free-form pass is one conversation: while a sub-agent works, the lead waits
inside its explore call. Run one at a time, a pass held one slot of a 4-slot
ninfer and left three idle. Against a fake server that counts requests in
flight: three tasks given at once overlap; with parallel 1 they don't.
"""

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "harness" / "audit_runner.py"


def server():
    state = {"inflight": 0, "max": 0, "lead_bodies": []}
    lock = threading.Lock()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            with lock:
                state["inflight"] += 1
                state["max"] = max(state["max"], state["inflight"])
            try:
                msgs = body.get("messages", [])
                system = msgs[0]["content"] if msgs else ""
                msg = {"role": "assistant", "content": "PHASE DONE"}
                finish = "stop"
                if "for a lead auditor" in system:             # a sub-agent
                    time.sleep(1.0)
                    msg = {"role": "assistant", "content": "a finding\nPHASE DONE"}
                elif "planned and run" in system:             # the free-form lead
                    with lock:
                        state["lead_bodies"].append(body)
                    if not any(m.get("role") == "tool" for m in msgs):
                        msg = {"role": "assistant", "content": "", "tool_calls": [{
                            "id": "c1", "type": "function", "function": {
                                "name": "explore", "arguments": json.dumps(
                                    {"tasks": ["look at a", "look at b", "look at c"]})}}]}
                        finish = "tool_calls"
                out = json.dumps({
                    "id": "x", "object": "chat.completion", "model": body.get("model"),
                    "choices": [{"index": 0, "finish_reason": finish, "message": msg}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 3,
                              "total_tokens": 103}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
            finally:
                with lock:
                    state["inflight"] -= 1

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, state


class TestParallelExplorers(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        self.repo = self.dir / "target"
        (self.repo / "src").mkdir(parents=True)
        (self.repo / "src" / "main.c").write_text("int main(void){return 0;}\n")
        self.srv, self.state = server()

    def tearDown(self):
        self.srv.shutdown()
        self.td.cleanup()

    def run_pass(self, parallel):
        cfg = {
            "base_url": f"http://127.0.0.1:{self.srv.server_address[1]}/v1",
            "api_key": "test", "model": "fake", "stream": False, "tool_mode": "auto",
            "max_tokens": 0, "context_tokens": 131072, "request_timeout": 30,
            "max_retries": 1, "allow_shell": False, "injection_scan": False,
            "gate_retries": 0, "skill_root": "..", "notes_dirname": "audit-notes-par", "notes_root": "in-repo",
            "module": "A", "freeform_explorer_parallel": parallel,
            "backends": [{"name": "srv", "slots": 4}],
        }
        p = self.dir / "config.json"
        p.write_text(json.dumps(cfg))
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        r = subprocess.run(
            [sys.executable, str(RUNNER), "--config", str(p), "--repo", str(self.repo),
             "--no-model-preflight", "--only", "phase6_freeform", "--no-blind"],
            capture_output=True, text=True, encoding="utf-8", timeout=300, env=env)
        return r.stdout + r.stderr

    def test_three_tasks_run_at_once(self):
        out = self.run_pass(3)
        self.assertIn("explore: 3 sub-agents, 3 at a time", out, out[-3000:])
        self.assertGreaterEqual(self.state["max"], 3, out[-2000:])
        # the lead got all three reports back, in task order
        last = self.state["lead_bodies"][-1]["messages"]
        tool_text = next(m["content"] for m in last if m.get("role") == "tool")
        self.assertLess(tool_text.index("[explorer 1 report"),
                        tool_text.index("[explorer 3 report"))
        self.assertEqual(tool_text.count("a finding"), 3)

    def test_parallel_one_runs_them_in_turn(self):
        out = self.run_pass(1)
        self.assertIn("explore: 3 sub-agents, 1 at a time", out, out[-3000:])
        self.assertEqual(self.state["max"], 1)


if __name__ == "__main__":
    unittest.main()
