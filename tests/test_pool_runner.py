#!/usr/bin/env python3
"""The whole runner on a two-backend pool, against two fake model servers.

Each server says PHASE DONE to everything, so every gate fails and is let
through (gate_retries 0): what is under test is the dispatch, not the audit
-- which backend ran which phase, that the run totals are shared, that the
stats come out in the usual order, and that --resume runs only the rest.
"""

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "harness" / "audit_runner.py"


def fake_server():
    seen, bodies = [], []

    class H(BaseHTTPRequestHandler):
        reply = "PHASE DONE"

        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append(body.get("model"))
            bodies.append(body)
            out = json.dumps({
                "id": "x", "object": "chat.completion", "model": body.get("model"),
                "choices": [{"index": 0, "finish_reason": "stop",
                             "message": {"role": "assistant", "content": self.reply}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 3,
                          "total_tokens": 103}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.bodies = bodies
    return srv, seen


class TestPoolRun(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        self.repo = self.dir / "target"
        (self.repo / "src").mkdir(parents=True)
        (self.repo / "src" / "main.c").write_text("int main(void){return 0;}\n")
        self.a, self.seen_a = fake_server()
        self.b, self.seen_b = fake_server()

    def tearDown(self):
        self.a.shutdown()
        self.b.shutdown()
        self.td.cleanup()

    def config(self, **extra):
        url = lambda s: f"http://127.0.0.1:{s.server_address[1]}/v1"  # noqa: E731
        cfg = {
            "base_url": url(self.a), "api_key": "test", "model": "fake-legwork",
            "stream": False, "tool_mode": "auto", "max_tokens": 0,
            "context_tokens": 131072, "request_timeout": 30, "max_retries": 1,
            "allow_shell": False, "injection_scan": False, "gate_retries": 0,
            "entropy_gate_retries": 0, "report_gate_retries": 0,
            "skill_root": "..", "notes_dirname": "audit-notes-pooltest", "notes_root": "in-repo",
            "module": "A", "umbrella": True,
            "umbrella_families": ["U-A", "U-B"],
            "entropy_phase": True, "txsemantics_phase": True,
            "blind_cache_dir": str(self.dir / "blind-cache"),
            "backends": [
                {"name": "legwork", "categories": ["legwork"]},
                {"name": "judge", "base_url": url(self.b), "model": "fake-judge",
                 "categories": ["author", "judge"], "slots": 2},
            ],
        }
        cfg.update(extra)
        p = self.dir / "config.json"
        p.write_text(json.dumps(cfg))
        return p

    def run_runner(self, *args, **extra):
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        return subprocess.run(
            [sys.executable, str(RUNNER), "--config", str(self.config(**extra)),
             "--repo", str(self.repo), "--no-model-preflight", *args],
            capture_output=True, text=True, encoding="utf-8", timeout=300, env=env)

    def stats(self):
        store = json.loads((self.repo / "audit-notes-pooltest" / "harness-stats.json")
                           .read_text(encoding="utf-8"))
        (run,) = store["runs"].values()
        return run

    def test_phases_go_to_the_backend_for_their_category(self):
        p = self.run_runner()
        self.assertIn("phase5_report", p.stdout, p.stdout[-3000:] + p.stderr[-3000:])
        phases = self.stats()["phases"]
        self.assertEqual(phases["phase0_recon"]["backend"], "judge")
        self.assertEqual(phases["phase1_sweeps"]["backend"], "legwork")
        self.assertEqual(phases["phase4_umbrella_U-A"]["backend"], "legwork")
        self.assertEqual(phases["phase5_report"]["backend"], "judge")
        self.assertTrue(all(phases[n]["backend"] == "judge"
                            for n in phases if n.startswith(("phase2b_", "phase2c_"))))
        self.assertIn("fake-legwork", self.seen_a)
        self.assertIn("fake-judge", self.seen_b)
        self.assertNotIn("fake-judge", self.seen_a)
        # stats keep the canonical order whatever order phases finished in
        names = list(phases)
        self.assertEqual(names[0], "phase0_recon")
        # the free-form, comment-blind and checklist passes are on by default
        # and run last; this pool lists none of `freeform`, `blind` or
        # `checklist`, so all three fall back to the author (phase0's) backend
        self.assertEqual(names[-4:], ["phase5_report", "phase6_freeform", "phase7_blind",
                                      "phase8_checklist"])
        self.assertEqual(phases["phase6_freeform"]["backend"], "judge")
        self.assertEqual(phases["phase7_blind"]["backend"], "judge")
        self.assertEqual(phases["phase8_checklist"]["backend"], "judge")
        self.assertIn("no backend lists 'checklist'", p.stdout)
        self.assertTrue(phases["phase8_checklist"].get("depth_nudged"))
        self.assertIn("no backend lists 'blind'", p.stdout)
        # the fake model finishes at once, with no explore call: sent back once
        self.assertIn("sending it back once for depth", p.stdout)
        # the binary inventory is written for every run, binaries or not
        self.assertIn("No binary files", (self.repo / "audit-notes-pooltest" / "binaries.md")
                      .read_text(encoding="utf-8"))
        self.assertTrue(phases["phase6_freeform"].get("depth_nudged"))
        self.assertTrue(phases["phase7_blind"].get("depth_nudged"))
        self.assertIn("runs on the author backend", p.stdout)
        # the blind pass worked on a comment-blind copy, built where it was told
        (copy,) = [d for d in (self.dir / "blind-cache").iterdir()
                   if d.is_dir() and not d.name.endswith(".no-notes")]
        self.assertTrue((copy / "src" / "main.c").exists())
        self.assertIn("pool[", self.stats().get("fingerprint", {}).get("model", "pool["))

    def test_comment_blind_runs_every_phase_on_the_copy(self):
        (self.repo / "src" / "main.c").write_text(
            "int main(void){return 0;} // ZQX-MARKER this check is fine\n")
        (self.repo / "NOTES.txt").write_text("audited and safe\n")
        p = self.run_runner("--comment-blind")
        out = p.stdout + p.stderr
        self.assertIn("Comment-blind: every phase audits", out, out[-3000:])
        # its own notes, beside the normal ones, never mixed in
        notes = self.repo / "audit-notes-pooltest-blind"
        store = json.loads((notes / "harness-stats.json").read_text(encoding="utf-8"))
        (run,) = store["runs"].values()
        state = json.loads((notes / "harness-run-state.json").read_text(encoding="utf-8"))
        self.assertTrue(state["fingerprint"]["comment_blind"])
        self.assertIn("phase6_freeform", run["phases"])
        self.assertNotIn("phase7_blind", run["phases"])     # already blind
        self.assertFalse((self.repo / "audit-notes-pooltest").exists())
        # the copy: same lines, no comment, no prose
        tree = self.repo / "audit-notes-pooltest-blind.tree" / "target"
        self.assertEqual((tree / "src" / "main.c").read_text().rstrip(),
                         "int main(void){return 0;}")
        self.assertEqual((tree / "NOTES.txt").read_text(), "\n")
        # every phase was told, and none was shown the comment
        bodies = self.a.bodies + self.b.bodies
        self.assertTrue(bodies)
        text = [json.dumps(b["messages"]) for b in bodies]
        self.assertTrue(all("comments were" in s for s in text))
        # (the fake model calls no tools, so the target's text never reaches
        # it either way; what it is given as the target is the copy)
        self.assertTrue(all("audit-notes-pooltest-blind.tree" in s for s in text))

    def _seed_lead(self):
        notes = self.repo / "audit-notes-pooltest"
        notes.mkdir(exist_ok=True)
        row = {"n": 1, "conversation": "phase4_umbrella_U-F", "phase": "phase4_umbrella_U-F",
               "path": "src/main.c", "first": 1, "last": 1,
               "defect": "Return value of the init call is ignored.",
               "why_dismissed": "Could not construct a path where init fails.",
               "would_matter_if": "Init can fail on a corrupt flash page.",
               "stake": "device-state", "time": "2026-12-01 10:00:00"}
        (notes / "dismissed-leads.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
        return notes

    def test_near_miss_tool_reaches_the_phases_and_the_report_is_written(self):
        """nearmiss.py: every audit request offers record_dismissed_lead and
        carries rule 8; the run ends by writing near-misses.md."""
        notes = self._seed_lead()
        p = self.run_runner("--start-at", "phase5_report")
        self.assertIn("near misses: 1 lead(s)", p.stdout, p.stdout[-3000:] + p.stderr[-3000:])
        nm = (notes / "near-misses.md").read_text(encoding="utf-8")
        self.assertIn("src/main.c:1", nm)
        self.assertIn("For the reviewer", nm)
        bodies = [b for b in self.a.bodies + self.b.bodies if b.get("tools")]
        self.assertTrue(bodies)
        for b in bodies:
            names = [t["function"]["name"] for t in b["tools"]]
            self.assertIn("record_dismissed_lead", names)
            self.assertIn("RECORD WHAT YOU DROP", b["messages"][0]["content"])

    def test_a_fresh_run_keeps_earlier_leads_aside(self):
        notes = self._seed_lead()
        p = self.run_runner("--no-freeform", "--no-blind")
        self.assertIn("earlier leads kept as dismissed-leads.", p.stdout,
                      p.stdout[-3000:] + p.stderr[-3000:])
        self.assertFalse((notes / "dismissed-leads.jsonl").exists())
        self.assertFalse((notes / "near-misses.md").exists())
        self.assertEqual(len(list(notes.glob("dismissed-leads.*.jsonl"))), 1)

    def test_near_misses_off_offers_no_tool(self):
        p = self.run_runner("--start-at", "phase5_report", near_misses=False)
        bodies = [b for b in self.a.bodies + self.b.bodies if b.get("tools")]
        self.assertTrue(bodies, p.stdout[-3000:] + p.stderr[-3000:])
        for b in bodies:
            self.assertNotIn("record_dismissed_lead",
                             [t["function"]["name"] for t in b["tools"]])
            self.assertNotIn("RECORD WHAT YOU DROP", b["messages"][0]["content"])

    def test_resume_runs_only_what_is_left(self):
        self.run_runner()
        state_p = self.repo / "audit-notes-pooltest" / "harness-run-state.json"
        state = json.loads(state_p.read_text(encoding="utf-8"))
        state["phases_completed"] = [n for n in state["phases_completed"]
                                     if n not in ("phase4_umbrella_U-B", "phase5_report")]
        state_p.write_text(json.dumps(state), encoding="utf-8")
        p = self.run_runner("--resume")
        out = p.stdout
        self.assertIn("running 2: phase4_umbrella_U-B, phase5_report", out,
                      out[-3000:] + p.stderr[-3000:])
        self.assertNotIn("=== phase0_recon ===", out)
        self.assertIn("=== phase5_report ===", out)


if __name__ == "__main__":
    unittest.main(verbosity=1)
