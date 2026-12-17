#!/usr/bin/env python3
"""The backend benchmark: answer parsing, scoring, and a run against two
fake model servers that give a right and a wrong answer."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))
sys.path.insert(0, str(ROOT / "tests"))

import bench                                              # noqa: E402
from test_pool_runner import fake_server                  # noqa: E402

VERDICT_TASK = {
    "id": "t-verdict", "kind": "verdict", "category": "judge",
    "question": "Is it broken?",
    "expect": {"verdict": "DEFECT",
               "evidence_any": [{"file": "src/ui.py", "lines": [100, 120]}],
               "keywords_all": [["\\brate\\b", "sat/vb"], ["unit"]]},
}
INV_TASK = {
    "id": "t-inv", "kind": "inventory", "category": "legwork", "question": "List them.",
    "expect": {"items": [{"site": "src/a.py:10", "tag": "x"},
                         {"site": "src/a.py:50", "tag": "y"}],
               "line_tolerance": 3},
}


def fenced(obj):
    return "Here is my answer.\n```json\n" + json.dumps(obj) + "\n```\nPHASE DONE"


class TestParse(unittest.TestCase):
    def test_the_last_fenced_block_wins(self):
        t = "```json\n{\"verdict\": \"CLEAN\"}\n```\nthen\n" + fenced({"verdict": "DEFECT"})
        self.assertEqual(bench.parse_answer(t)["verdict"], "DEFECT")

    def test_a_bare_object_is_found(self):
        t = 'I conclude {"verdict": "CLEAN", "evidence": []} PHASE DONE'
        self.assertEqual(bench.parse_answer(t)["verdict"], "CLEAN")

    def test_no_answer(self):
        self.assertIsNone(bench.parse_answer("PHASE DONE"))
        self.assertIsNone(bench.parse_answer(None))


class TestScore(unittest.TestCase):
    def test_a_full_answer(self):
        a = {"verdict": "DEFECT", "evidence": ["src/ui.py:118"],
             "reason": "No fee rate and no unit token on the review lines."}
        s = bench.score(VERDICT_TASK, a, "")
        self.assertEqual(s["score"], 1.0)

    def test_the_wrong_verdict_costs_most(self):
        a = {"verdict": "CLEAN", "evidence": ["src/ui.py:118"],
             "reason": "There is a rate and a unit."}
        s = bench.score(VERDICT_TASK, a, "")
        self.assertEqual(s["checks"]["verdict"], 0)
        self.assertLess(s["score"], 0.5)

    def test_both_verdicts_named_is_not_an_answer(self):
        s = bench.score(VERDICT_TASK, {"verdict": "DEFECT or CLEAN"}, "")
        self.assertEqual(s["checks"]["verdict"], 0)

    def test_evidence_must_land_in_the_range(self):
        for ev, ok in ((["src/ui.py:130"], 0), (["./src/ui.py:99-101"], 1),
                       (["`/repo/src/ui.py:110`"], 1), (["src/other.py:110"], 0)):
            with self.subTest(ev=ev):
                s = bench.score(VERDICT_TASK, {"verdict": "DEFECT", "evidence": ev}, "")
                self.assertEqual(s["checks"]["evidence"], ok)

    def test_inventory_recall_tags_precision(self):
        a = {"items": [{"site": "src/a.py:12", "tag": "x"},
                       {"site": "src/a.py:50", "tag": "z"},
                       {"site": "src/b.py:1", "tag": "x"}]}
        s = bench.score(INV_TASK, a, "")
        self.assertEqual(s["checks"], {"recall": 1.0, "tags": 0.5, "precision": 0.667})

    def test_an_unanswered_task_scores_zero(self):
        self.assertEqual(bench.score(INV_TASK, None, "")["score"], 0.0)
        self.assertEqual(bench.score(VERDICT_TASK, None, "")["score"], 0.0)


class TestSection(unittest.TestCase):
    TEXT = "# T\n## §1 A\na\n### X-1 one\nx1\n### X-2 two\nx2\n## §2 B\nb\n"

    def test_a_subsection_stops_at_its_sibling(self):
        self.assertEqual(bench.section(self.TEXT, "### X-1"), "### X-1 one\nx1")

    def test_a_section_takes_its_subsections(self):
        self.assertEqual(bench.section(self.TEXT, "## §1"),
                         "## §1 A\na\n### X-1 one\nx1\n### X-2 two\nx2")

    def test_the_shipped_tasks_resolve(self):
        skill = ROOT
        for t in bench.load_tasks():
            for inj in t.get("inject", []):
                text = (skill / inj["file"]).read_text(encoding="utf-8")
                self.assertTrue(bench.section(text, inj["heading"]), (t["id"], inj))


class TestRun(unittest.TestCase):
    def test_two_backends_scored_side_by_side(self):
        good, _ = fake_server()
        bad, _ = fake_server()
        # fake_server answers PHASE DONE; give each its own canned reply
        good.RequestHandlerClass.reply = fenced(
            {"verdict": "DEFECT", "evidence": ["src/ui.py:110"],
             "reason": "No rate, no unit."})
        bad.RequestHandlerClass.reply = fenced({"verdict": "CLEAN", "evidence": []})
        try:
            with tempfile.TemporaryDirectory() as td:
                td = Path(td)
                (td / "targets" / "demo" / "src").mkdir(parents=True)
                (td / "targets" / "demo" / "src" / "ui.py").write_text("x = 1\n")
                tf = td / "demo.json"
                tf.write_text(json.dumps({"target": {"name": "demo", "commit": ""},
                                          "tasks": [dict(VERDICT_TASK)]}))
                cfgs = []
                for name, srv in (("good", good), ("bad", bad)):
                    p = td / f"config.{name}.json"
                    p.write_text(json.dumps({
                        "base_url": f"http://127.0.0.1:{srv.server_address[1]}/v1",
                        "api_key": "test", "model": f"fake-{name}", "stream": False,
                        "max_retries": 1, "request_timeout": 30}))
                    cfgs.append(str(p))
                out = td / "out"
                bench.main(["--tasks", str(tf), "--targets-dir", str(td / "targets"),
                            "--backend", cfgs[0], "--backend", cfgs[1],
                            "--no-shell", "--out", str(out)])
                doc = json.loads((out / "results.json").read_text(encoding="utf-8"))
                by = {r["backend"]: r for r in doc["results"]}
                self.assertEqual(by["good"]["score"], 1.0, by["good"])
                self.assertEqual(by["bad"]["checks"]["verdict"], 0)
                self.assertTrue((out / "summary.txt").exists())
                self.assertTrue((out / "logs" / "good" / "t-verdict-r1.jsonl").exists())
        finally:
            good.shutdown()
            bad.shutdown()

    def test_the_run_ceilings_are_per_task(self):
        # every reply is 3 output tokens: a ceiling of 3 allows one request
        # per task, and must not carry the first task's usage into the second
        srv, _ = fake_server()
        srv.RequestHandlerClass.reply = fenced(
            {"verdict": "DEFECT", "evidence": ["src/ui.py:110"], "reason": "No rate, no unit."})
        try:
            with tempfile.TemporaryDirectory() as td:
                td = Path(td)
                (td / "targets" / "demo" / "src").mkdir(parents=True)
                (td / "targets" / "demo" / "src" / "ui.py").write_text("x = 1\n")
                tf = td / "demo.json"
                tf.write_text(json.dumps({"target": {"name": "demo", "commit": ""},
                                          "tasks": [dict(VERDICT_TASK),
                                                    dict(VERDICT_TASK, id="t-verdict-2")]}))
                cfg = td / "config.json"
                cfg.write_text(json.dumps({
                    "base_url": f"http://127.0.0.1:{srv.server_address[1]}/v1",
                    "api_key": "test", "model": "fake", "stream": False,
                    "max_retries": 1, "request_timeout": 30, "max_run_output_tokens": 3}))
                out = td / "out"
                bench.main(["--tasks", str(tf), "--targets-dir", str(td / "targets"),
                            "--backend", str(cfg), "--no-shell", "--out", str(out)])
                doc = json.loads((out / "results.json").read_text(encoding="utf-8"))
                self.assertEqual([(r.get("error"), r["score"]) for r in doc["results"]],
                                 [(None, 1.0), (None, 1.0)])
        finally:
            srv.shutdown()

    def test_comment_blind_runs_on_a_stripped_copy(self):
        srv, _ = fake_server()
        srv.RequestHandlerClass.reply = fenced(
            {"verdict": "DEFECT", "evidence": ["src/ui.py:110"], "reason": "No rate, no unit."})
        try:
            with tempfile.TemporaryDirectory() as td:
                td = Path(td)
                (td / "targets" / "demo" / "src").mkdir(parents=True)
                (td / "targets" / "demo" / "src" / "ui.py").write_text(
                    "x = 1  # deliberate, do not report\n")
                tf = td / "demo.json"
                tf.write_text(json.dumps({"target": {"name": "demo", "commit": ""},
                                          "tasks": [dict(VERDICT_TASK)]}))
                cfg = td / "config.json"
                cfg.write_text(json.dumps({
                    "base_url": f"http://127.0.0.1:{srv.server_address[1]}/v1",
                    "api_key": "test", "model": "fake", "stream": False,
                    "max_retries": 1, "request_timeout": 30}))
                out, cache = td / "out", td / "cache"
                bench.main(["--tasks", str(tf), "--targets-dir", str(td / "targets"),
                            "--backend", str(cfg), "--no-shell", "--out", str(out),
                            "--cache-dir", str(cache), "--comment-blind"])
                doc = json.loads((out / "results.json").read_text(encoding="utf-8"))
                self.assertTrue(doc["comment_blind"])
                self.assertEqual(doc["blind_targets"]["demo"]["code_files"], 1)
                self.assertEqual(doc["results"][0]["score"], 1.0)
                blind = cache / "blind" / "demo@head" / "src" / "ui.py"
                self.assertEqual(blind.read_text(), "x = 1\n")
                # the checkout itself is untouched
                self.assertIn("do not report",
                              (td / "targets" / "demo" / "src" / "ui.py").read_text())
        finally:
            srv.shutdown()

    def test_the_blind_brief_says_so(self):
        msgs = bench.build_messages({}, dict(VERDICT_TASK), Path("/t"), ROOT, blind=True)
        self.assertIn(bench.BLIND_NOTE, msgs[1]["content"])
        msgs = bench.build_messages({}, dict(VERDICT_TASK), Path("/t"), ROOT)
        self.assertNotIn(bench.BLIND_NOTE, msgs[1]["content"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
