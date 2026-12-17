#!/usr/bin/env python3
"""notesdir.py (where a run's notes go) and overview_multi.py (one overview
from several runs).

Notes live outside the target by default, one folder per run:
<root>/<repo>/<YYYYMMDD-HHMM>-<tag>. A resume reuses the newest folder with
the same tag; "in-repo" keeps the old layout.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import notesdir as N                                     # noqa: E402
import overview_multi as M                               # noqa: E402
import overview_review as O                              # noqa: E402


class Layout(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.repo = self.tmp / "enabled" / "krux"
        self.repo.mkdir(parents=True)

    def test_tag(self):
        self.assertEqual(N.tag_of("audit-notes-qwen4"), "qwen4")
        self.assertEqual(N.tag_of("audit-notes"), "run")
        self.assertEqual(N.tag_of("audit-notes-qwen4-blind"), "qwen4-blind")
        self.assertEqual(N.tag_of("my notes"), "my-notes")

    def test_default_root_is_beside_the_targets_folder(self):
        cfg = {"notes_dirname": "audit-notes-qwen4"}
        root = N.root_of(cfg, self.repo)
        self.assertEqual(root, (self.tmp / "audits").resolve())
        p = N.resolve(cfg, self.repo, reuse=False, now=0)
        self.assertEqual(p.parent, root / "krux")
        self.assertTrue(p.name.endswith("-qwen4"))
        self.assertNotIn(self.repo.resolve(), p.parents)

    def test_in_repo_keeps_old_layout(self):
        for v in ("in-repo", "", None):
            cfg = {"notes_dirname": "audit-notes-x", "notes_root": v}
            self.assertEqual(N.resolve(cfg, self.repo, reuse=False),
                             self.repo.resolve() / "audit-notes-x")

    def test_absolute_root(self):
        cfg = {"notes_dirname": "audit-notes", "notes_root": str(self.tmp / "elsewhere")}
        p = N.resolve(cfg, self.repo, reuse=False)
        self.assertEqual(p.parent, (self.tmp / "elsewhere" / "krux").resolve())

    def test_fresh_run_new_folder_resume_reuses_newest_same_tag(self):
        cfg = {"notes_dirname": "audit-notes-qwen4"}
        base = self.tmp / "audits" / "krux"
        for name in ("20261201-0900-qwen4", "20261205-0900-qwen4", "20261207-0900-muse"):
            (base / name).mkdir(parents=True)
        self.assertEqual(N.resolve(cfg, self.repo, reuse=True).name, "20261205-0900-qwen4")
        fresh = N.resolve(cfg, self.repo, reuse=False)
        self.assertNotIn(fresh.name, {"20261201-0900-qwen4", "20261205-0900-qwen4"})
        # nothing to resume -> a new folder
        cfg2 = {"notes_dirname": "audit-notes-gemma"}
        self.assertTrue(N.resolve(cfg2, self.repo, reuse=True).name.endswith("-gemma"))

    def test_run_dir_wins(self):
        cfg = {"notes_dirname": "audit-notes-qwen4"}
        p = N.resolve(cfg, self.repo, reuse=True, run_dir=str(self.tmp / "x"))
        self.assertEqual(p, (self.tmp / "x").resolve())

    def test_same_minute_does_not_collide(self):
        cfg = {"notes_dirname": "audit-notes-q"}
        a = N.resolve(cfg, self.repo, reuse=False, now=1_800_000_000)
        a.mkdir(parents=True)
        b = N.resolve(cfg, self.repo, reuse=False, now=1_800_000_000)
        self.assertNotEqual(a, b)

    def test_cache_outside_run_folder(self):
        cfg = {"notes_dirname": "audit-notes-q"}
        notes = N.resolve(cfg, self.repo, reuse=False)
        self.assertEqual(N.cache_dir(notes, self.repo), notes.parent / "_cache" / "blind")
        legacy = self.repo / "audit-notes-q"
        self.assertEqual(N.cache_dir(legacy, self.repo), self.repo / "audit-notes-q.blind")

    def test_target_recorded(self):
        notes = N.resolve({"notes_dirname": "audit-notes"}, self.repo, reuse=False)
        notes.mkdir(parents=True)
        N.write_target(notes, self.repo)
        self.assertEqual(N.target_of(notes), self.repo.resolve())


def report(rows: list[tuple[str, str, str, str]]) -> str:
    lines = ["# Security Audit Report: Demo Wallet", "",
             "- **Commit:** 0123456789abcdef0123456789abcdef01234567", "",
             "## Summary", "", "| ID | Severity | Confidence | Principle | Title |",
             "|---|---|---|---|---|"]
    lines += [f"| {i} | {s} | {c} | {p} | t{i} |" for i, s, c, p in rows]
    lines += ["", "## Findings", "", "## Coverage statement", ""]
    return "\n".join(lines)


class Multi(unittest.TestCase):
    def setUp(self):
        t = Path(tempfile.mkdtemp())
        self.dirs = []
        specs = [
            [("F-001", "High", "High", "P-20"), ("F-002", "Medium", "High", "P-18"),
             ("F-003", "Low", "High", "P-19")],
            [("F-01", "Medium", "High", "P-20"), ("F-02", "Medium", "Low", "P-18")],
        ]
        for n, rows in enumerate(specs):
            d = t / f"2026120{n}-0900-q"
            d.mkdir()
            (d / "report.md").write_text(report(rows), encoding="utf-8")
            self.dirs.append(d)
        self.runs = {L: O.analyse(d) for L, d in zip("AB", self.dirs)}

    def test_grouping_ok(self):
        data = {"issues": [{"title": "key", "members": {"A": ["F-001"], "B": ["F-01"]}},
                           {"title": "fee", "members": {"A": ["F-002"], "b": ["F-02"]}}]}
        issues, probs = M.check_grouping(self.runs, data)
        self.assertEqual(probs, [])
        self.assertEqual(len(issues), 2)

    def test_grouping_problems(self):
        data = {"issues": [{"members": {"A": ["F-001", "F-999"], "C": ["F-1"]}},
                           {"members": {"A": ["F-001"]}}]}
        _, probs = M.check_grouping(self.runs, data)
        text = " ".join(probs)
        self.assertIn("F-999", text)
        self.assertIn("no run C", text)
        self.assertIn("issue 1 and issue 2", text)
        self.assertIn("F-002 (Medium) is in no issue", text)
        self.assertIn("F-02 (Medium) is in no issue", text)
        self.assertEqual(M.check_grouping(self.runs, None)[1][0][:14], "the reply was ")

    def test_parse_json_fenced(self):
        self.assertEqual(M.parse_json('```json\n{"issues": []}\n```'), {"issues": []})
        self.assertIsNone(M.parse_json("no json here"))

    def test_rating_worst_firm_and_agreement(self):
        issues = [{"title": "key", "members": {"A": ["F-001"], "B": ["F-01"]}},
                  {"title": "fee", "members": {"A": ["F-002"], "B": ["F-02"]}}]
        merged = M.rate_issues(self.runs, M.complete(self.runs, issues))
        by = {m["title"]: m for m in merged}
        self.assertEqual(by["key"]["severity"], "High")
        self.assertEqual(by["key"]["runs"], ["A", "B"])
        self.assertEqual(by["key"]["id"], "I-01")
        # B's F-02 is low-confidence: the firm Medium from A leads
        self.assertEqual(by["fee"]["severity"], "Medium")
        self.assertFalse(by["fee"]["unverified"])
        self.assertIn("tF-003", [m["title"] for m in merged])     # completed, ungrouped
        sc = {r["key"]: r["rating"] for r in O.rate(merged, set())}
        self.assertEqual(sc["updates"], O.R_SERIOUS)
        self.assertEqual(sc["signing"], O.R_CONCERN)

    def test_person_rejection_drops_issue_unless_confirmed_elsewhere(self):
        (self.dirs[0] / "review-status.json").write_text(
            json.dumps({"F-001": "rejected"}), encoding="utf-8")
        runs = {L: O.analyse(d) for L, d in zip("AB", self.dirs)}
        # analyse() already drops F-001 from run A; B's F-01 still stands alone
        issues = [{"title": "key", "members": {"B": ["F-01"]}}]
        merged = M.rate_issues(runs, M.complete(runs, issues))
        self.assertEqual(next(m for m in merged if m["title"] == "key")["severity"], "Medium")

    def test_index_and_check(self):
        issues = [{"title": "key", "members": {"A": ["F-001"], "B": ["F-01"]}}]
        merged = M.rate_issues(self.runs, M.complete(self.runs, issues))
        labels = {L: {"folder": d.name, "model": "m", "date": ""} for L, d in zip("AB", self.dirs)}
        idx = M.index_table({"findings": merged}, labels)
        self.assertIn("| I-01 | High | F-001 (High) | F-01 (Medium) |", idx)
        a = {"findings": merged, "scorecard": O.rate(merged, set())}
        msgs = M.write_messages({**a, "product": "Demo"}, self.runs, labels, "")
        self.assertIn("found by 2 of 2 runs", msgs[1]["content"])
        self.assertIn("combines 2 independent audit runs", msgs[0]["content"])

    def test_pick_runs(self):
        root = self.dirs[0].parent
        (root / "_cache").mkdir()
        (root / "20261209-0900-other").mkdir()
        self.assertEqual([d.name for d in M.pick_runs(root, None, None)],
                         [d.name for d in self.dirs])
        self.assertEqual(len(M.pick_runs(root, "q", 1)), 1)


if __name__ == "__main__":
    unittest.main()
