#!/usr/bin/env python3
"""nearmiss_verify.py: a second model settles the audit's near misses.

No model runs here: the answer check, the verdict file and how the verdicts
reach near-misses.md and report.md.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import nearmiss as N                                      # noqa: E402
import nearmiss_verify as V                               # noqa: E402

CTRL = "\n".join(f"line{i}" for i in range(1, 400)) + "\n"


def answer(**kw):
    a = {"verdict": "REAL", "severity": "Medium",
         "summary": "sign_message_data survives the Home reset and is reused.",
         "trace": "1. The user starts sign-message (src/ctrl.py:120) and backs out. "
                  "2. Home does not clear it (src/ctrl.py:294-305). 3. The next scan reuses it.",
         "evidence": ["src/ctrl.py:294-305"], "would_settle": ""}
    a.update(kw)
    return a


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.root = Path(self.d.name) / "target"
        (self.root / "src").mkdir(parents=True)
        (self.root / "src" / "ctrl.py").write_text(CTRL)
        self.notes = self.root / "audit-notes"
        self.notes.mkdir()
        self.tree = V.Tree(self.root)

    def tearDown(self):
        self.d.cleanup()


class TestCheck(Base):
    def test_a_good_answer_passes(self):
        ok, why, clean = V.check_answer(answer(), self.tree)
        self.assertTrue(ok, why)
        self.assertEqual(clean["verdict"], "REAL")
        self.assertEqual(clean["severity"], "Medium")

    def test_no_answer_block(self):
        ok, why, _ = V.check_answer(None, self.tree)
        self.assertFalse(ok)
        self.assertIn("JSON", why)

    def test_verdict_spellings_are_normalised(self):
        ok, why, clean = V.check_answer(answer(verdict="not_real", severity="High"), self.tree)
        self.assertTrue(ok, why)
        self.assertEqual(clean["verdict"], "NOT REAL")
        self.assertEqual(clean["severity"], "")          # only REAL carries one

    def test_real_needs_severity_and_evidence(self):
        ok, why, _ = V.check_answer(answer(severity="", evidence=[]), self.tree)
        self.assertFalse(ok)
        self.assertIn("severity", why)
        self.assertIn("evidence", why)

    def test_unsure_needs_what_would_settle_it(self):
        ok, why, _ = V.check_answer(answer(verdict="UNSURE", evidence=[]), self.tree)
        self.assertFalse(ok)
        self.assertIn("would_settle", why)
        ok, why, _ = V.check_answer(answer(verdict="UNSURE", evidence=[],
                                           would_settle="The MicroPython USB driver source."),
                                    self.tree)
        self.assertTrue(ok, why)

    def test_invented_citations_fail(self):
        ok, why, _ = V.check_answer(answer(evidence=["src/nope.py:3"]), self.tree)
        self.assertFalse(ok)
        self.assertIn("not a file", why)
        ok, why, _ = V.check_answer(answer(evidence=["src/ctrl.py:398-420"]), self.tree)
        self.assertFalse(ok)
        self.assertIn("outside the file", why)

    def test_trace_citations_are_checked_too(self):
        ok, why, _ = V.check_answer(answer(trace="x" * 60 + " see src/ctrl.py:9999 for it"),
                                    self.tree)
        self.assertFalse(ok)
        self.assertIn("past the end", why)
        # a bare file name resolves when it is unique in the tree
        ok, why, _ = V.check_answer(answer(trace="x" * 60 + " see ctrl.py:12 for it"), self.tree)
        self.assertTrue(ok, why)

    def test_paths_cannot_leave_the_tree_or_read_the_notes(self):
        (self.notes / "report.md").write_text("a\nb\n")
        for e in ("../target/src/ctrl.py:1", "audit-notes/report.md:1"):
            ok, why, _ = V.check_answer(answer(evidence=[e]), self.tree)
            self.assertFalse(ok, e)


class TestVerdictsReachTheReports(Base):
    def _leads(self):
        for conv, loc in (("phase4_umbrella_U-F", ("src/ctrl.py", 294, 305)),
                          ("phase6_freeform", ("src/ctrl.py", 50, 50))):
            N.record(self.notes, conv, loc, "sign_message_data is not cleared by Home.",
                     "I could not construct a path to the stale data.",
                     "A user backs out of the sign-message flow.", "secrets")

    def test_near_misses_and_report_show_the_verdicts(self):
        self._leads()
        (self.notes / "report.md").write_text("# Report\n\n## Findings\n\nNone.\n")
        open_sites, _cov, n = N.sites(self.notes)
        self.assertEqual(n, 2)
        self.assertEqual([nm for nm, _g in open_sites], ["NM-01", "NM-02"])
        k = N.site_key(*N._span(open_sites[0][1]))
        ok, _why, clean = V.check_answer(answer(), self.tree)
        vd = {"model": "Verifier X", "config": "c.json", "verdicts": {
            k: {"nm": "NM-01", "key": k, "location": "src/ctrl.py:294-305",
                "stake": "secrets", "phases": ["phase4_umbrella_U-F"], "defect": "d",
                **clean, "gate_ok": True}}}
        V.save(self.notes, vd)
        N.write(self.notes, "target. pinned.")
        nm_md = (self.notes / N.REPORT).read_text(encoding="utf-8")
        self.assertIn("**Verifier (Verifier X):** 1 REAL, 0 NOT REAL, 0 UNSURE of 2", nm_md)
        self.assertIn("**Verifier (Verifier X):** **REAL** (Medium)", nm_md)
        # the unsettled lead keeps its blank verdict line
        self.assertIn("_REAL / NOT REAL / UNSURE, with the evidence_", nm_md)
        rep = (self.notes / "report.md").read_text(encoding="utf-8")
        self.assertEqual(rep.count(N.SECTION_HEADING), 1)
        self.assertIn("settled them: 1 REAL", rep)
        self.assertIn("| NM-01 | Medium | `src/ctrl.py:294-305` |", rep)
        md = V.render_md(vd, self.tree, "target. pinned.")
        self.assertIn("  294  line294", md)                # quoted by the harness
        self.assertIn("| NM-01 | REAL | Medium |", md)

    def test_no_verdicts_no_change(self):
        self._leads()
        text, _ = N.build(self.notes)
        self.assertNotIn("Verifier", text)

    def test_corrupt_verdict_file_is_ignored(self):
        self._leads()
        (self.notes / N.VERDICTS).write_text("{not json")
        self.assertEqual(N.load_verdicts(self.notes), {})
        N.build(self.notes)


class TestExcerpt(Base):
    def test_long_ranges_are_cut_and_fences_hold(self):
        (self.root / "src" / "f.md").write_text("````\n" * 50)
        ex = V.excerpt(self.tree, "src/f.md:1-50")
        self.assertTrue(ex.startswith("`````"))
        self.assertIn("more line(s)", ex)
        self.assertEqual(V.excerpt(self.tree, "src/nope.py:1"), "")


if __name__ == "__main__":
    unittest.main()
