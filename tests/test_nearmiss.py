#!/usr/bin/env python3
"""nearmiss.py: code the audit saw was wrong but dropped.

SeedSigner #1102 (sign_message_data left out of the Home reset) sat in one
run's umbrella note as "could not construct a path ... not a finding". Every
audit phase now records such a lead with record_dismissed_lead, and the harness
writes near-misses.md for a stronger model or a person to settle.
"""

import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402
import nearmiss as N                                      # noqa: E402

CTRL = "\n".join(f"line{i}" for i in range(1, 400)) + "\n"

LEAD = dict(defect="sign_message_data is not cleared by the Home reset.",
            why="I could not construct a path where the stale data is consumed.",
            would="A user backs out of the sign-message scanner and scans a new QR.")


def rec(notes, conv, loc, stake="signing", **kw):
    a = {**LEAD, **kw}
    return N.record(notes, conv, loc, a["defect"], a["why"], a["would"], stake)


class TestRecord(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.notes = Path(self.d.name) / "audit-notes"

    def tearDown(self):
        self.d.cleanup()

    def test_appends_one_tagged_row(self):
        out = rec(self.notes, "phase4_umbrella_U-F", ("src/ctrl.py", 294, 305))
        self.assertIn("Recorded dismissed lead #1", out)
        rows = N.load(self.notes)
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual((r["path"], r["first"], r["last"]), ("src/ctrl.py", 294, 305))
        self.assertEqual(r["phase"], "phase4_umbrella_U-F")
        self.assertEqual(r["stake"], "signing")

    def test_explorer_rows_carry_their_phase(self):
        rec(self.notes, "phase6_freeform/explore-3", ("src/ctrl.py", 10, 10))
        self.assertEqual(N.load(self.notes)[0]["phase"], "phase6_freeform")

    def test_a_word_is_not_a_reason(self):
        out = N.record(self.notes, "p", ("a.py", 1, 1), "bad", LEAD["why"], LEAD["would"], "x")
        self.assertTrue(out.startswith("ERROR"))
        self.assertEqual(N.load(self.notes), [])

    def test_unknown_stake_becomes_other_and_repeats_are_not_stored(self):
        rec(self.notes, "p", ("a.py", 1, 1), stake="catastrophic")
        self.assertIn("Already recorded", rec(self.notes, "p", ("a.py", 1, 1)))
        rows = N.load(self.notes)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["stake"], "other")

    def test_capped_per_conversation(self):
        for i in range(N.MAX_PER_CONVERSATION):
            rec(self.notes, "p", ("a.py", i + 1, i + 1))
        self.assertTrue(rec(self.notes, "p", ("a.py", 999, 999)).startswith("REFUSED"))
        self.assertIn("Recorded", rec(self.notes, "q", ("a.py", 999, 999)))

    def test_concurrent_records_all_land(self):
        ts = [threading.Thread(target=rec, args=(self.notes, f"c{i}", ("a.py", i + 1, i + 1)))
              for i in range(20)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        rows = N.load(self.notes)
        self.assertEqual(len(rows), 20)
        self.assertEqual(sorted(r["n"] for r in rows), list(range(1, 21)))

    def test_locations(self):
        self.assertEqual(N.parse_location("src/a.py:12"), ("src/a.py", 12, 12))
        self.assertEqual(N.parse_location("`./src/a.py:30-12`"), ("src/a.py", 12, 30))
        self.assertEqual(N.parse_location("Makefile:5"), ("Makefile", 5, 5))
        self.assertIsNone(N.parse_location("src/a.py"))
        self.assertIsNone(N.parse_location("the controller"))


class TestReport(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.notes = Path(self.d.name) / "audit-notes"
        self.notes.mkdir()

    def tearDown(self):
        self.d.cleanup()

    def test_sightings_of_one_site_merge_and_rank_first(self):
        rec(self.notes, "phase1_sweeps", ("src/other.py", 50, 50), stake="signing",
            defect="An unrelated unchecked return value in other.py.")
        rec(self.notes, "phase4_umbrella_U-F", ("src/ctrl.py", 294, 305))
        rec(self.notes, "phase6_freeform/explore-2", ("src/ctrl.py", 300, 300))
        rec(self.notes, "phase2_critical10", ("src/x.py", 9, 9), stake="dos",
            defect="A loop with no bound on a host length field.")
        text, c = N.build(self.notes)
        self.assertEqual((c["leads"], c["sites"], c["open"], c["covered"]), (4, 3, 3, 0))
        heads = [l for l in text.splitlines() if l.startswith("### NM-")]
        self.assertEqual(len(heads), 3)
        self.assertIn("src/ctrl.py:294-305", heads[0])         # two phases saw it
        self.assertIn("src/other.py:50", heads[1])              # same stake, one phase
        self.assertIn("[dos]", heads[2])
        self.assertIn("2 independent phases", text)
        self.assertIn("For the reviewer", text)
        self.assertIn("**Verdict:**", text)

    def test_a_reported_finding_moves_its_lead_to_the_appendix(self):
        (self.notes / "report.md").write_text(
            "# Report\n\n## Findings\n\n### [F-001] Stale state\n- **Severity:** Low\n"
            "- **Location:** src/ctrl.py:296\n\nbody\n", encoding="utf-8")
        rec(self.notes, "phase4_umbrella_U-F", ("src/ctrl.py", 294, 305))
        rec(self.notes, "phase1_sweeps", ("src/far.py", 10, 10))
        text, c = N.build(self.notes)
        self.assertEqual((c["open"], c["covered"]), (1, 1))
        appendix = text.split("## Appendix")[1]
        self.assertIn("src/ctrl.py:294-305", appendix)
        self.assertIn("F-001", appendix)

    def test_write_adds_one_pointer_section_to_the_report(self):
        (self.notes / "report.md").write_text("# Report\n\n## Summary\nok\n", encoding="utf-8")
        self.assertIsNone(N.write(self.notes))                  # nothing recorded yet
        self.assertFalse((self.notes / N.REPORT).exists())
        rec(self.notes, "phase1_sweeps", ("src/a.py", 3, 3))
        N.write(self.notes, "repo at abc")
        rec(self.notes, "phase1_sweeps", ("src/b.py", 3, 3))
        c = N.write(self.notes, "repo at abc")
        rep = (self.notes / "report.md").read_text(encoding="utf-8")
        self.assertEqual(rep.count(N.SECTION_HEADING), 1)
        self.assertIn("2 lead(s)", rep)
        self.assertEqual(c["leads"], 2)
        self.assertIn("repo at abc", (self.notes / N.REPORT).read_text(encoding="utf-8"))


class TestTheTool(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.repo = Path(self.d.name) / "repo"
        (self.repo / "src").mkdir(parents=True)
        (self.repo / "src" / "ctrl.py").write_text(CTRL, encoding="utf-8")
        self.notes = self.repo / "audit-notes"
        self.notes.mkdir()
        self.tb = A.ToolBox(A.DEFAULTS, self.repo, self.notes, skill_root=ROOT)

    def tearDown(self):
        self.d.cleanup()

    def call(self, **kw):
        args = dict(location="src/ctrl.py:294-305", defect=LEAD["defect"],
                    why_dismissed=LEAD["why"], would_matter_if=LEAD["would"],
                    stake="signing")
        args.update(kw)
        return self.tb.dispatch(N.TOOL_NAME, args)

    def test_off_unless_an_audit_phase_turns_it_on(self):
        # diff/PR review and the bench share ToolBox: they never get it
        self.assertFalse(A.ToolBox.nearmiss_enabled)
        self.assertTrue(self.call().startswith("ERROR"))
        self.assertNotIn(N.TOOL_NAME, [t["function"]["name"] for t in A.TOOLS])

    def test_records_with_the_phase_name(self):
        self.tb.nearmiss_enabled, self.tb.phase_name = True, "phase4_umbrella_U-F"
        self.assertIn("Recorded", self.call())
        self.assertEqual(N.load(self.notes)[0]["conversation"], "phase4_umbrella_U-F")

    def test_checks_the_location_against_the_tree(self):
        self.tb.nearmiss_enabled = True
        self.assertIn("must be a repo path and line", self.call(location="ctrl"))
        self.assertIn("no such file", self.call(location="src/nope.py:3"))
        self.assertIn("does not exist", self.call(location="src/ctrl.py:9999"))
        self.assertIn("ERROR", self.call(location="../outside.py:1"))
        self.assertEqual(N.load(self.notes), [])
        # a range running past the end is clipped, not refused
        self.assertIn("Recorded", self.call(location="src/ctrl.py:390-450"))
        self.assertEqual(N.load(self.notes)[0]["last"], 399)

    def test_jsonl_is_out_of_the_note_tools_reach(self):
        # the passes must not read another phase's leads through read_note
        self.tb.nearmiss_enabled = True
        self.call()
        self.assertIn("ERROR", self.tb.dispatch("read_note", {"filename": N.JSONL}))

    def test_on_by_default_and_documented_in_the_rule(self):
        self.assertTrue(A.DEFAULTS["near_misses"])
        self.assertIn(N.TOOL_NAME, N.RULE)
        self.assertIn("could not construct a path", N.RULE)
        self.assertEqual(N.TOOL["function"]["name"], N.TOOL_NAME)
        self.assertEqual(set(N.TOOL["function"]["parameters"]["required"]),
                         {"location", "defect", "why_dismissed", "would_matter_if"})


if __name__ == "__main__":
    unittest.main()
