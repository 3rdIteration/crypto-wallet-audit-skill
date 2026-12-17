#!/usr/bin/env python3
"""Batch resume: what counts as done, and what has to be cleared first.

An interrupted batch must be re-runnable with the same command. That needs two
things to be right — recognising a finished repo so it is skipped, and NOT
resuming a half-finished one in place, because the shrink guard refuses a
replacement note under 60% of what is already there and an interrupted run's
23 KB sweeps.md will block the fresh one that replaces it.
"""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as ar  # noqa: E402


class TestBatchState(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.notes = Path(self.tmp.name) / "audit-notes"

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, body):
        self.notes.mkdir(parents=True, exist_ok=True)
        (self.notes / name).write_text(body, encoding="utf-8")

    def test_no_notes_directory_is_fresh(self):
        self.assertEqual(ar.batch_state(self.notes), "fresh")

    def test_empty_notes_directory_is_fresh(self):
        self.notes.mkdir(parents=True)
        self.assertEqual(ar.batch_state(self.notes), "fresh")

    def test_report_with_the_metadata_block_is_complete(self):
        self.write("report.md", "# Report\n\n" + ar.RUN_META_HEADING + "\n- Model: x\n")
        self.assertEqual(ar.batch_state(self.notes), "complete")

    def test_report_without_the_metadata_block_is_partial(self):
        """The block is written last, after every phase and the stats. A report
        lacking it came from a run that died during the wrap-up."""
        self.write("report.md", "# Report\n\nsome findings but no metadata\n")
        self.assertEqual(ar.batch_state(self.notes), "partial")

    def test_notes_without_a_report_is_partial(self):
        """The real shape of the interrupt: phases 0-1 done, no report."""
        self.write("sweeps.md", "x" * 23824)
        self.write("stack-profile.md", "y" * 8488)
        self.assertEqual(ar.batch_state(self.notes), "partial")

    def test_a_failed_gate_run_still_counts_as_complete(self):
        """A run that finishes with a failed gate writes a full report and the
        metadata block. It is done; --batch-force is how you redo it."""
        self.write("report.md", "# Report\n\n" + ar.RUN_META_HEADING
                   + "\n- **Gates:** 19/20 passed\n")
        self.assertEqual(ar.batch_state(self.notes), "complete")

    def test_a_report_predating_the_metadata_block_is_still_complete(self):
        """Reports written before run metadata existed have no heading to find.

        The first version of this check called a real, finished 48 KB Coldcard
        report "partial" — which would have moved it aside and re-audited 5 GB
        from scratch. A structurally complete report is complete whatever
        harness version wrote it.
        """
        self.write("report.md", "\n".join([
            "# Security Audit Report", "", "## Summary", "",
            "## Critical 10 (mandatory - one evidence line each)", "",
            "## Findings", "", "## Coverage statement", "", "done"]))
        self.assertEqual(ar.batch_state(self.notes), "complete")

    def test_a_stub_report_is_still_partial(self):
        """A file called report.md is not a report."""
        self.write("report.md", "# Report\n\nTODO\n")
        self.assertEqual(ar.batch_state(self.notes), "partial")


class TestShrinkGuardWouldHaveBlockedAResume(unittest.TestCase):
    """Why 'partial' has to be moved aside rather than resumed in place."""

    def test_a_fresh_smaller_note_is_refused_over_a_stale_larger_one(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d) / "repo"
            (repo / "src").mkdir(parents=True)
            notes = repo / "audit-notes"
            notes.mkdir()
            tb = ar.ToolBox(ar.DEFAULTS, repo, notes)
            tb.dispatch("write_note", {"filename": "sweeps.md",
                                       "content": "x" * 23824})
            out = tb.dispatch("write_note", {"filename": "sweeps.md",
                                             "content": "y" * 9000})
            self.assertNotIn("OK", out.splitlines()[0],
                             "the shrink guard did not fire, so this test no "
                             "longer demonstrates why partial runs are cleared")


if __name__ == "__main__":
    unittest.main(verbosity=1)
