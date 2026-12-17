#!/usr/bin/env python3
"""phase5 repairs a document, and must be told to repair rather than rewrite.

When the report validator started gating, phase5 fell into the generic repair
branch -- "Complete it now using the tools (write_note)". On a 56 KB report that
means a full rewrite per attempt. Jade spent 44.9M tokens over 195 requests and
four rewrites, converging 27 -> 14 -> 4 -> 1 errors and running out of retries
one attempt short, while regenerating already-correct sections from memory each
time. The same prompt that stops phase2b/2c doing this was right there.
"""

import unittest
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as ar                                       # noqa: E402


class TestPhaseArtifact(unittest.TestCase):
    """The repair prompt names this file; naming the wrong one is worse than
    naming none, because 'DO NOT rewrite entropy.md' is not about the report."""

    def test_phase5_repairs_the_report(self):
        self.assertEqual(ar._phase_artifact("phase5_report"), "report.md")

    def test_the_entropy_and_tx_phases_are_unchanged(self):
        self.assertEqual(ar._phase_artifact("phase2b_ent_assemble"),
                         "entropy.md")
        self.assertEqual(ar._phase_artifact("phase2c_tx_final"),
                         "tx-semantics.md")
        self.assertEqual(ar._phase_artifact("phase2c_tx_cover"),
                         "tx-semantics.md")


class TestRepairRouting(unittest.TestCase):
    """Guards the routing condition itself, read out of the source.

    A behavioural test would need the whole phase loop; what actually broke was
    one `startswith` tuple that phase5 was not in.
    """

    @classmethod
    def setUpClass(cls):
        cls.src = (ROOT / "harness" / "audit_runner.py").read_text(
            encoding="utf-8")

    def test_phase5_takes_the_edit_note_branch(self):
        i = self.src.index('if attempt < max_repairs:')
        window = self.src[i:i + 1400]
        self.assertRegex(window, r'name (?:== |in \()"phase5_report"',
                         "phase5 fell back to the generic write_note repair")

    def test_the_freeform_pass_takes_it_too(self):
        """Its gate failures are citation errors in a long report: an edit
        each, not a rewrite. The same for the comment-blind pass (BY_PHASE
        holds both)."""
        i = self.src.index('if attempt < max_repairs:')
        self.assertIn('"phase5_report", *freeform.BY_PHASE)', self.src[i:i + 1400])

    def test_the_edit_note_branch_still_forbids_rewriting(self):
        i = self.src.index("Fix ONLY the items listed above")
        window = self.src[i:i + 1200]
        self.assertIn("edit_note", window)
        self.assertIn("DO NOT rewrite", window)


class TestRetryBudget(unittest.TestCase):
    def test_the_report_has_its_own_budget(self):
        self.assertIn("report_gate_retries", ar.DEFAULTS)
        self.assertGreaterEqual(ar.DEFAULTS["report_gate_retries"],
                                ar.DEFAULTS["gate_retries"])

    def test_each_family_reads_its_own_key(self):
        src = (ROOT / "harness" / "audit_runner.py").read_text(encoding="utf-8")
        i = src.index("max_repairs = int(cfg.get(")
        window = src[max(0, i - 400):i + 700]
        for key in ("entropy_gate_retries", "report_gate_retries",
                    "gate_retries"):
            with self.subTest(key=key):
                self.assertIn(key, window)

    def test_the_no_progress_breaker_still_exists(self):
        """The budget increase is only safe because this bounds a stuck loop."""
        src = (ROOT / "harness" / "audit_runner.py").read_text(encoding="utf-8")
        self.assertIn("no change since the last attempt", src)


if __name__ == "__main__":
    unittest.main(verbosity=1)
