#!/usr/bin/env python3
"""Reports use three finding-id shapes; the checks knew one.

specter-diy drew REP-FINDINGS-PARTIAL -- "the summary table lists 18 findings
but the Findings section writes up only 8" -- against a report that writes up
all eighteen. Counted across the two reports that completed:

    F-001       18 + 11     the shape every regex in txsemantics matched
    F-U-F02      5 +  2     derived from an umbrella family (U-F, U-C, U-D)
    F-G1         0 +  2     derived from a coverage gap

`F-\\d+` matched only the first, so eight real findings were unreachable by
every finding-level check: the absence rule never asked them for a layer below,
the consequence check never read their Status, defect bindings could not resolve
to them, the severity floors did not apply, and a strength contradicting one
could not be noticed.

It caused the false positive too. _FINDINGS_SECTION_RE ends the section at the
first `^## ` that is not a finding heading, and `## [F-U-F02]` did not look like
one -- so the section stopped there and ten write-ups fell outside it.

Worth recording what that implies for the other report: seedsigner-stock passed
with 0 report errors while three of its findings were never checked. Part of
that clean result was not looking.
"""

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator import txsemantics as T            # noqa: E402


def errs(fs):
    return [f.id for f in fs if f.severity == "error"]


class TestTheThreeShapes(unittest.TestCase):
    #: Observed in the live reports, not invented.
    REAL = ("F-001", "F-18", "F-U-F02", "F-U-C01", "F-U-D3", "F-G1")

    def test_every_observed_shape_matches(self):
        for i in self.REAL:
            with self.subTest(i=i):
                self.assertTrue(re.fullmatch(T.FINDING_ID, i), i)

    def test_it_does_not_match_other_identifiers(self):
        """TX-nn in particular: the binding code searches for both in the same
        row, and conflating them would bind a finding to itself."""
        for i in ("F-", "FOO", "TX-01", "F-abc", "P-18", "TXL-01", "U-F"):
            with self.subTest(i=i):
                self.assertIsNone(re.fullmatch(T.FINDING_ID, i), i)

    def test_headings_capture_the_id(self):
        for depth in ("##", "###", "####"):
            for fid in ("F-001", "F-U-F02", "F-G1"):
                with self.subTest(depth=depth, fid=fid):
                    m = T._FINDING_RE.search(f"{depth} [{fid}] a title\n")
                    self.assertIsNotNone(m)
                    self.assertEqual(m.group(1), fid)


class TestSectionIsNotTruncatedByAnUmbrellaFinding(unittest.TestCase):
    """The false positive, reproduced at minimum size."""

    REPORT = ("# R\n\n"
              + "".join(f"| F-{i:03} | High | Confirmed | P-18 | t{i} |\n"
                        for i in (1, 2))
              + "| F-U-F02 | Medium | Confirmed | P-21 | umbrella one |\n"
              + "\n## Findings\n\n"
              "## [F-001] one\n- **Severity:** High\n\nbody\n\n"
              "## [F-U-F02] umbrella one\n- **Severity:** Medium\n\nbody\n\n"
              "## [F-002] two\n- **Severity:** High\n\nbody\n\n"
              "## Strengths\n\nnothing\n")

    def test_a_complete_report_with_umbrella_findings_passes(self):
        self.assertEqual(errs(T.check_report_substance(self.REPORT)), [])

    def test_the_umbrella_block_does_not_end_the_section(self):
        """F-002 comes AFTER the umbrella heading; if the section stopped there
        it would be reported missing."""
        m = T._FINDINGS_SECTION_RE.search(self.REPORT)
        self.assertIsNotNone(m)
        self.assertIn("[F-002]", m.group(1))

    def test_a_genuinely_partial_report_still_fails(self):
        """The check must keep working: drop one write-up and it fires."""
        report = self.REPORT.replace(
            "## [F-002] two\n- **Severity:** High\n\nbody\n\n", "")
        self.assertEqual(errs(T.check_report_substance(report)),
                         ["REP-FINDINGS-PARTIAL"])

    def test_an_ordinary_heading_still_ends_the_section(self):
        m = T._FINDINGS_SECTION_RE.search(self.REPORT)
        self.assertNotIn("Strengths", m.group(1))


class TestUmbrellaFindingsAreNowInScope(unittest.TestCase):
    """The bigger half: they were invisible to the finding-level checks."""

    def test_an_umbrella_finding_is_asked_for_its_layer_below(self):
        report = ("## Findings\n\n"
                  "### [F-U-F02] no check that the device key is present\n"
                  "- **Severity:** High\n\n"
                  "**Root cause:** there is no check that the device's own xpub "
                  "appears among the cosigner set.\n")
        self.assertEqual(errs(T.check_finding_absence_claims(report)),
                         ["REP-FINDING-ABSENCE-UNANSWERED"])

    def test_an_umbrella_finding_can_carry_a_defect_binding(self):
        artifact = ('## Verdict block\n```json\n'
                    '{"clean":[],"defect":["TX-19"],"unverified":[]}\n```\n')
        import pathlib
        from entropy_validator import txtaxonomy as tx
        cat = tx.parse_tx_catalogue(
            (ROOT / "reference" / "TX_SEMANTICS.md").read_text(encoding="utf-8"))
        report = ("# R\n\n"
                  "| TX-19 | DEFECT | psbt.py:10 | leads to F-U-F02 |\n"
                  "\n## Findings\n\n### [F-U-F02] timelocks not shown\n"
                  "- **Severity:** Medium\n\nbody\n")
        self.assertEqual(
            errs(T.check_report_against_defects(report, artifact, cat)), [])


class TestStrengthContradictionIsAdvisory(unittest.TestCase):
    """One decision site is legitimately both.

    specter-diy cites manager.py:516-520 as TX-01/TX-21 CLEAN -- the
    byte-for-byte scriptPubKey comparison IS a sound ownership proof -- and as
    TX-20 DEFECT, because that same comparison never decodes the script for
    CLTV/CSV. Both are true, and that pairing is binding versus coverage, the
    defect class the catalogue exists to find. Blocking on it cost one run 136
    requests and 24m14s of repairs against a report that was right.
    """

    def test_it_is_a_warning_not_an_error(self):
        ids = [i for i, _ in T.__dict__.items()]      # keep linters quiet
        self.assertTrue(ids is not None)
        src = (ROOT / "harness" / "entropy_validator"
               / "txsemantics.py").read_text(encoding="utf-8")
        self.assertIn('"REP-STRENGTH-CONTRADICTS", "warn"', src)
        self.assertNotIn('"REP-STRENGTH-CONTRADICTS", "error"', src)

    def test_the_remedy_names_the_legitimate_case_first(self):
        src = (ROOT / "harness" / "entropy_validator"
               / "txsemantics.py").read_text(encoding="utf-8")
        self.assertIn("binding/coverage pair", src)


if __name__ == "__main__":
    unittest.main(verbosity=1)
