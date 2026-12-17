#!/usr/bin/env python3
"""A report that cites nothing must not be the cheapest way to pass.

seedsigner-stock shipped a report whose whole Findings section was the
template's own placeholder --

    <full findings from audit-notes/findings.md, reproduced verbatim - see that
    file for complete evidence, traces, remediation>

-- plus a sentence counting them. findings.md held 23 findings over 64 KB. The
report reproduced none and validated with **0 errors**, because every check that
walks findings had no findings to walk: the absence rule, the strength
contradiction check, the severity floors, all passed vacuously.

The incentive was created by gating the report on citation errors. A report with
no findings has no citations, so it has no citation errors.
"""

import unittest
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator import txsemantics as T                   # noqa: E402
import audit_runner as ar                                        # noqa: E402

PLACEHOLDER = ("<full findings from audit-notes/findings.md, reproduced "
               "verbatim - see that file for complete evidence>")

REAL_FINDING = (
    "### [F-001] Descriptor ownership is not bound to the device key\n"
    "- **Severity:** High\n"
    "- **Location:** src/models/psbt_parser.py:412\n\n"
    "**Root cause:** the fee accumulator overflows.\n\n")


def report(findings_body):
    return ("# Report\n\n## Summary\n\ntext\n\n"
            "## Findings\n\n" + findings_body + "\n"
            "## Strengths\n\n### Design\n\n## Coverage statement\n\ntext\n")


def ids(fs):
    return [f.id for f in fs]


class TestFindingsMustBePresent(unittest.TestCase):
    def test_a_placeholder_only_section_is_rejected(self):
        fs = T.check_report_substance(report(PLACEHOLDER + "\n"))
        self.assertIn("REP-FINDINGS-EMPTY", ids(fs))
        self.assertIn("REP-PLACEHOLDER-UNFILLED", ids(fs))
        self.assertTrue(all(f.severity == "error" for f in fs))

    def test_a_summary_that_only_counts_them_is_rejected(self):
        fs = T.check_report_substance(report(
            "**Findings count: 23 Phase-3 confirmed + 2 umbrella = 25 total.**\n"
            "See audit-notes/findings.md for the full text.\n"))
        self.assertEqual(ids(fs), ["REP-FINDINGS-EMPTY"])

    def test_a_report_with_real_findings_passes(self):
        self.assertEqual(ids(T.check_report_substance(report(REAL_FINDING))), [])

    def test_a_missing_section_is_reported_too(self):
        fs = T.check_report_substance("# Report\n\n## Summary\n\ntext\n")
        self.assertEqual(ids(fs), ["REP-FINDINGS-EMPTY"])
        self.assertIn("no '## Findings' section", fs[0].message)

    def test_the_message_names_what_findings_md_holds(self):
        """So the size of the omission is visible without opening the file."""
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "findings.md").write_text(
                "## [F-001] one\ntext\n## [F-002] two\ntext\n", encoding="utf-8")
            fs = T.check_report_substance(report(PLACEHOLDER + "\n"), td)
        msg = next(f.message for f in fs if f.id == "REP-FINDINGS-EMPTY")
        self.assertIn("2 finding(s)", msg)


class TestPlaceholderDetection(unittest.TestCase):
    def test_real_code_and_prose_are_not_placeholders(self):
        for line in ("#include <stdint.h>",
                     "let v: Vec<u8> = Vec::new();",
                     "a < b and c > d",
                     "<p>",
                     "text with <angle> brackets inside it"):
            with self.subTest(line=line):
                self.assertFalse(T.PLACEHOLDER_LINE_RE.search(line), line)

    def test_the_template_slots_are(self):
        for line in ("<full findings, severity order>",
                     "<what this design and this code get right>",
                     "  <Architectural choices that remove a class of attack>  "):
            with self.subTest(line=line):
                self.assertTrue(T.PLACEHOLDER_LINE_RE.search(line), line)


class TestNoProgressBreaker(unittest.TestCase):
    """Jade burned three attempts on an error it could not fix, because the
    breaker compared rendered gate text and the warning count drifted."""

    BASE = ("report validator: 1 error(s), 55 warning(s)\n"
            "Only the 1 error(s) block this gate; lines marked (warn) are "
            "advisory - fix them if the repair is obvious.\n"
            "- [CIT-BLOCK-MISMATCH] L239 quoted block does not match\n"
            "- [CIT-PATH-RELOCATED] (warn) L34 cited path sign.c not found\n")

    def test_drifting_warnings_do_not_read_as_progress(self):
        drifted = (self.BASE.replace("55 warning", "56 warning")
                   + "- [CIT-SYMBOL-ABSENT] (warn) L88 symbol not near\n")
        self.assertEqual(ar.blocking_signature(self.BASE),
                         ar.blocking_signature(drifted))

    def test_a_changed_blocking_error_still_reads_as_progress(self):
        moved = self.BASE.replace("L239", "L412")
        self.assertNotEqual(ar.blocking_signature(self.BASE),
                            ar.blocking_signature(moved))

    def test_a_cleared_blocking_error_reads_as_progress(self):
        fewer = ("report validator: 0 error(s), 55 warning(s)\n"
                 "- [CIT-PATH-RELOCATED] (warn) L34 cited path sign.c\n")
        self.assertNotEqual(ar.blocking_signature(self.BASE),
                            ar.blocking_signature(fewer))

    def test_it_is_safe_on_empty_input(self):
        self.assertEqual(ar.blocking_signature(""), "")
        self.assertEqual(ar.blocking_signature(None), "")


if __name__ == "__main__":
    unittest.main(verbosity=1)
