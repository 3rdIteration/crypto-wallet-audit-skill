#!/usr/bin/env python3
"""The report must say what the target gets right, on the same evidence.

An audit that only lists problems cannot distinguish a well-built device from a
shallowly-reviewed one. The evidence for the other half already exists: every
CLEAN verdict in tx-semantics.md was made to prove itself against the
TXV-CLEAN-* conjunction, which is a higher bar than most findings clear.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator import txsemantics  # noqa: E402

ARTIFACT = ('## Verdict block\n```json\n'
            '{"target":"t","clean":["TX-04"],"defect":[],"unverified":[]}\n```\n')

HEAD = "# Report\n\n## Findings\n\n"

IMPL_HDR = ("### Implementation\n"
            "| Strength | file:line | What it prevents |\n|---|---|---|\n")
DESIGN_HDR = ("### Design\n"
              "| Strength | Evidence | What it prevents |\n|---|---|---|\n")
ZEROIZE = ("| Secrets are zeroized on every exit path | src/key.c:12 | key "
           "material does not survive in RAM after the handler returns |\n")


def report(strengths: str, findings: str = "") -> str:
    return HEAD + findings + "\n## Strengths\n\n" + strengths + "\n## Coverage statement\n"


def ids(fs):
    return [f.id for f in fs]


class TestStrengths(unittest.TestCase):
    def test_a_missing_section_is_an_error(self):
        fs = txsemantics.check_report_strengths(
            HEAD + "## Coverage statement\n", ARTIFACT)
        self.assertEqual(ids(fs), ["REP-STRENGTHS-MISSING"])
        self.assertIn("shallow review", fs[0].remedy)

    def test_a_cited_implementation_strength_with_impact_is_clean(self):
        fs = txsemantics.check_report_strengths(report(
            IMPL_HDR
            + "| Constant-time PIN compare | src/pin.c:88 | a wrong PIN does not "
              "leak the position of the first mismatched digit through timing |\n"
            + "\n" + DESIGN_HDR
            + "| No USB stack at all | tokens[usb, tinyusb, CDC] - 0 hits | there "
              "is no USB descriptor parser for a malicious host to attack |\n"
            + "\nTX-04 is CLEAN and reported above.\n"), ARTIFACT)
        self.assertEqual(ids(fs), [], [f.message for f in fs])

    def test_an_uncited_implementation_strength_is_rejected(self):
        fs = txsemantics.check_report_strengths(report(
            IMPL_HDR
            + "| The code is well structured and modern | - | it prevents many "
              "kinds of bugs from happening in the first place |\n\nTX-04\n"),
            ARTIFACT)
        self.assertIn("REP-STRENGTH-UNCITED", ids(fs))

    def test_a_design_strength_may_rest_on_a_refuted_absence(self):
        """No file:line, because the point is that the code does not exist."""
        fs = txsemantics.check_report_strengths(report(
            DESIGN_HDR
            + "| Air-gapped: QR only | tokens[usb, bluetooth, wifi] - 0 hits | no "
              "remote attacker can reach the signer at all, so the whole class of "
              "transport bugs cannot apply |\n\nTX-04\n"), ARTIFACT)
        self.assertNotIn("REP-STRENGTH-UNCITED", ids(fs))

    def test_a_strength_with_no_impact_clause_warns(self):
        fs = txsemantics.check_report_strengths(report(
            IMPL_HDR + "| Uses memzero | src/key.c:12 | good practice |\n"
                       "\nTX-04\n"), ARTIFACT)
        self.assertIn("REP-STRENGTH-VACUOUS", ids(fs))
        f = next(x for x in fs if x.id == "REP-STRENGTH-VACUOUS")
        self.assertEqual(f.severity, "warn")

    def test_a_strength_cannot_contradict_a_finding(self):
        """If the code is right at that site, the finding is wrong. One of the
        two has to change, and the report cannot assert both."""
        findings = ("### [F-001] Plain memset on secrets\n"
                    "- **Severity:** High\n"
                    "- **Location:** src/key.c:12\n\n"
                    "The memset is optimized away at -Os.\n\n")
        fs = txsemantics.check_report_strengths(
            report(IMPL_HDR + ZEROIZE + "\nTX-04\n", findings), ARTIFACT)
        self.assertIn("REP-STRENGTH-CONTRADICTS", ids(fs))
        f = next(x for x in fs if x.id == "REP-STRENGTH-CONTRADICTS")
        self.assertIn("F-001", f.message)

    def test_a_low_severity_finding_does_not_contradict(self):
        """Only Medium and above. An Info note about the same file is not a
        claim that the code is wrong there."""
        findings = ("### [F-009] Style note\n- **Severity:** Info\n"
                    "- **Location:** src/key.c:12\n\nCould be clearer.\n\n")
        fs = txsemantics.check_report_strengths(
            report(IMPL_HDR + ZEROIZE + "\nTX-04\n", findings), ARTIFACT)
        self.assertNotIn("REP-STRENGTH-CONTRADICTS", ids(fs))

    def test_a_path_mentioned_only_in_passing_is_not_a_contradiction(self):
        """Remediation snippets and context name files that are perfectly fine.

        Scanning the whole finding block produced 14 contradictions on one real
        report, against a single finding whose actual Location was a different
        file entirely. Only the Location field says where the defect is.
        """
        findings = ("### [F-010] Single-bit fault on a verification boolean\n"
                    "- **Severity:** Medium\n"
                    "- **Location:** src/qrmode.c:720\n\n"
                    "**Remediation:** mirror the pattern already used at "
                    "src/key.c:12, which handles this correctly.\n\n")
        fs = txsemantics.check_report_strengths(
            report(IMPL_HDR + ZEROIZE + "\nTX-04\n", findings), ARTIFACT)
        self.assertNotIn("REP-STRENGTH-CONTRADICTS", ids(fs))

    def test_a_clean_entry_missing_from_strengths_warns(self):
        """Symmetric with TXR-DEFECT-SOFTENED: that stops the report dropping a
        defect, this stops it dropping the best-evidenced positive."""
        fs = txsemantics.check_report_strengths(report(
            DESIGN_HDR
            + "| Air-gapped | tokens[usb] - 0 hits | no remote attacker can reach "
              "the signing path under any configuration |\n"), ARTIFACT)
        self.assertIn("REP-STRENGTH-OMITTED", ids(fs))
        f = next(x for x in fs if x.id == "REP-STRENGTH-OMITTED")
        self.assertEqual(f.severity, "warn")
        self.assertIn("TX-04", f.subject)

    def test_many_omitted_clean_entries_collapse_into_one_failure(self):
        """A well-built target has many CLEAN entries — seventeen on one real
        report. Seventeen identical warnings crowd the gate text without saying
        anything the list does not."""
        artifact = ('## Verdict block\n```json\n'
                    '{"clean":["TX-01","TX-02","TX-04","TX-09"],'
                    '"defect":[],"unverified":[]}\n```\n')
        fs = txsemantics.check_report_strengths(report(
            DESIGN_HDR
            + "| Air-gapped | tokens[usb] - 0 hits | no remote attacker can reach "
              "the signing path under any configuration |\n"), artifact)
        omitted = [f for f in fs if f.id == "REP-STRENGTH-OMITTED"]
        self.assertEqual(len(omitted), 1, "one failure per entry, not one list")
        for tid in ("TX-01", "TX-02", "TX-04", "TX-09"):
            self.assertIn(tid, omitted[0].message)

    def test_unfilled_template_rows_are_not_read_as_entries(self):
        fs = txsemantics.check_report_strengths(
            report(DESIGN_HDR + "\n" + IMPL_HDR + "\nTX-04\n"), ARTIFACT)
        self.assertNotIn("REP-STRENGTH-UNCITED", ids(fs))
        self.assertNotIn("REP-STRENGTH-VACUOUS", ids(fs))

    def test_parse_clean_ids(self):
        self.assertEqual(txsemantics.parse_clean_ids(ARTIFACT), {"TX-04"})
        self.assertEqual(txsemantics.parse_clean_ids("no verdict here"), set())


if __name__ == "__main__":
    unittest.main(verbosity=1)
