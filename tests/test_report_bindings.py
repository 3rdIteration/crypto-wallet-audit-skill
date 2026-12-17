#!/usr/bin/env python3
"""What passport2's first complete run exposed in the report checks.

The run produced a good report -- fourteen findings, well cited, including the
two new timelock entries firing on a target the catalogue had never seen -- and
drew sixteen blocking errors, almost none of which were about the report being
wrong. Four separate defects, all of the same shape: a checker looking for a
statement in one place while the report made it in another.

1. `_FINDINGS_SECTION_RE` closed the Findings section at the next `^## `, and
   the findings were written at `## [F-005]`. _FINDING_RE accepts `#{2,4}`, so
   every other check in the module reads those as findings; only the section
   scoper disagreed, and it reported "contains no finding blocks" against a
   section holding three of them.

2. Delegating the other eleven to findings.md then passed silently, because
   REP-FINDINGS-EMPTY only fires at zero.

3. A markdown table has no blank lines, so a twenty-row tx-semantics table was
   one paragraph to _PARA_SPLIT_RE -- one "merged into" anywhere in it excused
   every defect in it at once.

4. The report binds findings to entries in a third place, running the other
   way: `| TX-19 | DEFECT | ... | Leads to F-003. |`.

And one that was not passport2's: TXR-DEFECT-SOFTENED had no exit but raising
the number, so a run that had done the work and concluded the impact was
smaller than the floor assumes could only pass by inflating a severity it did
not believe.
"""

import unittest
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator import txsemantics as T                    # noqa: E402
from entropy_validator import txtaxonomy as tx                    # noqa: E402

CAT = tx.parse_tx_catalogue(
    (ROOT / "reference" / "TX_SEMANTICS.md").read_text(encoding="utf-8"))


def ids(fs):
    return [f.id for f in fs]


def errs(fs):
    return [f.id for f in fs if f.severity == "error"]


def artifact(*tids):
    inner = ",".join(f'"{t}"' for t in tids)
    return ('## Verdict block\n```json\n'
            f'{{"clean":[],"defect":[{inner}],"unverified":[]}}\n```\n')


# A block that argues its own downgrade: bounded impact, and a cited statement
# of what the layer below does. Modelled on keepkey-firmware's F-013.
ARGUED = (
    "- **Severity:** Info\n\n"
    "**Exploit scenario:** Minimal practical impact — funds remain spendable "
    "after the timelock expires; the user is unaware the recipient's funds are "
    "time-locked. Information gap rather than security defect.\n\n"
    "**Layer below:** Nothing — the confirmation path at "
    "lib/firmware/app_confirm.c:152-156 displays the output address but does "
    "not decode P2WSH redeem scripts for CLTV opcodes.\n")

# The reversal this check was built for: a conclusion, no citation, and wrong.
ASSERTED = ("- **Severity:** Info\n\n"
            "**Exploit scenario:** on-chain validation prevents exploitation.\n")


class TestFindingsAtHeadingLevelTwo(unittest.TestCase):
    REPORT = ("# Report\n\n## Findings\n\n"
              "## [F-005] UART console open without an authentication gate\n"
              "- **Severity:** Medium\n\nbody\n\n"
              "## [F-006] Anti-rollback check only under PRODUCTION_BUILD\n"
              "- **Severity:** Medium\n\nbody\n\n"
              "## Strengths\n\nnothing\n")

    def test_a_section_is_not_closed_by_its_own_findings(self):
        self.assertEqual(errs(T.check_report_substance(self.REPORT)), [])

    def test_a_later_ordinary_heading_still_closes_it(self):
        """The lookahead must stay narrow: only an `## [F-nnn]` heading is
        exempt, so a findings section that really is empty still fails."""
        report = ("# Report\n\n## Findings\n\nsee findings.md\n\n"
                  "## Strengths\n\n## [F-005] not in the section\n"
                  "- **Severity:** Medium\n\nbody\n")
        self.assertIn("REP-FINDINGS-EMPTY",
                      errs(T.check_report_substance(report)))

    def test_the_three_and_four_hash_forms_still_work(self):
        for depth in ("###", "####"):
            with self.subTest(depth=depth):
                report = (f"# Report\n\n## Findings\n\n{depth} [F-001] a thing\n"
                          "- **Severity:** High\n\nbody\n\n## Strengths\n\n")
                self.assertEqual(errs(T.check_report_substance(report)), [])


class TestPartialDelegation(unittest.TestCase):
    """Three write-ups against a fourteen-row summary table is the same defect
    as zero write-ups, at eleven-fourteenths the intensity."""

    SUMMARY = "".join(
        f"| F-{i:03} | Medium | Confirmed | P-18 | title {i} |\n"
        for i in range(1, 15))
    REPORT = ("# Report\n\n" + SUMMARY + "\n## Findings\n\n"
              "## [F-005] a thing\n- **Severity:** Medium\n\nbody\n\n"
              "## [F-006] another\n- **Severity:** Medium\n\nbody\n\n"
              "## [F-012] a third\n- **Severity:** Medium\n\nbody\n\n"
              "## Strengths\n\n")

    def test_findings_left_in_findings_md_are_an_error(self):
        fs = T.check_report_substance(self.REPORT)
        self.assertEqual(errs(fs), ["REP-FINDINGS-PARTIAL"])

    def test_the_message_counts_and_names_them(self):
        f = T.check_report_substance(self.REPORT)[0]
        self.assertIn("lists 14 findings", f.message)
        self.assertIn("only 3", f.message)
        self.assertIn("F-001", f.message)

    def test_a_complete_report_passes(self):
        summary = "".join(
            f"| F-{i:03} | Medium | Confirmed | P-18 | title {i} |\n"
            for i in range(1, 4))
        blocks = "".join(
            f"### [F-{i:03}] title {i}\n- **Severity:** Medium\n\nbody\n\n"
            for i in range(1, 4))
        report = f"# Report\n\n{summary}\n## Findings\n\n{blocks}## Strengths\n\n"
        self.assertEqual(errs(T.check_report_substance(report)), [])


class TestTableRowsAreTheirOwnParagraph(unittest.TestCase):
    """A table has no blank lines, so one disposition in it must not excuse
    every entry in it -- the cross-contamination TestScopingIsPerParagraph
    pins for list items, in the place entries actually live."""

    def test_a_neighbouring_rows_disposition_does_not_carry(self):
        report = (
            "# Report\n\n"
            "| TX-03 | DEFECT | a.py:10 | merged into F-009, see a.py:10 |\n"
            "| TX-05 | DEFECT | b.py:20 | still being looked at |\n"
            "\n## Findings\n\nnothing\n")
        fs = T.check_report_against_defects(report, artifact("TX-03", "TX-05"),
                                            CAT)
        self.assertEqual([f.subject for f in fs if f.severity == "error"],
                         ["TX-05"])

    def test_a_row_that_resolves_itself_still_passes(self):
        report = ("# Report\n\n"
                  "| TX-03 | DEFECT | a.py:10 | merged into F-009; see "
                  "core/sign.py:809 |\n\n## Findings\n\nnothing\n")
        self.assertEqual(
            errs(T.check_report_against_defects(report, artifact("TX-03"),
                                                CAT)), [])


class TestEntryKeyedRowBinds(unittest.TestCase):
    """`| TX-19 | DEFECT | ... | Leads to F-003. |` states the same binding as
    a summary row naming (TX-19), from the other end."""

    def test_the_row_binds_the_finding(self):
        report = ("# Report\n\n"
                  "| TX-19 | DEFECT | psbt.py:1066 | V-PSBT | nLockTime never "
                  "rendered. Leads to F-003. |\n"
                  "\n## Findings\n\n### [F-003] timelocks never displayed\n"
                  "- **Severity:** Medium\n\nbody naming no entry id\n")
        self.assertEqual(
            errs(T.check_report_against_defects(report, artifact("TX-19"),
                                                CAT)), [])

    def test_the_floor_still_applies_through_it(self):
        report = ("# Report\n\n"
                  "| TX-19 | DEFECT | psbt.py:1066 | Leads to F-003. |\n"
                  "\n## Findings\n\n### [F-003] timelocks\n"
                  "- **Severity:** Info\n\nbody with no argument\n")
        self.assertEqual(
            errs(T.check_report_against_defects(report, artifact("TX-19"),
                                                CAT)), ["TXR-DEFECT-SOFTENED"])

    def test_a_summary_row_supplies_the_severity_when_there_is_no_block(self):
        """A finding listed but not written up still states a severity where a
        reader sees it. REP-FINDINGS-PARTIAL is what says the write-up is
        missing; saying it again here as UNREPORTED points at the wrong fix."""
        report = ("# Report\n\n"
                  "| F-003 | Medium | Confirmed | P-18 | timelocks |\n"
                  "| TX-19 | DEFECT | psbt.py:1066 | Leads to F-003. |\n"
                  "\n## Findings\n\n### [F-001] something else\n"
                  "- **Severity:** High\n\nbody\n")
        self.assertEqual(
            errs(T.check_report_against_defects(report, artifact("TX-19"),
                                                CAT)), [])


class TestArguedDowngrade(unittest.TestCase):
    """A floor says "at least this high unless you show your work". The check
    only implemented the first half."""

    def _report(self, tail):
        return ("# Report\n\n## Findings\n\n"
                "### [F-013] no script-level timelock analysis (TX-20)\n" + tail)

    def test_a_cited_bounding_argument_is_accepted(self):
        fs = T.check_report_against_defects(
            self._report(ARGUED), artifact("TX-20"), CAT)
        self.assertEqual(errs(fs), [])

    def test_and_is_still_reported_as_a_disagreement(self):
        """Accepted is not the same as agreed. Ten of these across a fleet is
        how a floor gets found to be miscalibrated."""
        fs = T.check_report_against_defects(
            self._report(ARGUED), artifact("TX-20"), CAT)
        self.assertEqual(ids(fs), ["TXR-DEFECT-DOWNGRADED"])
        self.assertEqual(fs[0].severity, "warn")
        self.assertIn("High", fs[0].message)
        self.assertIn("Info", fs[0].message)

    def test_an_unargued_downgrade_still_fails(self):
        fs = T.check_report_against_defects(
            self._report(ASSERTED), artifact("TX-20"), CAT)
        self.assertEqual(errs(fs), ["TXR-DEFECT-SOFTENED"])

    def test_a_bounding_word_without_a_citation_is_not_an_argument(self):
        tail = ("- **Severity:** Info\n\n**Exploit scenario:** minimal "
                "practical impact; this is informational only.\n")
        fs = T.check_report_against_defects(
            self._report(tail), artifact("TX-20"), CAT)
        self.assertEqual(errs(fs), ["TXR-DEFECT-SOFTENED"])

    def test_a_citation_without_an_argument_is_not_an_argument(self):
        tail = ("- **Severity:** Info\n\n**Root cause:** output scripts are "
                "opaque at lib/firmware/transaction.c:984.\n")
        fs = T.check_report_against_defects(
            self._report(tail), artifact("TX-20"), CAT)
        self.assertEqual(errs(fs), ["TXR-DEFECT-SOFTENED"])

    def test_a_finding_at_the_floor_reports_nothing_at_all(self):
        """The escape must not make a compliant finding noisy."""
        tail = "- **Severity:** High\n\n**Root cause:** see a.py:1.\n"
        fs = T.check_report_against_defects(
            self._report(tail), artifact("TX-20"), CAT)
        self.assertEqual(ids(fs), [])

    def test_the_remedy_names_both_ways_out(self):
        f = T.check_report_against_defects(
            self._report(ASSERTED), artifact("TX-20"), CAT)[0]
        self.assertIn("restore", f.remedy)
        self.assertIn("bounds the impact", f.remedy)
        self.assertIn("file:line", f.remedy)


if __name__ == "__main__":
    unittest.main(verbosity=1)
