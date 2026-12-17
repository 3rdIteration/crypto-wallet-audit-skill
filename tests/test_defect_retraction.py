#!/usr/bin/env python3
"""A defect may be retracted outside a finding block -- if it shows its work.

The workflow forces this case: tx-semantics.md is gated and finalised in
phase2c, BEFORE phase3 investigates its own TXL leads. A defect that phase3
then disproves has nowhere to be retracted, and the report is the only
artifact left that can say so. trezor-firmware hit exactly that -- four
DEFECT entries, each investigated in phase3 and resolved, each explained in a
"DEFECT resolutions" section rather than a numbered finding.

The danger in relaxing this is precise and documented: the reversal
check_report_against_defects was BUILT for read "DENIED — on-chain validation
prevents exploitation" -- a conclusion, no citation, and wrong. So the bar is
the one the module's own TXR-DEFECT-SOFTENED remedy already states: a
retraction has to clear the bar the finding cleared. Naming the entry and
stating a disposition is not enough; it must cite file:line.
"""

import unittest
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator import txsemantics as T                    # noqa: E402
from entropy_validator import txtaxonomy as tx                    # noqa: E402

SPEC = ROOT / "reference" / "TX_SEMANTICS.md"
CAT = tx.parse_tx_catalogue(SPEC.read_text(encoding="utf-8"))
ARTIFACT = ('## Verdict block\n```json\n'
            '{"clean":[],"defect":["TX-03"],"unverified":[]}\n```\n')

HEAD = "# Report\n\n"


def ids(fs):
    return [f.id for f in fs]


def check(report):
    return T.check_report_against_defects(report, ARTIFACT, CAT)


class TestEvidencedRetractionIsAccepted(unittest.TestCase):
    def test_the_real_trezor_shape_passes(self):
        report = HEAD + (
            "- **TX-03 (segwit input amounts):** Investigated in Phase 3 as "
            "lead TXL-01 and **DENIED** — `get_prevtx_output()` at "
            "core/src/apps/bitcoin/sign_tx/bitcoin.py:809-857 streams the FULL "
            "previous transaction and verifies it hashes to claimed prev_hash "
            "at line 854; attacker cannot inflate any amount without breaking "
            "the txid. Not reported as a finding because the defense is "
            "effective.\n\n## Findings\n\nnothing here\n")
        self.assertEqual(ids(check(report)), [])

    def test_merged_into_another_finding_passes(self):
        report = HEAD + (
            "- **TX-03:** merged into F-009, same root cause; see "
            "core/src/apps/bitcoin/sign_tx/bitcoin.py:809.\n\n"
            "## Findings\n\nnothing here\n")
        self.assertEqual(ids(check(report)), [])

    def test_an_open_coverage_gap_passes(self):
        """Not every defect becomes a numbered finding; a stated, cited
        coverage gap is a real disposition."""
        report = HEAD + (
            "- **TX-03:** DEFECT remains open as observation TXL-03 — no "
            "decoder exists at core/src/apps/bitcoin/sign_tx/layout.py:117-126, "
            "a design limitation. Referenced in Coverage gaps.\n\n"
            "## Findings\n\nnothing here\n")
        self.assertEqual(ids(check(report)), [])


class TestUnevidencedReversalStillFails(unittest.TestCase):
    """The regression this must never introduce."""

    def test_the_exact_reversal_this_check_was_built_for(self):
        """Verbatim from the module docstring: a conclusion with no citation,
        and wrong. It must still be caught."""
        report = HEAD + (
            "- **TX-03:** DENIED — on-chain validation prevents "
            "exploitation.\n\n## Findings\n\nnothing here\n")
        self.assertEqual(ids(check(report)), ["TXR-DEFECT-UNREPORTED"])

    def test_a_disposition_with_no_citation_fails(self):
        report = HEAD + ("- **TX-03:** denied, the defense is effective.\n\n"
                         "## Findings\n\nnothing here\n")
        self.assertEqual(ids(check(report)), ["TXR-DEFECT-UNREPORTED"])

    def test_a_citation_with_no_disposition_fails(self):
        """Merely mentioning the entry near a file:line is not resolving it."""
        report = HEAD + (
            "- TX-03 concerns core/src/apps/bitcoin/sign_tx/bitcoin.py:809-857 "
            "and the amount handling there.\n\n## Findings\n\nnothing here\n")
        self.assertEqual(ids(check(report)), ["TXR-DEFECT-UNREPORTED"])

    def test_silence_still_fails(self):
        report = HEAD + "## Findings\n\nnothing here\n"
        self.assertEqual(ids(check(report)), ["TXR-DEFECT-UNREPORTED"])

    def test_the_remedy_states_the_evidentiary_bar(self):
        f = check(HEAD + "## Findings\n\nnothing\n")[0]
        self.assertIn("file:line", f.remedy)
        self.assertIn("clear the bar the finding cleared", f.remedy)


class TestScopingIsPerParagraph(unittest.TestCase):
    """A cited disposition for one entry must not silently excuse its
    neighbour -- these appear as adjacent list items in a real report."""

    def test_a_neighbours_citation_does_not_carry_over(self):
        artifact = ('## Verdict block\n```json\n'
                    '{"clean":[],"defect":["TX-03","TX-05"],"unverified":[]}\n```\n')
        report = HEAD + (
            "- **TX-03:** DENIED — verified at "
            "core/src/apps/bitcoin/sign_tx/bitcoin.py:854.\n"
            "- **TX-05:** denied too.\n\n## Findings\n\nnothing here\n")
        fs = T.check_report_against_defects(report, artifact, CAT)
        self.assertEqual([f.subject for f in fs], ["TX-05"])


class TestFindingBlocksStillWin(unittest.TestCase):
    """The primary path is unchanged: a real finding still satisfies the
    check, and its severity floor still applies."""

    def test_a_finding_at_the_floor_passes(self):
        report = HEAD + (
            "## Findings\n\n### [F-001] segwit amounts (TX-03)\n"
            "- **Severity:** High\n\nbody\n")
        self.assertEqual(ids(check(report)), [])

    def test_a_softened_finding_is_still_caught(self):
        report = HEAD + (
            "## Findings\n\n### [F-001] segwit amounts (TX-03)\n"
            "- **Severity:** Info\n\nbody\n")
        self.assertEqual(ids(check(report)), ["TXR-DEFECT-SOFTENED"])


class TestSummaryTableBinding(unittest.TestCase):
    """A report names the entry a finding answers in two places: inside the
    block, and in the findings summary table at the top. Scanning only block
    bodies missed the second -- trezor-firmware reported TX-01 as F-001 and
    TX-17 as F-007, each named in its summary row and in the tx-semantics
    section table but not repeated inside the block, and both were called
    unreported. The summary table is where a reader looks first; a binding
    stated there is stated.
    """

    SUMMARY = ("| F-001 | High | Confirmed | P-18 | Change output classified "
               "for unscanned accounts within schema range (TX-03) |\n")
    BLOCK = ("\n## Findings\n\n"
             "### [F-001] Change output classified for unscanned accounts\n"
             "- **Severity:** {sev}\n\nbody naming no entry id\n")

    def test_a_binding_stated_only_in_the_summary_row_counts(self):
        report = HEAD + self.SUMMARY + self.BLOCK.format(sev="High")
        self.assertEqual(ids(check(report)), [])

    def test_the_severity_floor_still_applies_through_the_binding(self):
        """Binding a finding must not smuggle it past the floor check."""
        report = (HEAD + self.SUMMARY.replace("| High |", "| Info |")
                  + self.BLOCK.format(sev="Info"))
        self.assertEqual(ids(check(report)), ["TXR-DEFECT-SOFTENED"])

    def test_one_row_may_bind_several_entries(self):
        artifact = ('## Verdict block\n```json\n'
                    '{"clean":[],"defect":["TX-03","TX-05"],"unverified":[]}\n'
                    '```\n')
        report = HEAD + (
            "| F-005 | Critical | Confirmed | P-18 | Multisig change without "
            "persisted cosigner binding (TX-03/TX-05) |\n"
            "\n## Findings\n\n### [F-005] Multisig change\n"
            "- **Severity:** Critical\n\nbody\n")
        self.assertEqual(
            ids(T.check_report_against_defects(report, artifact, CAT)), [])

    def test_an_unrelated_row_does_not_bind(self):
        report = HEAD + (
            "| F-002 | High | Confirmed | P-06 | Something else entirely |\n"
            "\n## Findings\n\n### [F-002] Something else\n"
            "- **Severity:** High\n\nbody\n")
        self.assertEqual(ids(check(report)), ["TXR-DEFECT-UNREPORTED"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
