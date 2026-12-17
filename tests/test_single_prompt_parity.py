#!/usr/bin/env python3
"""The single-prompt edition must not silently fall behind the skill.

It had: last touched 2026-08-06, and by October it contained **zero**
occurrences of `TX-`. The whole transaction-semantics pass -- thirty catalogue
entries, the binding/coverage model, the provenance labels -- was missing, so a
single-prompt audit covered entropy and principles and never asked the question
the catalogue exists for. Rule 1a, the absence rule and the status split were
absent too, all three of them changes whose effect had been measured.

Drift is the failure mode, not absence: nobody edits the monolithic copy when
they add a catalogue entry. These tests fail when the two editions disagree
about something checkable.

They deliberately do NOT require parity on tool mechanics. quote_file, rule 1b,
write_note/edit_note, phase names and validator error ids belong to the harness
path only -- a pasted prompt whose reader has none of those tools is worse for
mentioning them.
"""

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator import txtaxonomy as tx            # noqa: E402

SP = (ROOT / "SINGLE_PROMPT.md").read_text(encoding="utf-8")
SPEC = (ROOT / "reference" / "TX_SEMANTICS.md").read_text(encoding="utf-8")
CAT = tx.parse_tx_catalogue(SPEC)
TX_IDS = sorted((i for i in CAT if i != "TX-GAP"),
                key=lambda s: int(s.split("-")[1]))


class TestCatalogueParity(unittest.TestCase):
    """The thing that will actually drift: entries get added to the catalogue
    and nobody touches the monolithic copy."""

    def test_every_entry_is_present(self):
        missing = [i for i in TX_IDS if i not in SP]
        self.assertEqual(missing, [], f"not in SINGLE_PROMPT.md: {missing}")

    def test_the_escape_hatch_is_present(self):
        self.assertIn("TX-GAP", SP)

    def test_each_entry_carries_its_severity_floor(self):
        """A floor is what stops an entry being reported as an afterthought,
        and it is per-entry — so a bare id list would not be enough."""
        for i in TX_IDS:
            floor = CAT[i].severity_floor
            if not floor:
                continue
            m = re.search(re.escape(i) + r"`\s*\*\*\[[a-z]+ · ([A-Za-z]+)\]",
                          SP)
            with self.subTest(entry=i):
                self.assertIsNotNone(m, f"{i} has no [model · floor] tag")
                self.assertEqual(m.group(1), floor)

    def test_each_entry_carries_its_axis(self):
        for i in TX_IDS:
            want = {"binding": "bind", "coverage": "cover",
                    "catalogue-only": "cat"}.get(CAT[i].model)
            if not want:
                continue
            with self.subTest(entry=i):
                self.assertRegex(SP, re.escape(i) + r"`\s*\*\*\[" + want)

    def test_it_says_which_catalogue_commit_it_was_built_from(self):
        """Lossy is fine; lossy and undated is not — a reader has to be able to
        tell whether the reference has moved on."""
        self.assertRegex(SP, r"catalogue commit `[0-9a-f]{7,}`")
        self.assertIn(f"({len(TX_IDS)} entries)", SP)

    def test_it_names_the_reference_as_authoritative(self):
        self.assertIn("reference/TX_SEMANTICS.md", SP)
        self.assertIn("authoritative", SP)


class TestTheMeasuredRulesCarried(unittest.TestCase):
    """Each of these came from a defect with a number attached."""

    def test_whole_paths(self):
        """Rule 1a: 39% of every blocking error ever recorded."""
        self.assertIn("Cite the whole path", SP)
        self.assertIn("never `bitcoin.py:961`", SP)

    def test_absence_is_not_absence(self):
        self.assertIn("Absence of a check in the target is not absence", SP)
        self.assertIn("Layer below", SP)

    def test_an_exploit_must_show_the_transaction_confirms(self):
        """F-007: a published miner fee attack that could not happen, because
        the field supplying the unverified amount also forces BIP-143."""
        self.assertIn("BIP-143", SP)
        self.assertIn("BIP-341", SP)
        self.assertIn("never confirms", SP)

    def test_the_status_split(self):
        self.assertIn("code-confirmed", SP)
        self.assertIn("consequence-traced", SP)

    def test_a_defeated_outcome_is_a_complete_answer(self):
        """Otherwise the rule only rewards attacks that survive, which pushes
        toward inflation."""
        self.assertIn("defeats", SP)

    def test_os_build_profiles(self):
        self.assertIn("_defconfig", SP)
        self.assertIn("which profile ships", SP)


class TestTheStepExists(unittest.TestCase):
    def test_step_4c_is_in_the_workflow(self):
        # re.M must go to re.search: assertRegex's third argument is
        # msg, so passing flags there silently compiles without them.
        self.assertIsNotNone(
            re.search(r"^### Step 4c — Transaction semantics", SP, re.M))

    def test_it_is_ordered_between_entropy_and_umbrella(self):
        self.assertLess(SP.index("### Step 4b"), SP.index("### Step 4c"))
        self.assertLess(SP.index("### Step 4c"), SP.index("### Step 5"))

    def test_the_report_asks_for_it(self):
        report = SP[SP.index("### Step 6"):]
        self.assertIn("transaction semantics", report.lower())

    def test_the_provenance_labels_are_defined_with_their_tests(self):
        """The labels are useless as bare names; the identity test is the
        content."""
        for label in ("V-DEVICE", "V-DERIVED", "V-USER", "V-PSBT", "V-HOST"):
            with self.subTest(label=label):
                self.assertIn(label, SP)
        self.assertIn("if the signing request were deleted", SP)

    def test_promotion_mechanisms_are_named(self):
        for m in ("derivation-recompute", "registered-policy-match",
                  "hash-binding", "user-confirmation"):
            with self.subTest(m=m):
                self.assertIn(m, SP)


class TestHarnessOnlyMachineryStaysOut(unittest.TestCase):
    """A pasted prompt whose reader has no such tool is worse for naming it."""

    def test_no_tool_only_mechanics(self):
        for token in ("quote_file", "write_note", "edit_note", "read_note",
                      "phase2c_tx_bind", "CIT-BLOCK-MISMATCH",
                      "REP-FINDINGS-PARTIAL"):
            with self.subTest(token=token):
                self.assertNotIn(token, SP)


class TestClaimsAboutOtherFilesAreTrue(unittest.TestCase):
    def test_the_principle_count_matches(self):
        """It claims "all 26 principles"; PRINCIPLES.md has to agree."""
        ids = sorted(set(re.findall(
            r"^### (P-\d+)",
            (ROOT / "reference" / "PRINCIPLES.md").read_text(encoding="utf-8"),
            re.M)))
        m = re.search(r"all (\d+) principles", SP)
        self.assertIsNotNone(m)
        self.assertEqual(int(m.group(1)), len(ids))

    def test_the_files_it_points_at_exist(self):
        for rel in re.findall(r"`(reference/[A-Za-z0-9_*]+\.md)`", SP):
            if "*" in rel:
                continue
            with self.subTest(rel=rel):
                self.assertTrue((ROOT / rel).is_file(), rel)


if __name__ == "__main__":
    unittest.main(verbosity=1)
