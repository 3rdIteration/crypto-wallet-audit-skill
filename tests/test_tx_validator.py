#!/usr/bin/env python3
"""Offline tests for the transaction-semantics validator.

The acceptance test is TestFalseClean: the two real SeedSigner false-CLEAN
verdicts must produce TXV-CLEAN-UNBOUND and TXV-CLEAN-PARTIAL-DOMAIN as
distinct, individually addressable failures. The bug that motivated the whole
pass is the test that proves it fixed.

Stdlib only, no network, no model. Run:  python tests/test_tx_validator.py
"""
import ast
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator import Provenance, validate_txsemantics       # noqa: E402
from entropy_validator import capability, citations                  # noqa: E402
from entropy_validator import txtaxonomy as tx                       # noqa: E402
from entropy_validator import txsemantics                            # noqa: E402

FIX = ROOT / "tests" / "fixtures"
MINI = FIX / "repos" / "seedsigner_mini"
SPEC = ROOT / "reference" / "TX_SEMANTICS.md"
PROV = Provenance(sha="5663710490325e1bc47b58f5f5e8154ea56cf371",
                  date="2026-08-10", origin="https://example.invalid/seedsigner")


def run(notes_dir: str, repo: Path = MINI):
    return validate_txsemantics(FIX / "notes" / notes_dir / "tx-semantics.md",
                                repo, ROOT, PROV)


def ids(res, severity="error"):
    return {f.id for f in res.failures if f.severity == severity}


class TestFalseClean(unittest.TestCase):
    """Acceptance: the two real misses are caught, separately."""

    @classmethod
    def setUpClass(cls):
        cls.res = run("tx_falseclean")

    def test_run_is_rejected(self):
        self.assertFalse(self.res.ok)

    def test_unbound_reference_caught(self):
        """Miss 1: change verified against a request-supplied path."""
        self.assertIn("TXV-CLEAN-UNBOUND", ids(self.res))

    def test_partial_domain_caught(self):
        """Miss 2: OP_RETURN leaves the accounting domain."""
        self.assertIn("TXV-CLEAN-PARTIAL-DOMAIN", ids(self.res))

    def test_failures_are_individually_addressable(self):
        """Distinct fingerprints, so the two are separately actionable and
        aggregate independently across targets."""
        want = {"TXV-CLEAN-UNBOUND", "TXV-CLEAN-PARTIAL-DOMAIN"}
        fps = {f.fingerprint for f in self.res.failures if f.id in want}
        self.assertEqual(len(fps), 2)

    def test_unbound_names_the_right_entry(self):
        f = next(f for f in self.res.failures if f.id == "TXV-CLEAN-UNBOUND")
        self.assertEqual(f.subject, "TX-01")
        self.assertIn("V-PSBT", f.message)

    def test_partial_domain_names_the_right_entry(self):
        f = next(f for f in self.res.failures
                 if f.id == "TXV-CLEAN-PARTIAL-DOMAIN")
        self.assertEqual(f.subject, "TX-02")

    def test_decision_inventory_flags_the_same_defect(self):
        """The inventory is the generalizing artifact: it catches an unpromoted
        request-supplied reference even with no catalogue entry involved."""
        self.assertIn("TXD-UNBOUND-CLEAN", ids(self.res))

    def test_residual_gap_must_be_excluded(self):
        self.assertIn("TXV-RESIDUAL-UNADDRESSED", ids(self.res))


class TestCleanCounterCase(unittest.TestCase):
    """The negative case — without this the validator could be unpassable."""

    @classmethod
    def setUpClass(cls):
        cls.res = run("tx_clean")

    def test_zero_errors(self):
        self.assertTrue(self.res.ok,
                        f"unexpected errors: {[f.id for f in self.res.failures]}")

    def test_zero_warnings(self):
        self.assertEqual(self.res.counts()["warn"], 0)

    def test_a_legitimate_clean_is_accepted(self):
        """TX-16 (V-DEVICE reference) and TX-21 (V-DERIVED rebuild comparison)
        are CLEAN with total domains, cited quotes and residual gaps excluded —
        that must pass."""
        self.assertEqual(self.res.derived["clean_count"], 2)

    def test_defects_carry_leads(self):
        self.assertEqual(self.res.derived["defect_count"], 2)


class TestCapabilityProbe(unittest.TestCase):

    def setUp(self):
        self.index = citations.RepoIndex(MINI)
        self.cap = capability.probe(self.index)

    def test_signing_surface_detected(self):
        self.assertTrue(self.cap.has_signing_surface)

    def test_psbt_forces_the_core_entries(self):
        self.assertTrue({"TX-01", "TX-02"} <= self.cap.forced_ids)

    def test_absent_tokens_are_not_forced(self):
        self.assertNotIn("TX-05", self.cap.forced_ids)   # no multisig in tree

    def test_absence_claim_can_be_refuted(self):
        """A false 'tokens[...] — 0 hits' claim is disproved from the tree."""
        self.assertTrue(capability.refute_absence(self.index, ["op_return"]))

    def test_true_absence_claim_stands(self):
        self.assertEqual(capability.refute_absence(self.index, ["sortedmulti"]), [])

    def test_absence_matching_is_literal_not_regex(self):
        """The agent writes rg syntax; the validator uses Python. A regex
        metacharacter must not be interpreted, or a false claim slips through."""
        self.assertEqual(capability.refute_absence(self.index, [r"op_.*turn"]), [])

    def test_a_short_token_must_stand_as_its_own_word(self):
        """keepkey's `xfp — 0 hits` was refuted by `txfp` in a vendored
        libopencm3 header; a short token inside another word is not a hit."""
        w = capability._word_hit
        for line in ("bool txfp, uint32_t sjw", "#define CAN_TXFP 1"):
            self.assertFalse(w(line, "xfp"), line)
        for line in ("uint32_t master_xfp;", "xfp = read()", "getXfp()",
                     "xfpValue", "if (XFP == 0)"):
            self.assertTrue(w(line, "xfp"), line)

    def test_a_long_token_still_matches_inside_an_identifier(self):
        self.assertTrue(capability.refute_absence(self.index, ["p_return"]))


class TestNaAppliesContradiction(unittest.TestCase):
    """Marking a probe-forced entry N/A must be refused."""

    def test_forced_entry_cannot_be_dismissed(self):
        text = (FIX / "notes" / "tx_clean" / "tx-semantics.md").read_text(
            encoding="utf-8")
        # flip TX-02 (forced by the op_return + psbt probes) to N/A
        broken = text.replace(
            "| TX-02 | yes | psbt-parser-present | "
            "src/seedsigner/models/psbt_parser.py:190 |",
            "| TX-02 | no | absent | tokens[zzz_not_present] — 0 hits |")
        res = validate_txsemantics(broken, MINI, ROOT, PROV)
        self.assertIn("TXA-NA-CONTRADICTED", ids(res))


class TestSpecIsTheSchema(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.text = SPEC.read_text(encoding="utf-8")
        cls.cat = tx.parse_tx_catalogue(cls.text)
        cls.skel = tx.parse_tx_skeleton(cls.text)

    def test_catalogue_closure(self):
        self.assertEqual(len(self.cat), 37)          # TX-01..TX-36 + TX-GAP

    def test_every_table_has_a_delimiter_row(self):
        """parse_tx_skeleton raises on a missing |---| row. This is the bug
        shipped in ENTROPY_TAXONOMY §11; it must not recur here."""
        self.assertGreaterEqual(len(self.skel.tables), 5)

    def test_no_new_principle_or_sweep_family(self):
        """Every principle/sweep the spec MAPS TO must already exist. Prose
        that names P-27 to forbid it is not a violation, so the check reads
        §13 (the mapping table) rather than the whole file."""
        sec13 = tx._slice_section(self.text, r"^## §13\b", r"^## §14\b")
        self.assertTrue(sec13)
        for m in re.finditer(r"\bP-(\d\d)\b", sec13):
            self.assertLessEqual(int(m.group(1)), 26, "new P family in §13")
        for m in re.finditer(r"\bSW-(\d\d)\b", sec13):
            self.assertLessEqual(int(m.group(1)), 26, "new SW family in §13")
        # and every catalogue entry's principle is one of the four allowed
        for tid, ent in self.cat.items():
            if tid != "TX-GAP":
                self.assertIn(ent.principle, tx.PRINCIPLES, tid)

    def test_spec_forbids_inventing_a_new_principle(self):
        self.assertIn("NO new principle", self.text)

    def test_catalogue_definitions_are_verbatim_matchable(self):
        """Formatting-only mutation must still match; a substantive word
        change must not. This is what gives TXCAT-MISMATCH teeth."""
        for tid, ent in self.cat.items():
            if tid == "TX-GAP":
                continue
            for mut in (ent.text.replace("`", ""),
                        ent.text.replace("⇒", "=>"),
                        f"**{ent.text}**",
                        re.sub(r"\s+", "  ", ent.text)):
                self.assertEqual(tx.norm_fm(mut), ent.norm, f"{tid} formatting")
            self.assertNotEqual(tx.norm_fm(ent.text + " and also frobnicated"),
                                ent.norm, f"{tid} substantive")

    def test_calibration_entries_have_residual_gaps(self):
        gaps = tx.parse_residual_gaps(self.text)
        self.assertIn("TX-01", gaps)
        self.assertIn("TX-02", gaps)

    def test_contested_choices_are_declared(self):
        self.assertGreaterEqual(len(tx.parse_contested(self.text)), 6)

    def test_entry_block_demands_attacker_capability_and_direction(self):
        """Severity depends on reachability, so the schema must ask for it.

        A report once rated an unreachable taptree attack Medium and a ~70-bit
        address-grind High, because nothing made it state what the attacker had
        to be able to compute. These keys are read from the §11 skeleton at
        runtime, so this test is what stops them being dropped from the spec.
        """
        for key in ("attacker_capability", "failure_direction"):
            self.assertIn(key, tx.REQUIRED_TX_ENTRY_KEYS)

    def test_missing_attacker_capability_is_an_error(self):
        import tempfile
        clean = (FIX / "notes" / "tx_clean" / "tx-semantics.md").read_text(encoding="utf-8")
        stripped = "\n".join(l for l in clean.splitlines()
                             if not l.startswith("- attacker_capability:"))
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "tx-semantics.md"
            p.write_text(stripped, encoding="utf-8")
            res = validate_txsemantics(p, MINI, ROOT, PROV)
        self.assertIn("TXE-KEYS", {f.id for f in res.failures if f.severity == "error"})


class TestOffline(unittest.TestCase):
    """Acceptance 3: runs offline against a pinned checkout."""

    FORBIDDEN = {"socket", "urllib", "http", "requests", "ftplib", "telnetlib"}

    def test_no_network_or_third_party_imports(self):
        pkg = ROOT / "harness" / "entropy_validator"
        for py in sorted(pkg.glob("*.py")):
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            for node in ast.walk(tree):
                mods = []
                if isinstance(node, ast.Import):
                    mods = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    mods = [node.module]
                for m in mods:
                    top = m.split(".")[0]
                    self.assertNotIn(top, self.FORBIDDEN,
                                     f"{py.name} imports {m}")


class TestReportAgainstDefects(unittest.TestCase):
    """A defect established in the gated artifact must survive into the report.

    phase2c gates tx-semantics.md; nothing gates the step that writes report.md.
    On one run the artifact had TX-03 right — verdict DEFECT, with an
    attacker_capability describing the splice attack Rashid reported and Trezor
    fixed in 1.9.1 — and the report published it as "DENIED — on-chain
    validation prevents exploitation" at severity Info.
    """

    @classmethod
    def setUpClass(cls):
        spec = (ROOT / "reference" / "TX_SEMANTICS.md").read_text(encoding="utf-8")
        cls.cat = tx.parse_tx_catalogue(spec)

    def artifact(self, defects='["TX-03"]'):
        return ("## Verdict block\n```json\n"
                '{"target":"t","clean":[],"defect":' + defects + ',"unverified":[]}'
                "\n```\n")

    def report(self, severity, extra=""):
        return ("## Findings\n\n### [F-015] Segwit witness_utxo trust (TX-03)\n"
                f"- **Severity:** {severity}\n- **Confidence:** High\n\n"
                "Prose about TX-03.\n" + extra)

    def test_the_catalogue_actually_declares_a_floor(self):
        """Guard: without a floor in the spec every test below is vacuous."""
        self.assertEqual(self.cat["TX-03"].severity_floor, "High")

    def test_softening_a_defect_below_its_floor_is_an_error(self):
        fs = txsemantics.check_report_against_defects(
            self.report("Info"), self.artifact(), self.cat)
        ids = [f.id for f in fs]
        self.assertIn("TXR-DEFECT-SOFTENED", ids, ids)
        f = next(x for x in fs if x.id == "TXR-DEFECT-SOFTENED")
        self.assertEqual(f.severity, "error")
        self.assertIn("High", f.message)
        self.assertIn("Info", f.message)
        self.assertIn("correct the entry there first", f.remedy)

    def test_meeting_the_floor_is_clean(self):
        self.assertEqual(txsemantics.check_report_against_defects(
            self.report("High"), self.artifact(), self.cat), [])

    def test_raising_above_the_floor_is_clean(self):
        """A report may escalate freely; only lowering needs justifying."""
        self.assertEqual(txsemantics.check_report_against_defects(
            self.report("Critical"), self.artifact(), self.cat), [])

    def test_highest_treatment_wins_so_a_passing_mention_is_not_flagged(self):
        aside = ("\n### [F-020] Other note mentioning TX-03\n"
                 "- **Severity:** Info\n\nAside.\n")
        self.assertEqual(txsemantics.check_report_against_defects(
            self.report("High", aside), self.artifact(), self.cat), [])

    def test_a_defect_no_finding_mentions_blocks_the_gate(self):
        """Was a warning, and that is how a report shipped with 14 of them.

        seedsigner-stock's Findings section held nothing but the template
        placeholder while findings.md carried 23 findings over 64 KB. The
        report validated with 0 errors, because every check that walks findings
        had none to walk; the only signal was fourteen advisory
        TXR-DEFECT-UNREPORTED lines. A defect the gated artifact carries is not
        optional to report.
        """
        fs = txsemantics.check_report_against_defects(
            "## Findings\n\nnothing here\n", self.artifact(), self.cat)
        self.assertEqual([f.id for f in fs], ["TXR-DEFECT-UNREPORTED"])
        self.assertEqual(fs[0].severity, "error")

    def test_entries_not_marked_defect_are_ignored(self):
        self.assertEqual(txsemantics.check_report_against_defects(
            self.report("Info"), self.artifact("[]"), self.cat), [])

    def test_parse_defect_ids(self):
        self.assertEqual(
            txsemantics.parse_defect_ids(self.artifact('["TX-01","TX-03"]')),
            {"TX-01", "TX-03"})


class TestMissingKeyRemedy(unittest.TestCase):
    """A missing key must come with a line to paste, not just a value to use.

    One run was handed six entry blocks each missing `promotion_site`, anchored
    on their `### Entry` headings with the remedy "every key from §11 is
    required; use 'none found'". It made a single unrelated edit and stopped on
    no-progress: six one-line insertions it never found a way to express.
    """

    def test_remedy_names_the_line_and_where_it_goes(self):
        from entropy_validator import txtaxonomy as _tx
        spec = (ROOT / "reference" / "TX_SEMANTICS.md").read_text(encoding="utf-8")
        skel = _tx.parse_tx_skeleton(spec)
        self.assertIn("promotion_site", skel.entry_keys,
                      "spec no longer requires the key this test is about")
        i = skel.entry_keys.index("promotion_site")
        before = skel.entry_keys[i - 1]

        notes = (FIX / "notes" / "tx_clean" / "tx-semantics.md").read_text(encoding="utf-8")
        stripped = re.sub(r"^- promotion_site:[^\n]*\n", "", notes,
                          count=1, flags=re.M)
        res = validate_txsemantics(stripped, MINI, ROOT, PROV)
        f = next((x for x in res.failures if x.id == "TXE-KEYS"), None)
        self.assertIsNotNone(f, "a missing required key no longer fires")
        self.assertIn("promotion_site: none found", f.remedy)
        self.assertIn(before, f.remedy)          # names the preceding key
        self.assertTrue(f.anchor, "no anchor to paste into edit_note")
        self.assertNotIn("### Entry", f.anchor,
                         "anchored on the heading again, which cannot be "
                         "appended to unambiguously")


class TestMissingLeadIsFilled(unittest.TestCase):
    """TXE-KEYS fired 91 times in one batch, nearly all for `lead:`, and cost
    coldcard's tx_cover2 its gate. For a non-DEFECT entry the value is always
    'none found', so the gate writes it in instead of asking."""

    def setUp(self):
        self.notes = (FIX / "notes" / "tx_clean" / "tx-semantics.md").read_text(
            encoding="utf-8")
        self.stripped = re.sub(r"^- lead:[^\n]*\n", "", self.notes, flags=re.M)

    def test_non_defect_entries_get_none_found_after_severity_floor(self):
        filled, n = txsemantics.fill_missing_lead(self.stripped)
        n_defect = len(re.findall(r"^- verdict: DEFECT", self.notes, re.M))
        n_entries = len(re.findall(r"^### Entry TX-", self.notes, re.M))
        self.assertEqual(n, n_entries - n_defect)
        self.assertRegex(filled, r"- severity_floor: [^\n]*\n- lead: none found\n")

    def test_a_defect_is_left_for_the_model(self):
        """A DEFECT must name its TXL id; 'none found' would be wrong."""
        filled, _ = txsemantics.fill_missing_lead(self.stripped)
        res = validate_txsemantics(filled, MINI, ROOT, PROV)
        missing = [f for f in res.failures if f.id == "TXE-KEYS"]
        self.assertEqual(len(missing),
                         len(re.findall(r"^- verdict: DEFECT", self.notes, re.M)))

    def test_a_complete_document_is_untouched(self):
        filled, n = txsemantics.fill_missing_lead(self.notes)
        self.assertEqual((filled, n), (self.notes, 0))

    def test_a_comment_inside_a_quoted_block_does_not_end_the_entry(self):
        text = ("### Entry TX-02 — x\n- verdict: CLEAN\n"
                "```python src/a.py:1-2\n# not a heading\nx = 1\n```\n"
                "- severity_floor: High\n\n## Defects observed\n")
        filled, n = txsemantics.fill_missing_lead(text)
        self.assertEqual(n, 1)
        self.assertIn("- severity_floor: High\n- lead: none found\n", filled)


class TestPartialDomainMessage(unittest.TestCase):
    """The two halves of the requirement must be reported separately.

    On Jade the escapes were enumerated WITH their economic effect and
    referenced as "(line 861)". The model read "enumerate the escapes and their
    economic effect", saw that it had, rewrote the prose, and the gate text came
    back byte-identical -- the repair loop stopped on "no change since the last
    attempt", and phase2c_tx_cover failed on a citation form the model would
    have fixed had anything told it that was the problem.
    """

    def test_a_bare_line_number_is_not_a_citation(self):
        bare = ("singlesig inputs set the flag at (line 861); change detection "
                "is abandoned at line 884-887, economic effect zero")
        self.assertFalse(txsemantics.CITE_RE.search(bare))
        self.assertGreaterEqual(len(bare.split()), tx.MIN_JUSTIFICATION_WORDS,
                                "fixture must isolate the citation half")
        self.assertTrue(txsemantics.CITE_RE.search(
            "singlesig inputs set the flag at main/process/sign_psbt.c:861"))

    def test_the_message_names_the_half_that_failed(self):
        f = next(f for f in run("tx_falseclean").failures
                 if f.id == "TXV-CLEAN-PARTIAL-DOMAIN")
        self.assertTrue("citation" in f.message or "words" in f.message,
                        f"message names neither half: {f.message}")
        self.assertNotIn("enumerating the escapes", f.message)

    def test_the_citation_remedy_shows_the_form_rather_than_the_rule(self):
        f = next(f for f in run("tx_falseclean").failures
                 if f.id == "TXV-CLEAN-PARTIAL-DOMAIN")
        if "citation" in f.message:
            self.assertIn(":", f.remedy)
            self.assertIn("line", f.remedy.lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
