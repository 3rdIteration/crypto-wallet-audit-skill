#!/usr/bin/env python3
"""Separate "the code is as described" from "the consequence follows".

specter-diy's F-007 had every citation right -- `inp.verify(ignore_missing=True)`
at manager.py:895 with the return value discarded, embit returning False without
binding, `fee += inp.utxo.value` consuming it -- and published a miner fee
attack that cannot happen. embit's `sighash()` sets `is_segwit` true whenever a
`witness_utxo` is present, so the very field supplying the unverified amount
forces BIP-143, which commits that amount: lie about it and the signature is
invalid against the real UTXO and the transaction never confirms.

Its own `Layer below` had the concept -- "For taproot inputs (BIP-341), sighash
commits to all input values ... so this gap does not apply" -- applied it to
BIP-341, never carried it to BIP-143, and the finding then claimed
`Status: Confirmed`.

One word was carrying two claims. A gate cannot judge whether a consequence
follows, so this does not try: it asks that the STRONGER self-assessment carry
the file:line it rests on, the same bar rule 1a sets for a path, and leaves the
judgement to the reader.

The opt-in asymmetry is the design, not a convenience. The honest weaker label
has to stay free, or the check buys mislabelling instead of tracing -- which is
why a bare `Confirmed` is read as the weaker claim and why 34 existing reports
gained zero errors from this.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator import txsemantics as T            # noqa: E402


def finding(status="Confirmed", extra="", sev="High", fid="F-007"):
    return (f"### [{fid}] segwit amount trusted without hash-binding\n"
            f"- **Severity:** {sev}\n"
            f"- **Status:** {status}\n"
            "- **Location:** src/apps/wallets/manager.py:895\n\n"
            "**Root cause:** the return value of verify() is discarded.\n"
            f"{extra}")


#: The answer F-007 should have reached, in the field that now asks for it.
TRACED = ("\n**Consequence trace:** embit sets `is_segwit` true whenever a "
          "witness_utxo is present (psbt.py:923), so the amount is committed by "
          "BIP-143 at psbt.py:936 — a lie invalidates the signature and the "
          "transaction never confirms. The residual defect is a displayed fee "
          "the device cannot prove.\n")


def ids(fs):
    return [f.id for f in fs]


class TestTheWeakerClaimIsFree(unittest.TestCase):
    """If the honest label costs a repair round, the check buys mislabelling."""

    def test_a_bare_confirmed_is_read_as_code_confirmed(self):
        self.assertEqual(ids(T.check_consequence_claims(finding("Confirmed"))), [])

    def test_code_confirmed_passes_with_no_extra_field(self):
        self.assertEqual(
            ids(T.check_consequence_claims(finding("code-confirmed"))), [])

    def test_unverified_passes(self):
        self.assertEqual(
            ids(T.check_consequence_claims(
                finding("UNVERIFIED (missing artifact: nm on built ELF)"))), [])

    def test_a_finding_with_no_status_line_is_untouched(self):
        body = ("### [F-001] a thing\n- **Severity:** High\n\nbody\n")
        self.assertEqual(ids(T.check_consequence_claims(body)), [])

    def test_every_severity_is_free_at_the_weaker_label(self):
        for sev in ("Critical", "High", "Medium", "Low", "Info"):
            with self.subTest(sev=sev):
                self.assertEqual(ids(T.check_consequence_claims(
                    finding("code-confirmed", sev=sev))), [])


class TestTheStrongerClaimCarriesACitation(unittest.TestCase):
    def test_the_answer_f007_should_have_reached_passes(self):
        self.assertEqual(
            ids(T.check_consequence_claims(
                finding("consequence-traced", TRACED))), [])

    def test_claiming_it_with_no_field_fails(self):
        self.assertEqual(
            ids(T.check_consequence_claims(finding("consequence-traced"))),
            ["REP-CONSEQUENCE-UNTRACED"])

    def test_a_field_with_no_citation_fails(self):
        fs = T.check_consequence_claims(finding(
            "consequence-traced",
            "\n**Consequence trace:** on-chain validation prevents exploitation, so the"
            " defense is effective and nothing further needs checking.\n"))
        self.assertEqual(ids(fs), ["REP-CONSEQUENCE-UNTRACED"])
        self.assertIn("cites no file:line", fs[0].message)

    def test_a_citation_with_no_reasoning_fails(self):
        """A bare path is not a trace."""
        fs = T.check_consequence_claims(finding(
            "consequence-traced", "\n**Consequence trace:** psbt.py:936\n"))
        self.assertEqual(ids(fs), ["REP-CONSEQUENCE-UNTRACED"])

    def test_tracing_to_a_layer_that_defeats_it_is_a_complete_answer(self):
        """The point is to force the second hop, not to require the attack to
        survive it. F-007's correct outcome was 'the mitigation wins'."""
        fs = T.check_consequence_claims(finding(
            "consequence-traced",
            "\n**Consequence trace:** defeated — BIP-341 commits every input "
            "amount at embit/psbt.py:909, so no lie about a value survives "
            "signing. Severity reduced to Low accordingly.\n"))
        self.assertEqual(ids(fs), [])

    def test_the_alternative_field_names_are_accepted(self):
        for name in ("Consequence trace", "Consequence", "Where it is enforced"):
            with self.subTest(name=name):
                fs = T.check_consequence_claims(finding(
                    "consequence-traced",
                    f"\n**{name}:** committed by BIP-143 at psbt.py:936 so the "
                    f"signature would be invalid.\n"))
                self.assertEqual(ids(fs), [])


class TestTheRemedyNamesBothWaysOut(unittest.TestCase):
    def test_it_offers_the_citation_or_the_weaker_label(self):
        f = T.check_consequence_claims(finding("consequence-traced"))[0]
        self.assertIn("Consequence trace", f.remedy)
        self.assertIn("code-confirmed", f.remedy)

    def test_it_says_the_weaker_label_is_free(self):
        """A remedy that only demands more work pushes toward mislabelling."""
        f = T.check_consequence_claims(finding("consequence-traced"))[0]
        self.assertIn("free", f.remedy)


class TestScopingIsPerFinding(unittest.TestCase):
    def test_one_findings_trace_does_not_excuse_its_neighbour(self):
        report = ("## Findings\n\n"
                  + finding("consequence-traced", TRACED, fid="F-007")
                  + "\n" + finding("consequence-traced", fid="F-008"))
        fs = T.check_consequence_claims(report)
        self.assertEqual([f.subject for f in fs], ["F-008"])


class TestTheTemplateDocumentsIt(unittest.TestCase):
    """A rule the template does not state cannot be followed."""

    TPL = (ROOT / "reference" / "FINDING_TEMPLATE.md").read_text(encoding="utf-8")

    def test_the_status_vocabulary_is_stated(self):
        self.assertIn("code-confirmed", self.TPL)
        self.assertIn("consequence-traced", self.TPL)

    def test_the_required_field_is_documented(self):
        self.assertIn("**Consequence trace:**", self.TPL)

    def test_the_exploit_guidance_asks_why_the_transaction_is_valid(self):
        self.assertIn("BIP-143", self.TPL)
        self.assertIn("never confirms", self.TPL)


if __name__ == "__main__":
    unittest.main(verbosity=1)
