#!/usr/bin/env python3
"""The per-finding rules built from the 2026-10-09 batch review.

A hand check of all 149 findings across ten reports (triage/review-2026-10-11.md)
found 50 that held as reported, 67 real but over-rated, and 30 wrong; of 34
Critical/High claims, 5 survived as High. The audit model is a dense ~27B that
follows instructions and reasons well from what it is shown, so each rule makes
it WRITE DOWN a fact in a named field and lets the harness draw the conclusion.

Each test below is built from a real finding the rule exists for.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator import findingrules as R               # noqa: E402
from entropy_validator import txsemantics as T                 # noqa: E402
from entropy_validator import txtaxonomy as tx                 # noqa: E402
import entropy_validator as ev                                 # noqa: E402
import platformfacts                                           # noqa: E402

CITE = "src/a.c:10"


def finding(fid="F-001", sev="Medium", attacker="remote", impact="theft",
            title="output amount trusted", root="the amount is used as shown.",
            extra=""):
    lines = [f"### [{fid}] {title}", f"- **Severity:** {sev}"]
    if attacker is not None:
        lines.append(f"- **Attacker:** {attacker}")
    if impact is not None:
        lines.append(f"- **Impact:** {impact}")
    lines += ["- **Location:** " + CITE, "", f"**Root cause:** {root}", "",
              extra, ""]
    return "\n".join(lines) + "\n"


def ids(fails):
    return sorted(f.id for f in fails)


# ------------------------------------------------------------- item 1 ---

class TestTheCeilingIsComputedNotChosen(unittest.TestCase):
    def test_a_lab_attack_stops_at_low(self):
        """keepkey F-002: EM-biasing the TRNG, reported High. The second run
        then put six lab-only findings at the old Medium cap; the hand review
        rated that kind Low every time."""
        fails = R.check_findings(finding(sev="Medium", attacker="lab",
                                         impact="key-exposure"))
        self.assertEqual(ids(fails), ["REP-SEVERITY-CEILING"])
        self.assertIn("at most Low", fails[0].message)

    def test_code_exec_is_info(self):
        """coldcard F-011: calling breakpoint() needs Python on the device."""
        self.assertEqual(
            ids(R.check_findings(finding(sev="Medium", attacker="code-exec",
                                         impact="key-exposure"))),
            ["REP-SEVERITY-CEILING"])
        self.assertEqual(
            R.check_findings(finding(sev="Info", attacker="code-exec",
                                     impact="key-exposure")), [])

    def test_a_future_build_change_is_info(self):
        """keepkey F-001: a dead guard the shipped build never reaches."""
        self.assertEqual(
            ids(R.check_findings(finding(sev="High", attacker="build-change",
                                         impact="key-exposure"))),
            ["REP-SEVERITY-CEILING"])

    def test_dos_is_at_most_low(self):
        self.assertEqual(
            ids(R.check_findings(finding(sev="Medium", attacker="input",
                                         impact="dos"))),
            ["REP-SEVERITY-CEILING"])

    def test_misdirect_from_a_coordinator_stops_at_medium(self):
        """Hidden locktime: funds delayed, not stolen. Jade F-001 was High."""
        self.assertEqual(
            ids(R.check_findings(finding(sev="High", attacker="remote",
                                         impact="misdirect"))),
            ["REP-SEVERITY-CEILING"])
        self.assertEqual(R.check_findings(
            finding(sev="Medium", attacker="remote", impact="misdirect")), [])

    def test_the_real_highs_still_fit(self):
        """The segwit-amount fee attack and missing secure boot: the five
        Highs that survived review must not be pushed down by the rubric."""
        self.assertEqual(R.check_findings(
            finding(sev="High", attacker="remote", impact="theft")), [])
        self.assertEqual(R.check_findings(
            finding(sev="High", attacker="physical", impact="forgery")), [])

    def test_an_override_buys_exactly_one_level(self):
        why = ("- **Severity override:** the lab step is a published, "
               "repeatable glitch on this exact part, see " + CITE)
        self.assertEqual(R.check_findings(finding(
            sev="Medium", attacker="lab", impact="key-exposure", extra=why)), [])
        self.assertEqual(ids(R.check_findings(finding(
            sev="High", attacker="lab", impact="key-exposure",
            extra=why))), ["REP-SEVERITY-CEILING"])

    def test_an_override_without_a_citation_buys_nothing(self):
        why = ("- **Severity override:** this is much worse than the table "
               "suggests for reasons that are obvious to anyone")
        self.assertEqual(ids(R.check_findings(finding(
            sev="High", attacker="lab", impact="key-exposure", extra=why))),
            ["REP-SEVERITY-CEILING"])

    def test_missing_and_unknown_words_are_named(self):
        self.assertEqual(ids(R.check_findings(finding(attacker=None))),
                         ["REP-THREAT-MISSING"])
        f = R.check_findings(finding(attacker="hacker"))
        self.assertEqual(ids(f), ["REP-THREAT-VOCAB"])
        self.assertIn("remote", f[0].remedy)

    def test_info_needs_no_threat_fields(self):
        self.assertEqual(R.check_findings(
            finding(sev="Info", attacker=None, impact=None)), [])

    def test_umbrella_ids_are_checked_too(self):
        """Nine U-* findings in one batch, five High, escaped every report
        check because the finding-id pattern did not match them."""
        self.assertEqual(ids(R.check_findings(finding(fid="U-C-F1",
                                                      attacker=None))),
                         ["REP-THREAT-MISSING"])


# ------------------------------------------------------------- item 2 ---

class TestSideChannelsNeedTwoOperands(unittest.TestCase):
    TITLE = "Non-constant-time PIN comparison during PIN change"
    ROOT_ = "strncmp() compares the two entries and leaks timing."

    def sc(self, extra, sev="High"):
        return finding(sev=sev, attacker="physical", impact="key-exposure",
                       title=self.TITLE, root=self.ROOT_, extra=extra)

    def test_unstated_operands_fail(self):
        self.assertEqual(ids(R.check_findings(self.sc(""))),
                         ["REP-SIDECHANNEL-UNSTATED"])

    def test_two_user_typed_values_cap_at_info(self):
        """trezor U-C-F1: a new PIN against its own confirmation, High."""
        extra = ("- **Secret operand:** none — both are the new PIN the user "
                 "just typed\n- **Attacker operand:** none\n- **Adaptive:** no")
        f = R.check_findings(self.sc(extra))
        self.assertEqual(ids(f), ["REP-SEVERITY-CEILING"])
        self.assertIn("at most Info", f[0].message)
        self.assertEqual(R.check_findings(self.sc(extra, sev="Info")), [])

    def test_a_keyed_hash_of_the_guess_is_not_adaptive(self):
        """bitbox02 F-004: mac != expected_mac over HMAC(guess)."""
        extra = ("- **Secret operand:** stored MAC\n- **Attacker operand:** "
                 "password guess\n- **Adaptive:** no — compared value is "
                 "HMAC(key derived from the guess)")
        self.assertEqual(ids(R.check_findings(self.sc(extra, sev="Medium"))),
                         ["REP-SEVERITY-CEILING"])

    def test_the_textbook_leak_keeps_its_severity(self):
        """trezor U-C-F5: U2F key-handle MAC vs attacker bytes."""
        extra = ("- **Secret operand:** HMAC over the key handle\n"
                 "- **Attacker operand:** the key-handle MAC bytes, resent "
                 "freely\n- **Adaptive:** yes")
        self.assertEqual(R.check_findings(self.sc(extra, sev="Medium")), [])

    def test_a_finding_that_merely_mentions_compare_is_not_caught(self):
        self.assertEqual(R.check_findings(finding(
            title="Fee compared against inputs", root="the fee comparison "
            "uses the PSBT amount.")), [])


# ------------------------------------------------------------- item 3 ---

class TestAbsenceNeedsFollowThrough(unittest.TestCase):
    ROOT_ = "The device never validates the cosigner set before signing."

    def test_a_medium_absence_claim_without_it_fails(self):
        f = R.check_findings(finding(root=self.ROOT_))
        self.assertEqual(ids(f), ["REP-FOLLOWTHROUGH-MISSING"])
        self.assertIn("callers, consumer", f[0].message)

    def test_callers_and_consumer_satisfy_it(self):
        extra = ("- **Follow-through:** callers: src/b.c:40 ; consumer: "
                 "src/c.c:88")
        self.assertEqual(R.check_findings(finding(root=self.ROOT_,
                                                  extra=extra)), [])

    def test_an_honest_none_with_its_search_is_an_answer(self):
        extra = ("- **Follow-through:** callers: none (grep check_cosigners "
                 "— 0 hits) ; consumer: src/c.c:88")
        self.assertEqual(R.check_findings(finding(root=self.ROOT_,
                                                  extra=extra)), [])

    def test_a_bare_none_is_not(self):
        extra = "- **Follow-through:** callers: none ; consumer: none"
        self.assertEqual(ids(R.check_findings(finding(root=self.ROOT_,
                                                      extra=extra))),
                         ["REP-FOLLOWTHROUGH-MISSING"])

    def test_a_build_claim_also_needs_the_release_build(self):
        """specter F-006: 'RDP not enforced' from the bootloader #ifdef;
        build_firmware.sh passes READ_PROTECTION=1."""
        root = ("Read protection is not enforced: the bootloader only sets it "
                "under #ifdef READ_PROTECTION.")
        extra = ("- **Follow-through:** callers: src/b.c:40 ; consumer: "
                 "src/c.c:88")
        f = R.check_findings(finding(sev="Medium", attacker="physical",
                                     impact="key-exposure", root=root,
                                     extra=extra))
        self.assertEqual(ids(f), ["REP-FOLLOWTHROUGH-MISSING"])
        self.assertIn("release build", f[0].message)
        extra += " ; release build: build_firmware.sh:37"
        self.assertEqual(R.check_findings(finding(
            sev="Medium", attacker="physical", impact="key-exposure",
            root=root, extra=extra)), [])

    def test_a_build_file_without_an_extension_is_a_citation(self):
        """Kern's release build is a Justfile; the extension-only citation
        form made the rule unsatisfiable and phase 3 failed after 4 tries."""
        root = ("Secure boot is not enforced: the bootloader only checks "
                "signatures under #ifdef CONFIG_SECURE_BOOT.")
        for rb in ("Justfile:1", "Justfile line 1", "tools/Makefile:12"):
            extra = ("- **Follow-through:** callers: src/b.c:40 ; consumer: "
                     "src/c.c:88 ; release build: " + rb)
            self.assertEqual(R.check_findings(finding(
                sev="Medium", attacker="physical", impact="forgery",
                root=root, extra=extra)), [], rb)

    def test_an_explained_none_is_an_answer(self):
        """Jade F-009: a build-time setting has no runtime consumer."""
        extra = ("- **Follow-through:** callers: src/b.c:40 ; consumer: none "
                 "— the bootloader reads compiled-in CONFIG values and cannot "
                 "tell builds apart after the binary is made")
        self.assertEqual(R.check_findings(finding(root=self.ROOT_,
                                                  extra=extra)), [])

    def test_low_findings_are_not_held_to_it(self):
        self.assertEqual(R.check_findings(finding(sev="Low", root=self.ROOT_,
                                                  impact="hardening")), [])


# ------------------------------------------------------------- item 4 ---

class TestAFindingCannotIgnoreItsOwnDefence(unittest.TestCase):
    def test_the_taproot_case(self):
        """trezor F-005, Medium: its own Layer below says the lie makes the
        signature invalid."""
        extra = ("**Layer below:** BIP-341's sighash commits all input "
                 "amounts, meaning an invalid amount produces an invalid "
                 "signature. This prevents silent theft.")
        f = R.check_findings(finding(extra=extra))
        self.assertEqual(ids(f), ["REP-SELF-REFUTED"])

    def test_a_partial_defence_is_not_a_refutation(self):
        """keepkey F-013: 'prevents post-display mutation but not …'."""
        extra = ("**Layer below:** the hash check at " + CITE + " prevents "
                 "post-display mutation but not an inflated first amount.")
        self.assertEqual(R.check_findings(finding(extra=extra)), [])

    def test_a_negated_defence_is_not_a_refutation(self):
        extra = ("**Layer below:** Nothing: the library does not reject a "
                 "zero buffer; " + CITE + ".")
        self.assertEqual(R.check_findings(finding(extra=extra)), [])

    def test_why_it_still_lands_answers_it(self):
        extra = ("**Layer below:** a single-input lie produces an invalid "
                 "signature.\n\n- **Why it still lands:** with two inputs "
                 "signed in two sessions each signature commits only to its "
                 "own amount, " + CITE)
        self.assertEqual(R.check_findings(finding(extra=extra)), [])

    def test_low_is_already_the_answer(self):
        extra = "**Layer below:** the derivation aborts at " + CITE + "."
        self.assertEqual(R.check_findings(finding(sev="Low", extra=extra,
                                                  impact="hardening")), [])


# ------------------------------------------------- second-run fixes ---

class TestTheSegwitFeeAttackIsTheft(unittest.TestCase):
    """Five of nine findings on it called it 'misdirect' and were capped at
    Medium; keepkey's confirmed High landed at Low."""

    def test_misdirect_is_rejected_by_title(self):
        f = R.check_findings(finding(
            sev="Medium", impact="misdirect",
            title="Segwit input amount trusted from host without prev-tx "
                  "hash binding"))
        self.assertEqual(ids(f), ["REP-IMPACT-MISMATCH"])
        self.assertIn("theft", f[0].remedy)

    def test_misdirect_is_rejected_by_tx_id(self):
        self.assertEqual(ids(R.check_findings(finding(
            sev="Medium", impact="misdirect", title="fee display gap",
            root="TX-03: the amount is the host's."))),
            ["REP-IMPACT-MISMATCH"])

    def test_theft_passes(self):
        self.assertEqual(R.check_findings(finding(
            sev="High", impact="theft",
            title="Segwit v0 input amounts accepted without non_witness_utxo")),
            [])

    def test_locktime_is_not_caught(self):
        self.assertEqual(R.check_findings(finding(
            sev="Medium", impact="misdirect",
            title="nLockTime never displayed", root="TX-19.")), [])


class TestUnverifiedStaysLow(unittest.TestCase):
    def test_unverified_medium_is_capped(self):
        f = R.check_findings(finding(
            sev="Medium", impact="key-exposure",
            extra="- **Status:** UNVERIFIED\n"))
        self.assertEqual(ids(f), ["REP-SEVERITY-CEILING"])
        self.assertIn("UNVERIFIED", f[0].message)

    def test_unverified_low_is_fine(self):
        self.assertEqual(R.check_findings(finding(
            sev="Low", impact="hardening",
            extra="- **Status:** UNVERIFIED\n")), [])


class TestOneRootOneFinding(unittest.TestCase):
    def two(self, loc_b, extra=""):
        a = finding(fid="U-G-F1", sev="High").replace(
            "- **Location:** " + CITE,
            "- **Location:** src/apps/wallets/manager.py:894-895")
        b = finding(fid="F-006", sev="Medium", extra=extra).replace(
            "- **Location:** " + CITE, "- **Location:** " + loc_b)
        return a + b

    def test_the_specter_triple(self):
        f = R.check_findings(self.two("src/apps/wallets/manager.py:895"))
        self.assertEqual(ids(f), ["REP-DUPLICATE-ROOT"])
        self.assertEqual(f[0].subject, "F-006")

    def test_a_distant_site_in_the_same_file_is_fine(self):
        self.assertEqual(R.check_findings(
            self.two("src/apps/wallets/manager.py:1036")), [])

    def test_a_stated_distinction_is_accepted(self):
        extra = ("- **Distinct from:** U-G-F1 — this one is the missing "
                 "warning on the display, not the missing prev-tx check")
        self.assertEqual(R.check_findings(
            self.two("src/apps/wallets/manager.py:895", extra)), [])


# ------------------------------------------------------------- item 6 ---

CAT = tx.parse_tx_catalogue(
    (ROOT / "reference" / "TX_SEMANTICS.md").read_text(encoding="utf-8"))


def tx_notes(*defects):
    return ('## Verdict block\n```json\n{"clean":[],"defect":['
            + ",".join(f'"{d}"' for d in defects) + '],"unverified":[]}\n```\n')


class TestADefectIsNotRelabelled(unittest.TestCase):
    def test_krux_clean_observation_fails(self):
        report = ("| TX-19 | CLEAN (Info observation) | src/krux/sats_vb.py:85 "
                  "used in vSize calc; not displayed |\n")
        f = T.check_defect_relabels(report, {"TX-19"})
        self.assertEqual(ids(f), ["TXR-DEFECT-RELABELED"])

    def test_stock_na_from_absence_fails_even_with_a_citation(self):
        report = ("| TX-19 | N/A | grep for nLockTime: 0 hits — tokens exist "
                  "only in non-application files (OP_Upper.f3d:11532) |\n")
        self.assertEqual(ids(T.check_defect_relabels(report, {"TX-19"})),
                         ["TXR-DEFECT-RELABELED"])

    def test_a_cited_denial_may_relabel(self):
        report = ("| TX-19 | CLEAN | DENIED — locktime is shown on the "
                  "confirm screen at src/signtx.rs:1131 |\n")
        self.assertEqual(T.check_defect_relabels(report, {"TX-19"}), [])

    def test_a_denial_resting_on_absence_may_not(self):
        report = ("| TX-19 | N/A | DENIED — 0 hits for nLockTime in "
                  "src/app.py:1 |\n")
        self.assertEqual(ids(T.check_defect_relabels(report, {"TX-19"})),
                         ["TXR-DEFECT-RELABELED"])

    def test_keeping_the_defect_label_is_fine(self):
        report = "| TX-19 | DEFECT | src/a.py:1 | see F-003 |\n"
        self.assertEqual(T.check_defect_relabels(report, {"TX-19"}), [])

    def test_entries_that_are_not_defects_are_ignored(self):
        report = "| TX-19 | CLEAN | src/a.py:1 |\n"
        self.assertEqual(T.check_defect_relabels(report, {"TX-03"}), [])

    def test_it_runs_inside_the_report_cross_check(self):
        report = ("| TX-19 | N/A | 0 hits — tokens exist only in a.f3d:1 |\n"
                  "\n## Findings\n")
        self.assertIn("TXR-DEFECT-RELABELED",
                      ids(T.check_report_against_defects(
                          report, tx_notes("TX-19"), CAT)))

    def test_an_absence_denial_is_told_why(self):
        """Jade re-worded 'DEFECT — DENIED … 0 hits for nLockTime' four
        times when only told the entry was unreported."""
        report = ("| TX-19 | DEFECT — DENIED | src/a.c:865 | none — 0 hits "
                  "for nLockTime in sign_psbt.c |\n\n## Findings\n")
        f = [x for x in T.check_report_against_defects(
            report, tx_notes("TX-19"), CAT) if x.subject == "TX-19"]
        self.assertEqual(ids(f), ["TXR-DEFECT-UNREPORTED"])
        self.assertIn("not finding code", f[0].message)

    def test_absence_cannot_resolve_a_defect_outside_findings(self):
        report = ("- **TX-03:** DENIED — 0 hits for non_witness_utxo in "
                  "src/a.py:1\n\n## Findings\n\nnothing\n")
        self.assertIn("TXR-DEFECT-UNREPORTED",
                      ids(T.check_report_against_defects(
                          report, tx_notes("TX-03"), CAT)))


class TestTheCeilingCanArgueBelowAFloor(unittest.TestCase):
    def test_a_finding_whose_ceiling_is_below_the_floor_is_accepted(self):
        tid = next(t for t, e in CAT.items()
                   if (e.severity_floor or "").lower() == "high")
        report = finding(fid="F-001", sev="Medium", attacker="remote",
                         impact="misdirect", title=f"gap ({tid})",
                         root=f"{tid} applies.")
        fails = T.check_report_against_defects(report, tx_notes(tid), CAT)
        self.assertNotIn("TXR-DEFECT-SOFTENED", ids(fails))
        self.assertIn("TXR-DEFECT-DOWNGRADED", ids(fails))


# ------------------------------------------------------- gate wiring ---

class TestPhaseThreeGate(unittest.TestCase):
    def test_validate_findings_reports_the_rules(self):
        res = ev.validate_findings(finding(sev="High", attacker="lab",
                                           impact="key-exposure"))
        self.assertFalse(res.ok)
        self.assertIn("REP-SEVERITY-CEILING", res.gate_text())
        self.assertTrue(res.gate_text().startswith("findings validator"))


# ------------------------------------------------------------- item 5 ---

class TestPlatformFactsSelection(unittest.TestCase):
    DOC = ("# Facts\n\nintro\n\n## Always\n<!-- applies: always -->\nA\n\n"
           "## K210\n<!-- applies: k210, kendryte -->\nB\n\n"
           "## STM32\n<!-- applies: stm32 -->\nC\n")

    def test_always_sections_and_matches_only(self):
        out = platformfacts.select(self.DOC, "Board: Kendryte K210 (MaixPy)")
        self.assertIn("## Always", out)
        self.assertIn("## K210", out)
        self.assertNotIn("## STM32", out)
        self.assertIn("intro", out)

    def test_the_real_sheet_parses_and_every_section_declares_scope(self):
        doc = (ROOT / "reference" / "PLATFORM_FACTS.md").read_text(
            encoding="utf-8")
        _, sections = platformfacts.split_sections(doc)
        self.assertGreater(len(sections), 8)
        for title, words, text in sections:
            self.assertIn("<!-- applies:", text, title)

    def test_the_facts_the_batch_got_wrong_are_on_the_sheet(self):
        doc = (ROOT / "reference" / "PLATFORM_FACTS.md").read_text(
            encoding="utf-8")
        for needle in ("lower-S", "BIP-341", "no secure boot",
                       "atcab_read_enc", "AllowedDerivation"):
            self.assertIn(needle, doc)


# ---------------------------------------------------------- width: concat ---

from entropy_validator import widths as W                       # noqa: E402


def hop(line, op, wout, chain="Chain: mnemonic / seed generation", sid="S-01"):
    return W.Hop(chain=chain, line=line, num=str(line), source_id=sid, op=op,
                 layer="A", file_line="x.c:1", width_in=W.parse_width("32"),
                 width_out=W.parse_width(wout))


class TestPerIterationDrawsConcatenate(unittest.TestCase):
    """coldcard's my_random_bytes reads a fresh 32-bit TRNG word per 4 output
    bytes. Without a way to say so, WID-BOTTLENECK failed ent_chains in two
    consecutive runs on a chain that carries 256 bits."""

    def test_a_concat_hop_makes_the_loop_total_the_width(self):
        hops = [hop(1, "read", "32"), hop(2, "combine:XOR", "32"),
                hop(3, "concat", "256"), hop(4, "consume", "256")]
        self.assertTrue(W.concatenated(hops[1], hops))
        self.assertEqual(W.derive_narrowest(hops)["bits"], 256)

    def test_without_it_the_word_is_the_width(self):
        hops = [hop(1, "read", "32"), hop(2, "combine:XOR", "32"),
                hop(3, "consume", "32")]
        self.assertFalse(W.concatenated(hops[1], hops))
        self.assertEqual(W.derive_narrowest(hops)["bits"], 32)

    def test_a_concat_in_another_chain_does_not_count(self):
        hops = [hop(1, "read", "32"),
                hop(2, "concat", "256", chain="Chain: signing nonce")]
        self.assertFalse(W.concatenated(hops[0], hops))

    def test_concat_is_a_legal_op(self):
        from entropy_validator.taxonomy import OPS
        self.assertIn("concat", OPS)

if __name__ == "__main__":
    unittest.main()
