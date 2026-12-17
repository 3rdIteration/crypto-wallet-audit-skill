#!/usr/bin/env python3
"""phase8_checklist, the lower reporting bar, and independent-pass findings in
the overview.

On 2026-12-09 an opencode batch of the same model (Qwen4-35B) briefed with an
area checklist found card-response overflows (x1 nfc_pair) that the
free-form pass had seen but filed only as a dismissed lead, and the
overview never showed free-form or comment-blind findings at all.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import freeform as FF                                     # noqa: E402
import nearmiss as NM                                     # noqa: E402
import overview_multi as M                                # noqa: E402
import overview_review as O                               # noqa: E402
import pool as P                                          # noqa: E402

C = FF.CHECKLIST


class ChecklistPass(unittest.TestCase):
    def test_is_a_third_independent_pass(self):
        self.assertEqual([p.phase for p in FF.PASSES],
                         ["phase6_freeform", "phase7_blind", "phase8_checklist"])
        self.assertIs(FF.BY_PHASE["phase8_checklist"], C)
        self.assertEqual((C.report, C.fid, C.key), ("checklist-report.md", "CL", "checklist"))
        self.assertFalse(C.blind)

    def test_brief_carries_the_checklist_and_the_free_pass_does_not(self):
        t = FF.task("pin.", 6, C)
        self.assertIn(FF.CHECKLIST_AREAS, t)
        self.assertIn("in both directions, including responses from a card", t)
        self.assertIn("## [CL-001] <title>", t)
        self.assertIn("do not pad", t)
        self.assertNotIn("CHECKLIST", FF.task("pin.", 6, FF.FREEFORM).upper().replace(
            "NO CHECKLIST", ""))
        self.assertIn("from the checklist in your task", FF.system_prompt(C))
        self.assertIn("no runbook and no checklist", FF.system_prompt(FF.FREEFORM))

    def test_depth_nudge_points_back_at_the_checklist(self):
        n = FF.depth_nudge(1, 3, C)
        self.assertIn("checklist", n)
        self.assertIn("at least 2 more", n)
        self.assertNotIn("checklist", FF.depth_nudge(1, 3, FF.FREEFORM))

    def test_pool_category_and_dependencies(self):
        self.assertEqual(P.phase_category("phase8_checklist"), "checklist")
        self.assertIn("checklist", P.CATEGORIES)
        order = ["phase0_recon", "phase5_report", "phase6_freeform", "phase7_blind",
                 "phase8_checklist"]
        deps = P.phase_deps(order)
        # after the report, not after the other independent passes
        self.assertEqual(deps["phase8_checklist"], {"phase0_recon", "phase5_report"})

    def test_section_names_the_pass(self):
        rep = ("# Checklist security audit\n\ns\n\n## Findings\n\n"
               "## [CL-001] nfc_pair overflow\n- **Severity:** High\n"
               "- **Status:** UNVERIFIED: card response length unproven\n"
               "- **Location:** common/nfc.c:285\n\n## Done well\n\nx\n\n## Coverage\n\ny\n")
        s = FF.section(rep, "# R\n\n## Findings\n\n", "m", C)
        self.assertTrue(s.startswith("## Checklist pass (written by the harness)"))
        self.assertIn("area checklist", s)
        self.assertIn("| CL-001 | High | nfc_pair overflow | `common/nfc.c:285` | **none** "
                      "| UNVERIFIED |", s)


class ReportingBar(unittest.TestCase):
    def test_rule_3_reports_reachable_defects_unverified(self):
        self.assertIn("REPORT IT, even if you cannot show the whole attack", FF._RULES)
        self.assertIn("**Status:** UNVERIFIED", FF._RULES)
        self.assertIn("This overrides rule 8", FF._RULES)
        self.assertIn("the simulator are not the device", FF._RULES)
        self.assertIn("- **Status:** confirmed | UNVERIFIED", FF.task("p.", 6))

    def test_rule_8_sends_reachable_defects_back_to_findings(self):
        self.assertIn("does reach the defect", NM.RULE)
        self.assertIn("it is a finding, marked unverified", NM.RULE)

    def test_status_is_parsed(self):
        t = ("## [FF-001] a\n- **Severity:** Low\n- **Status:** UNVERIFIED: x\n"
             "- **Location:** a.c:1\n\n## [FF-002] b\n- **Severity:** Low\n"
             "- **Status:** confirmed\n- **Location:** b.c:2\n")
        self.assertEqual([i.unverified for i in FF.parse(t)], [True, False])


def report_with_passes():
    return ("# Security Audit Report: Thing\n\n## Summary\n\n"
            "| ID | Severity | Principle | Title |\n|---|---|---|---|\n"
            "| F-001 | Low | P-18 | small |\n\n"
            "## Findings\n\n## [F-001] small\n- **Location:** a.c:5\n\n"
            "## Free-form pass (written by the harness)\n\nintro\n\n"
            "| ID | Severity | Title | Location | Same code in this report | Status |\n"
            "|----|----------|-------|----------|--------------------------|--------|\n"
            "| FF-001 | High | Card response overflows a fixed buffer | `nfc.c:285` | **none** | UNVERIFIED |\n"
            "| FF-002 | Medium | same as F-001 | `a.c:5` | F-001 | confirmed |\n\n"
            "## Checklist pass (written by the harness)\n\nintro\n\n"
            "| ID | Severity | Title | Location | Same code in this report |\n"
            "|----|----------|-------|----------|--------------------------|\n"
            "| CL-001 | Medium | Duress PIN defaults to the PUK prefix | `K.java:370` | **none** |\n\n"
            "## Near misses\n\nx\n")


class OverviewTakesIndependentFindings(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.notes = Path(self.tmp.name)
        (self.notes / "report.md").write_text(report_with_passes(), encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_unmatched_rows_join_as_unconfirmed(self):
        a = O.analyse(self.notes)
        by = {f["id"]: f for f in a["findings"]}
        self.assertEqual(sorted(by), ["CL-001", "F-001", "FF-001"])   # FF-002 matched F-001
        self.assertTrue(by["FF-001"]["unverified"])
        self.assertEqual(by["FF-001"]["origin"], "the free-form pass")
        self.assertEqual(by["FF-001"]["principles"], ["P-03"])        # overflow -> untrusted data
        self.assertEqual(by["CL-001"]["principles"], ["P-19"])        # PIN
        self.assertEqual(by["FF-001"]["location"], "nfc.c:285")
        # unconfirmed: it marks the area, it does not rate it Serious
        row = next(r for r in a["scorecard"] if r["key"] == "input")
        self.assertEqual(row["rating"], O.R_CLEAR + O.UNCONF)
        f = O.facts(a)
        self.assertIn("FF-001 | High", f)
        self.assertIn("found only by the free-form pass", f)

    def test_a_person_can_confirm_or_reject_one(self):
        (self.notes / O.STATUS_FILE).write_text('{"FF-001": "confirmed", "CL-001": "rejected"}',
                                                 encoding="utf-8")
        a = O.analyse(self.notes)
        by = {f["id"]: f for f in a["findings"]}
        self.assertNotIn("CL-001", by)
        self.assertFalse(by["FF-001"]["unverified"])
        row = next(r for r in a["scorecard"] if r["key"] == "input")
        self.assertEqual(row["rating"], O.R_SERIOUS)

    def test_overview_must_name_them(self):
        a = O.analyse(self.notes)
        probs = O.check(a, "## What to watch out for\n\nF-001 only\n")
        self.assertTrue(any("FF-001" in p for p in probs))
        self.assertTrue(any("CL-001" in p for p in probs))

    def test_multi_run_matching_card_uses_the_row_location(self):
        a = O.analyse(self.notes)
        f = next(f for f in a["findings"] if f["id"] == "FF-001")
        self.assertEqual(M.card(f, a["sections"].get("Findings", "")), "Location: nfc.c:285")

    def test_attacker_and_impact_come_from_the_pass_write_up(self):
        (self.notes / "freeform-report.md").write_text(
            "# Free-form security audit\n\n## Findings\n\n"
            "## [FF-001] Card response overflows a fixed buffer\n- **Severity:** High\n"
            "- **Attacker:** a malicious or cloned card\n- **Impact:** memory corruption\n"
            "\n## [FF-002] other\n- **Attacker:** someone else\n", encoding="utf-8")
        a = O.analyse(self.notes)
        f = next(f for f in a["findings"] if f["id"] == "FF-001")
        self.assertEqual((f["attacker"], f["impact"]),
                         ("a malicious or cloned card", "memory corruption"))
        self.assertIn("who: a malicious or cloned card", O.facts(a))

    def test_test_code_is_flagged(self):
        self.assertTrue(O.TEST_PATH.search("src/test/java/im/status/keycard/KeycardTest.java"))
        self.assertTrue(O.TEST_PATH.search("testwallets/wallet1.json"))
        self.assertFalse(O.TEST_PATH.search("src/main/java/im/status/keycard/KeycardApplet.java"))
        self.assertFalse(O.TEST_PATH.search("common/interfaces/card_interface/nfc.c"))

    def test_area_words(self):
        self.assertEqual(O.area_principle("SD-card firmware update signer not checked"), "P-15")
        self.assertEqual(O.area_principle("Fee shown from host-supplied amounts"), "P-18")
        self.assertEqual(O.area_principle("BIP39 seed and passphrase cached in RAM"), "P-05")
        self.assertEqual(O.area_principle("EVM display: host sizes overflow stack buffers"),
                         "P-03")
        self.assertEqual(O.area_principle("something else entirely"), "P-03")


if __name__ == "__main__":
    unittest.main()
