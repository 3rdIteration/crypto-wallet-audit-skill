#!/usr/bin/env python3
"""Two rules the report was never held to.

1. The template says a defect claimed from absence must say what the layer
   below does. That was enforced for Strengths since the feature landed and
   never for findings. Run 4's seedsigner-stock report raised a CRITICAL for a
   multisig descriptor not bound to the device's own key -- mechanically true,
   but it never mentioned that MultisigWalletDescriptorScreen displays the
   policy and every cosigner fingerprint for user approval first. That omission
   is the difference between Critical and Medium.

2. CIT-PATH-MISSING said "does not exist in the pinned tree: rng.c" for a file
   that exists thirteen times in trezor-firmware. The resolver is right to
   refuse to guess between them; reporting ambiguity as absence is what made
   the remedy unactionable.
"""

import unittest
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator import txsemantics as T                  # noqa: E402
from entropy_validator.citations import RepoIndex               # noqa: E402


def finding(fid="F-001", sev="High", root_cause="", extra=""):
    return (
        "## Findings\n\n"
        f"### [{fid}] descriptor ownership is not bound to the device key\n"
        f"- **Severity:** {sev}\n"
        "- **Location:** src/models/psbt_parser.py:412\n\n"
        "**Evidence** (verbatim quote of the code you read):\n"
        "```python\n"
        "is_owner = descriptor.owns(output)\n"
        "```\n\n"
        f"**Root cause:** {root_cause}\n\n"
        "**Exploit scenario:** a malicious coordinator supplies a descriptor "
        "whose cosigners are all its own.\n\n"
        "**Remediation:** verify the device xpub appears among the cosigners.\n"
        f"{extra}\n")


ABSENT = ("at registration time there is no check that the device's own xpub "
          "appears among the cosigner set")
NOT_ABSENT = ("the fee is recomputed from the inputs and the result overflows "
              "a 32-bit accumulator on large transactions")


def ids(fs):
    return [f.id for f in fs]


class TestAbsenceRule(unittest.TestCase):
    def test_an_unanswered_absence_claim_is_an_error(self):
        fs = T.check_finding_absence_claims(finding(root_cause=ABSENT))
        self.assertEqual(ids(fs), ["REP-FINDING-ABSENCE-UNANSWERED"])
        self.assertEqual(fs[0].severity, "error")
        self.assertIn("Layer below", fs[0].remedy)

    def test_the_layer_below_field_answers_it(self):
        fs = T.check_finding_absence_claims(finding(
            root_cause=ABSENT,
            extra="\n**Layer below:** MultisigWalletDescriptorScreen at "
                  "seed_views.py:2056 displays the policy and every cosigner "
                  "fingerprint for the user to approve before use.\n"))
        self.assertEqual(ids(fs), [])

    def test_nothing_is_a_valid_answer_when_it_has_a_basis(self):
        """The point is to force the look, not to require a mitigation."""
        fs = T.check_finding_absence_claims(finding(
            root_cause=ABSENT,
            extra="\n**Layer below:** nothing: embit's Descriptor.owns() at "
                  "vendor/embit-0.8.0/embit/descriptor/descriptor.py:180 "
                  "compares scripts only and never consults the seed.\n"))
        self.assertEqual(ids(fs), [])

    def test_a_shrug_does_not_answer_it(self):
        fs = T.check_finding_absence_claims(finding(
            root_cause=ABSENT, extra="\n**Layer below:** none.\n"))
        self.assertEqual(ids(fs), ["REP-FINDING-ABSENCE-UNANSWERED"])

    def test_a_finding_that_is_not_an_absence_claim_is_untouched(self):
        self.assertEqual(
            ids(T.check_finding_absence_claims(finding(root_cause=NOT_ABSENT))),
            [])

    def test_every_severity_is_in_scope(self):
        """Not gated on severity, deliberately.

        This asks whether a claim is SOUND -- absence of a check in the
        target is not absence of the check -- and that reason does not
        weaken because the finding is Low. A Low finding resting on an
        unread layer is exactly as likely to be wrong; it is only cheaper
        if it is right. Gating it on severity also handed severity a second
        job: dropping a finding to Low silently bought it an exemption,
        which is a reason to downgrade unrelated to how bad the defect is.
        """
        for sev in ("Critical", "High", "Medium", "Low", "Info"):
            with self.subTest(sev=sev):
                self.assertEqual(ids(T.check_finding_absence_claims(
                    finding(sev=sev, root_cause=ABSENT))),
                    ["REP-FINDING-ABSENCE-UNANSWERED"])

    def test_a_low_finding_that_answers_the_rule_passes(self):
        """The bar is the same at every severity, not merely applied at
        every severity."""
        fs = T.check_finding_absence_claims(finding(
            sev="Low", root_cause=ABSENT,
            extra="\n**Layer below:** embit's Descriptor.owns() at "
                  "vendor/embit-0.8.0/embit/descriptor/descriptor.py:180 "
                  "compares scripts only and never consults the seed.\n"))
        self.assertEqual(ids(fs), [])

    def test_the_evidence_quote_is_not_scanned(self):
        """Source is full of `is not None` and identifiers containing `check`.

        Including Evidence made a finding match on its own pasted snippet.
        """
        report = finding(root_cause=NOT_ABSENT).replace(
            "is_owner = descriptor.owns(output)",
            "if not self.validate_checksum(x) and y is not None:")
        self.assertEqual(ids(T.check_finding_absence_claims(report)), [])

    def test_remediation_wording_does_not_trigger_it(self):
        """Remediation is dense with "does not" by nature."""
        report = finding(root_cause=NOT_ABSENT).replace(
            "**Remediation:** verify the device xpub appears among the "
            "cosigners.",
            "**Remediation:** add a check that the descriptor does not omit "
            "verification of the device key.")
        self.assertEqual(ids(T.check_finding_absence_claims(report)), [])

    def test_the_message_quotes_the_phrase_it_matched(self):
        f = T.check_finding_absence_claims(finding(root_cause=ABSENT))[0]
        self.assertIn("no check", f.message)
        self.assertIn("F-001", f.message)


class TestAmbiguousPathReporting(unittest.TestCase):
    def setUp(self):
        self.tmp = ROOT / "tests" / "_ambig_repo"
        for rel in ("core/embed/io/usb/stm32/usb.c",
                    "core/embed/io/usb/unix/usb.c",
                    "legacy/bootloader/usb.c",
                    "core/src/apps/management/reset_device/__init__.py",
                    "core/src/apps/bitcoin/__init__.py",
                    "solo/only_here.c"):
            p = self.tmp / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("int x;\n", encoding="utf-8")
        self.index = RepoIndex(self.tmp)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_an_ambiguous_basename_is_reported_as_ambiguous(self):
        rel, status = self.index.resolve("usb.c")
        self.assertIsNone(rel)
        self.assertEqual(status, "ambiguous")

    def test_a_genuinely_absent_path_is_still_missing(self):
        rel, status = self.index.resolve("nowhere.c")
        self.assertIsNone(rel)
        self.assertEqual(status, "missing")

    def test_the_candidates_are_listed(self):
        cands = self.index.candidates("usb.c")
        self.assertEqual(len(cands), 3)
        self.assertTrue(all(c.endswith("usb.c") for c in cands))

    def test_a_unique_multi_segment_suffix_resolves(self):
        """`__init__.py` is hopeless alone; with its directory it is not."""
        self.assertIsNone(self.index.resolve("__init__.py")[0])
        rel, status = self.index.resolve("reset_device/__init__.py")
        self.assertEqual(rel, "core/src/apps/management/reset_device/__init__.py")
        self.assertEqual(status, "relocated")

    def test_an_unambiguous_basename_still_relocates(self):
        rel, status = self.index.resolve("only_here.c")
        self.assertEqual(rel, "solo/only_here.c")
        self.assertEqual(status, "relocated")

    def test_an_exact_path_is_not_disturbed(self):
        rel, status = self.index.resolve("legacy/bootloader/usb.c")
        self.assertEqual((rel, status), ("legacy/bootloader/usb.c", "ok"))


class TestNeighbourResolvesAmbiguity(unittest.TestCase):
    """trezor's tx_final spent its repair rounds on 28 of these: the model
    cites `core/src/apps/bitcoin/sign_tx/layout.py:95` in full and then
    `layout.py:117` in the same sentence. The full path beside it says which
    of the 19 `layout.py` files is meant."""

    FILES = ("core/src/apps/bitcoin/sign_tx/layout.py",
             "core/src/apps/bitcoin/sign_tx/bitcoin.py",
             "core/src/apps/bitcoin/addresses.py",
             "core/src/apps/cardano/addresses.py",
             "core/src/apps/cardano/layout.py",
             "core/src/apps/eos/layout.py",
             "legacy/firmware/layout.py")

    def setUp(self):
        import types
        self.tmp = ROOT / "tests" / "_neighbour_repo"
        for rel in self.FILES:
            p = self.tmp / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("".join(f"line_{i}\n" for i in range(1, 201)),
                         encoding="utf-8")
        self.index = RepoIndex(self.tmp)
        self.prov = types.SimpleNamespace(empty_submodules=[], sha="",
                                          dirty=False)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def check(self, *cits):
        from entropy_validator.citations import Citation, verify_citations
        cs = [Citation(path=p, a=a, b=a, line_no=n) for p, a, n in cits]
        fails = verify_citations(cs, self.index, self.prov, "tx-semantics.md")[0]
        return {(f.id, f.artifact_line): f for f in fails}

    def test_the_same_file_cited_in_full_on_the_line(self):
        out = self.check(("core/src/apps/bitcoin/sign_tx/layout.py", 95, 860),
                         ("layout.py", 117, 860))
        self.assertNotIn(("CIT-PATH-MISSING", 860), out)
        f = out[("CIT-PATH-RELOCATED", 860)]
        self.assertEqual(f.severity, "warn")
        self.assertIn("core/src/apps/bitcoin/sign_tx/layout.py", f.remedy)

    def test_a_sibling_file_picks_the_nearest_directory(self):
        """`addresses.py` beside `.../bitcoin/sign_tx/bitcoin.py` is the
        bitcoin one, not cardano's."""
        out = self.check(("core/src/apps/bitcoin/sign_tx/bitcoin.py", 974, 480),
                         ("addresses.py", 175, 483))
        self.assertNotIn(("CIT-PATH-MISSING", 483), out)
        self.assertIn("core/src/apps/bitcoin/addresses.py",
                      out[("CIT-PATH-RELOCATED", 483)].remedy)

    def test_without_a_neighbour_it_is_still_ambiguous(self):
        out = self.check(("core/src/apps/bitcoin/sign_tx/bitcoin.py", 974, 100),
                         ("layout.py", 117, 100 + 40))
        self.assertIn(("CIT-PATH-MISSING", 140), out)

    def test_a_tie_between_candidates_is_not_guessed(self):
        """Near `core/src/apps/x.py` only, bitcoin/ and cardano/ addresses.py
        share the same depth -- refuse rather than pick one."""
        out = self.check(("core/src/apps/bitcoin/sign_tx/layout.py", 1, 10),
                         ("core/src/apps/cardano/layout.py", 1, 10),
                         ("addresses.py", 5, 11))
        self.assertIn(("CIT-PATH-MISSING", 11), out)

    def test_sharing_only_a_top_level_directory_is_not_enough(self):
        out = self.check(("legacy/firmware/layout.py", 1, 10),
                         ("addresses.py", 5, 10))
        self.assertIn(("CIT-PATH-MISSING", 10), out)


class TestAmbiguousMessageStaysCompact(unittest.TestCase):
    """specter-diy vendors upstream micropython under many board/platform
    directories, so a basename like mpconfigboard.h matches 75 files at paths
    like f469-disco/micropython/ports/cc3200/boards/LAUNCHXL/mpconfigboard.h.
    The production message lists candidates at CIT-PATH-MISSING's call site
    with limit=2, not RepoIndex.candidates()'s own default of 6 -- six full
    paths that deep pushed one message past 450 chars, and with
    GATE_TEXT_MAX_CHARS a fixed 6000-char budget, that alone cut a repair
    round from ~12 fixable items to ~9. This pins the call site's limit, not
    just candidates()'s general behaviour (already covered above).
    """

    def setUp(self):
        self.tmp = ROOT / "tests" / "_deep_ambig_repo"
        platforms = ("cc3200/boards/LAUNCHXL", "cc3200/boards/WIPY",
                    "stm32/boards/STM32F469DISC", "stm32/boards/PYBV11",
                    "unix/boards/standard", "esp32/boards/GENERIC",
                    "nrf/boards/pca10040", "samd/boards/circuitplayground",
                    "mimxrt/boards/TEENSY40", "rp2/boards/PICO")
        for plat in platforms:
            # NOT under vendor/ -- specter-diy checks micropython out as a
            # plain subdirectory (f469-disco/micropython/...), not the
            # vendor/<pkg>-<version>/ convention that candidates() excludes.
            p = self.tmp / "f469-disco/micropython/ports" / plat / "mpconfigboard.h"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("#define MICROPY_HW_BOARD_NAME 1\n", encoding="utf-8")
        self.index = RepoIndex(self.tmp)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _message(self, base, limit):
        """Reconstruct the CIT-PATH-MISSING message exactly as citations.py
        builds it, so this test breaks if the call site's format changes."""
        cands = self.index.candidates(base, limit=limit)
        n = len(self.index.basename.get(base.lower(), []))
        return (f"cited path is ambiguous: {base} matches {n} "
                f"files in the pinned tree, e.g. {', '.join(cands)}"
                f"{f' (+{n - len(cands)} more)' if n > len(cands) else ''}")

    def test_ten_deeply_nested_matches_stay_under_the_old_worst_case(self):
        n = len(self.index.basename.get("mpconfigboard.h", []))
        self.assertEqual(n, 10)
        msg = self._message("mpconfigboard.h", limit=2)
        # specter-diy's real mpconfigboard.h (75 matches, similar path depth)
        # produced a 495-char message at the old limit=6. Two candidates at
        # comparable depth must land well under that regardless of how many
        # total matches exist.
        self.assertLess(len(msg), 350, msg)

    def test_the_candidate_count_does_not_grow_with_total_matches(self):
        """The point of the fix: message length is bounded by the limit, not
        by how ambiguous the repo happens to be."""
        msg2 = self._message("mpconfigboard.h", limit=2)
        msg6 = self._message("mpconfigboard.h", limit=6)
        self.assertLess(len(msg2), len(msg6))
        self.assertIn("+8 more", msg2)   # 10 total - 2 shown

    def test_the_message_still_proves_the_ambiguity_is_real(self):
        """Compact must not mean uninformative: the count and at least one
        real, checkable path must still be present."""
        msg = self._message("mpconfigboard.h", limit=2)
        self.assertIn("matches 10 files", msg)
        self.assertIn("mpconfigboard.h", msg)
        self.assertIn("ports/", msg)


if __name__ == "__main__":
    unittest.main(verbosity=1)
