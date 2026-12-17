#!/usr/bin/env python3
"""Two gate failures from the ten-repo 27b batch the model could not repair.

CIT-BUILDGUARD-WEAK took all 8 report-phase repairs on keystone3 AND on x1:

  x1         cited `firmware.cmake:163`, the `USE_SIMULATOR=0` line inside an
             `add_compile_definitions(` call opened on 162. Only the cited line
             was read for a selecting construct, so a correct selection failed.
  keystone3  "Both SE drivers guard TEST_MODE against PRODUCTION_BUILD ... the
             macro is never defined ... the guard is non-functional." A claim
             that a guard is BROKEN is proved by the source, like a missing one,
             but it was asked for the build file that selects the code.

And passport2's phase4_umbrella_U-A never got written: a missing file's gate
text is the same every time, so the no-progress breaker stopped after one
repair with two unused.
"""

import sys
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator import citations as C                  # noqa: E402
from entropy_validator.citations import (Citation, RepoIndex,  # noqa: E402
                                         verify_citations)

PROV = types.SimpleNamespace(empty_submodules=[], sha="", dirty=False)

FIRMWARE_CMAKE = """\
target_compile_definitions(${EXECUTABLE} PRIVATE
    -DUSE_HAL_DRIVER
    -DSTM32L486xx )

add_compile_definitions(
    USE_SIMULATOR=0
    USE_BIP32_CACHE=0
    STM32L4
    ENABLE_HID_WEBUSB_COMM=1)
"""
DRV_C = """\
#include "drv.h"
/* line 2 */
#if defined(DS28S60_TEST_MODE) && !defined(PRODUCTION_BUILD)
static const uint8_t test_key[32] = {0};
#endif
"""


class _Repo:
    def __enter__(self):
        self.td = tempfile.TemporaryDirectory()
        r = Path(self.td.name)
        (r / "cmake").mkdir()
        (r / "cmake" / "firmware.cmake").write_text(FIRMWARE_CMAKE, encoding="utf-8")
        (r / "src").mkdir()
        (r / "src" / "drv_ds28s60.c").write_text(DRV_C, encoding="utf-8")
        self.idx = RepoIndex(r)
        return self

    def __exit__(self, *a):
        self.td.cleanup()

    def guard_failures(self, cits):
        return [f for f in verify_citations(cits, self.idx, PROV, "report.md")[0]
                if f.id == "CIT-BUILDGUARD-WEAK" and f.severity == "error"]


class TestALineInsideAMultiLineCall(unittest.TestCase):
    def test_the_x1_selection_now_passes(self):
        ctx = ("| 2 | Dead-guard verdicts (one per guard) | `USE_SIMULATOR=0` "
               "active in production (`cmake/firmware.cmake:6`). |")
        with _Repo() as r:
            self.assertEqual(r.guard_failures(
                [Citation(path="cmake/firmware.cmake", a=6, b=6, line_no=28,
                          context=ctx)]), [])

    def test_the_opening_line_is_found(self):
        lines = FIRMWARE_CMAKE.splitlines()
        self.assertIn("add_compile_definitions(", C._enclosing_call(lines, 6))
        self.assertEqual(C._enclosing_call(lines, 5), "")   # the opener itself

    def test_a_line_outside_any_call_has_no_opener(self):
        self.assertEqual(C._enclosing_call(["set(A 1)", "set(B 2)"], 2), "")

    def test_an_exclusion_claim_still_needs_a_hard_guard(self):
        """Selection evidence never stands in for refusal."""
        ctx = ("The simulator PRNG fallback must not link into the production build: "
               "`USE_SIMULATOR=0` at `cmake/firmware.cmake:6`.")
        with _Repo() as r:
            self.assertTrue(r.guard_failures(
                [Citation(path="cmake/firmware.cmake", a=6, b=6, line_no=3,
                          context=ctx)]))


class TestABrokenGuardIsAnAbsenceClaim(unittest.TestCase):
    KEYSTONE = ("**Trace / execution path:** Both SE drivers "
                "(`src/drv_ds28s60.c:3`) guard TEST_MODE against "
                "`PRODUCTION_BUILD`. However the macro is **never defined** "
                "anywhere in the repo, so the intended guard is non-functional.")

    def test_the_keystone3_finding_now_passes(self):
        with _Repo() as r:
            self.assertEqual(r.guard_failures(
                [Citation(path="src/drv_ds28s60.c", a=3, b=3, line_no=803,
                          context=self.KEYSTONE)]), [])

    def test_the_phrases(self):
        for t in ("the macro is never defined", "PRODUCTION_BUILD is always undefined",
                  "the guard is non-functional", "a nonfunctional guard",
                  "the check is ineffective", "the #if has no effect",
                  "a dead guard", "the guard is dead", "never set by any build"):
            with self.subTest(t=t):
                self.assertTrue(C.ABSENT_GUARD_RE.search(t), t)

    def test_an_ordinary_guard_claim_is_not_one(self):
        for t in ("blocked by build.rs gate at build.rs:198",
                  "the fallback must not link into production",
                  "selected by CMakeLists.txt:241"):
            with self.subTest(t=t):
                self.assertFalse(C.ABSENT_GUARD_RE.search(t), t)


class TestTheRemedyNamesTheWayOut(unittest.TestCase):
    def test_both_error_remedies_offer_the_selection_wording(self):
        src = (ROOT / "harness" / "entropy_validator" / "citations.py").read_text(
            encoding="utf-8")
        self.assertEqual(src.count("SELECTS this path"), 2)
        self.assertEqual(src.count("is a finding: say so"), 2)


class TestTheBreakerSparesAMissingFile(unittest.TestCase):
    SRC = (ROOT / "harness" / "audit_runner.py").read_text(encoding="utf-8")

    def test_the_breaker_condition_exempts_it(self):
        self.assertIn("if not ok and sig == prev_why and not artifact_missing:",
                      self.SRC)

    def test_the_umbrella_gate_text_is_what_it_matches(self):
        """The exemption keys on the gate's own words; keep them in step."""
        import re
        self.assertIn("must exist with real content", self.SRC)
        self.assertTrue(re.search(r"must exist|is missing",
                                  "audit-notes/umbrella-U-A.md must exist with real content"))
        self.assertTrue(re.search(r"must exist|is missing",
                                  "report.md is missing: Coverage"))

    def test_the_repair_says_write_first(self):
        i = self.SRC.index("elif artifact_missing:")
        block = self.SRC[i:i + 700]
        self.assertIn("NEXT tool call must be", block)
        self.assertIn("write_note", block)
        self.assertIn("do not read, grep or verify", block)


if __name__ == "__main__":
    unittest.main(verbosity=1)
