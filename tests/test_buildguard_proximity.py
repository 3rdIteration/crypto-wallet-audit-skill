#!/usr/bin/env python3
"""The exclusion guards must read the claim, not the paragraph around it.

ab40639 let a build file prove SELECTION rather than only refusal, and turned
that escape off when the claim itself asserts a hard guard -- say #error, show
the #error. That test ran over the whole grouping context, and a context is
frequently one Critical-10 table cell carrying an entire entropy chain:

  | 1 | Entropy source chain ... | HW sources: STM32H753 TRNG via rng_sample()
  (...); MICROPY_HW_ENABLE_RNG=1 (.../mpconfigboard.h:31) picks HW rng_get over
  yasmarang; ... #error ... must not ...

One #error anywhere in that row, describing a different link in the chain,
switched the escape off for every citation in the row. passport2's re-run cited
mpconfigboard.h:31 -- `#define MICROPY_HW_ENABLE_RNG (1)`, exactly the line
performing the selection it claimed -- and was told it contained no guard
construct: the precise false positive ab40639 existed to remove.

The same shape as a twenty-row table read as a single paragraph, one level
down. The unit being judged was bigger than the claim.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator import citations as C            # noqa: E402


class TestNearWindow(unittest.TestCase):
    def test_it_returns_the_words_around_the_reference(self):
        ctx = ("A" * 500) + " mpconfigboard.h:31 " + ("B" * 500)
        win = C._near(ctx, "mpconfigboard.h:31", window=100)
        self.assertIn("mpconfigboard.h:31", win)
        self.assertLess(len(win), 350)
        self.assertNotIn("A" * 200, win)

    def test_distant_text_is_excluded(self):
        ctx = "#error unsupported MCU " + ("x " * 300) + "mpconfigboard.h:31"
        self.assertIsNone(
            C.GUARD_TOKEN_RE.search(C._near(ctx, "mpconfigboard.h:31")))

    def test_nearby_text_is_kept(self):
        ctx = "the guard at mpconfigboard.h:31 is #error unsupported MCU"
        self.assertIsNotNone(
            C.GUARD_TOKEN_RE.search(C._near(ctx, "mpconfigboard.h:31")))

    def test_an_unlocatable_reference_falls_back_to_everything(self):
        """Conservative by design: if the citation cannot be found in its own
        context, judge the whole thing rather than silently judging nothing."""
        ctx = "#error unsupported MCU " + ("x " * 300)
        self.assertEqual(C._near(ctx, "nowhere.h:12"), ctx)

    def test_the_basename_locates_it_when_the_full_ref_does_not(self):
        ctx = ("prose " * 80) + "see mpconfigboard.h at line 31 " + ("tail " * 80)
        win = C._near(ctx, "ports/stm32/boards/Passport/mpconfigboard.h:31")
        self.assertIn("mpconfigboard.h", win)
        self.assertLess(len(win), len(ctx))


class TestTheRealPassportRow(unittest.TestCase):
    """Both halves, from the artifact that exposed this."""

    #: A selection claim: the #define IS the mechanism, and the `#error`
    #: belongs to a different link of the chain far down the same row.
    SELECTION = (
        "| 1 | Entropy source chain | HW sources: STM32H753 TRNG via "
        "`rng_sample()`; link selection `MICROPY_HW_ENABLE_RNG`=1 at "
        "`ports/stm32/boards/Passport/mpconfigboard.h:31` picks HW `rng_get` "
        "over yasmarang. " + ("Unrelated prose about the chain. " * 12) +
        "The bootloader aborts with `#error` on an unsupported MCU. |")

    #: A genuine exclusion claim, and it stays failing: showing a flag is SET
    #: is not showing it cannot be unset.
    EXCLUSION = (
        "Fallbacks that must not link: yasmarang PRNG "
        "(`ports/stm32/rng.c:74-98`, dead — `MICROPY_HW_ENABLE_RNG`=1 at "
        "`ports/stm32/boards/Passport/mpconfigboard.h:31`)")

    REF = "ports/stm32/boards/Passport/mpconfigboard.h:31"

    def test_a_distant_hard_token_no_longer_vetoes_the_escape(self):
        local = C._near(self.SELECTION, self.REF)
        self.assertIsNone(C.GUARD_TOKEN_RE.search(local))
        self.assertIsNone(C.EXCLUSION_CLAIM_RE.search(local))

    def test_a_real_exclusion_claim_still_vetoes_it(self):
        local = C._near(self.EXCLUSION, self.REF)
        self.assertIsNotNone(C.EXCLUSION_CLAIM_RE.search(local))

    def test_the_define_is_still_recognised_as_a_selection_construct(self):
        self.assertIsNotNone(
            C.BUILD_SELECT_RE.search("#define MICROPY_HW_ENABLE_RNG (1)"))


if __name__ == "__main__":
    unittest.main(verbosity=1)
