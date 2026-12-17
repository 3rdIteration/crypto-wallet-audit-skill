#!/usr/bin/env python3
"""Three citation shapes real reports use that the extractor/comparator did
not recognise, found reviewing a specter-diy and a trezor-firmware run.

1. A bare `path:line` as a fence's own first content line, with no comment
   marker and no fence-info tag:

       ```c
       f469-disco/micropython/ports/stm32/rng.c:54
       return RNG->DR;
       ```

   Neither existing caption form recognised this (ANNOTATION_LINE_RE needs a
   `//|#|--|;` prefix; it isn't a fence-info tag), so the fence fell through
   to the walk-back, which found the nearest PRIOR citation within 6
   non-blank lines instead -- an unrelated table row four lines above. The
   block was compared against that row's file and failed: the quote was
   right for the caption the model wrote, just not for what the walk-back
   guessed.

2. A trailing explanatory comment appended to an otherwise-verbatim line:
   `return RNG->DR; // <- hardware TRNG output register` where the source
   reads only `return RNG->DR;`. Same shape as the existing leading-comment
   tolerance, at the other end of the line.

3. ACC-HEALTHTEST-BASIS matched "health test" inside "no health tests
   present" -- an ABSENCE claim, the opposite of the positive misuse the
   rule exists to catch ("passing a repetition health test proves N bits").
"""

import unittest
import sys
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator import citations as C                     # noqa: E402
from entropy_validator import widths as W                        # noqa: E402
from entropy_validator.mdfence import split_fences                # noqa: E402
from entropy_validator.records import Provenance                  # noqa: E402

PROV = Provenance(sha="e" * 40, date="2026-08-26", origin="", dirty=False)


class TestBareFenceCaption(unittest.TestCase):
    """The bare path:line as a fence's own first line must be recognised as
    the caption, and must never fall through to the walk-back at all."""

    def setUp(self):
        self.tmp = ROOT / "tests" / "_bare_caption_repo"
        rng = self.tmp / "f469-disco/micropython/ports/stm32/rng.c"
        rng.parent.mkdir(parents=True, exist_ok=True)
        # line 54 is the target; padded so the real file has that shape
        rng.write_text("\n".join(f"line{i}" for i in range(1, 54))
                       + "\nreturn RNG->DR;\n", encoding="utf-8")
        decorators = self.tmp / "src/gui/decorators.py"
        decorators.parent.mkdir(parents=True, exist_ok=True)
        decorators.write_text("\n".join(f"line{i}" for i in range(1, 18))
                              + "\nunrelated_content_here\n", encoding="utf-8")
        self.index = C.RepoIndex(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _report(self, body):
        return (
            "| S-06 | T | touch | src/gui/decorators.py:17 | ... |\n\n"
            "## Layer M\n"
            "The driver reads it at:\n"
            "```c\n" + body + "\n```\n")

    def test_a_bare_caption_binds_to_its_own_path_not_a_nearby_row(self):
        text = self._report(
            "f469-disco/micropython/ports/stm32/rng.c:54\n"
            "return RNG->DR;")
        cits = C.extract_citations(split_fences(text))
        rng_cits = [c for c in cits if c.path.endswith("rng.c") and c.quote]
        self.assertEqual(len(rng_cits), 1, [c.path for c in cits if c.quote])
        self.assertEqual((rng_cits[0].a, rng_cits[0].b), (54, 54))

    def test_it_verifies_clean_against_the_real_source(self):
        text = self._report(
            "f469-disco/micropython/ports/stm32/rng.c:54\n"
            "return RNG->DR;")
        cits = C.extract_citations(split_fences(text))
        failures, _ = C.verify_citations(cits, self.index, PROV, "entropy.md")
        errors = [f for f in failures if f.severity == "error"]
        self.assertEqual(errors, [], [f.message for f in errors])

    def test_without_the_fix_this_shape_would_bind_to_the_wrong_row(self):
        """Documents the regression: a fence with no recognisable caption at
        all still falls back to the walk-back's nearest-citation guess."""
        text = self._report("return RNG->DR;")   # no caption line at all
        cits = C.extract_citations(split_fences(text))
        bound = [c for c in cits if c.quote]
        self.assertEqual(len(bound), 1)
        # falls back to decorators.py:17 from the table row above -- exactly
        # the mis-binding the bare-caption fix exists to pre-empt when a
        # caption IS present.
        self.assertTrue(bound[0].path.endswith("decorators.py"))


class TestTrailingCommentTolerance(unittest.TestCase):
    def setUp(self):
        self.tmp = ROOT / "tests" / "_trailing_comment_repo"
        f = self.tmp / "crypto/options.h"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("#ifndef USE_BIP39_CACHE\n#define USE_BIP39_CACHE 1\n"
                     "#define BIP39_CACHE_SIZE 4\n#endif\n", encoding="utf-8")
        self.index = C.RepoIndex(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_an_appended_explanation_does_not_fail_the_quote(self):
        text = ("```c crypto/options.h:2\n"
               "#define USE_BIP39_CACHE 1           // <- enabled by default\n"
               "```\n")
        cits = C.extract_citations(split_fences(text))
        failures, _ = C.verify_citations(cits, self.index, PROV, "report.md")
        errors = [f for f in failures if f.severity == "error"]
        self.assertEqual(errors, [], [f.message for f in errors])

    def test_a_genuinely_different_line_still_fails(self):
        """The retry must not paper over real content mismatches."""
        text = ("```c crypto/options.h:2\n"
               "#define USE_BIP39_CACHE 0           // wrong value entirely\n"
               "```\n")
        cits = C.extract_citations(split_fences(text))
        failures, _ = C.verify_citations(cits, self.index, PROV, "report.md")
        self.assertTrue(any(f.id == "CIT-BLOCK-MISMATCH" for f in failures))

    def test_a_dropped_line_still_fails(self):
        """Omitting real content is not the same defect as decorating it,
        and must not be silently accepted by the same retry."""
        text = ("```c crypto/options.h:1-3\n"
               "#ifndef USE_BIP39_CACHE\n"
               "#define BIP39_CACHE_SIZE 4\n"  # missing line 2 entirely
               "```\n")
        cits = C.extract_citations(split_fences(text))
        failures, _ = C.verify_citations(cits, self.index, PROV, "report.md")
        self.assertTrue(any(f.id == "CIT-BLOCK-MISMATCH" for f in failures))


class TestDropTrailingComments(unittest.TestCase):
    """Unit-level: the helper itself, including its refusal to fire on
    Python floor-division, which has no space before the marker in the
    wild but must not be mistaken for a comment regardless."""

    def test_strips_a_trailing_comment(self):
        out = C._drop_trailing_comments(["x = 1;  // note"])
        self.assertEqual(out, ["x = 1;"])

    def test_returns_none_when_nothing_changes(self):
        self.assertIsNone(C._drop_trailing_comments(["x = 1;"]))

    def test_does_not_hollow_out_a_comment_only_line(self):
        """A line that IS only a comment must be left alone, not emptied --
        an empty line would silently change the block's line structure."""
        out = C._drop_trailing_comments(["  // just a comment"])
        self.assertIsNone(out)


class TestHealthtestNegation(unittest.TestCase):
    """ACC-HEALTHTEST-BASIS penalised an entry for correctly reporting
    UNKNOWN with no health-test coverage to lean on."""

    def test_no_health_tests_present_is_not_a_positive_claim(self):
        self.assertTrue(W._HEALTHTEST_NEGATED_RE.search(
            "no ST min-entropy statement for F469 TRNG; no health tests "
            "present"))

    def test_a_genuine_positive_misuse_still_fires(self):
        """Regression guard: this must not become blanket-permissive. The
        rule exists because passing a health test does not establish a
        minimum entropy floor."""
        self.assertFalse(W._HEALTHTEST_NEGATED_RE.search(
            "confirmed via repetition health test per ST datasheet, "
            "bounds detectable-only"))
        self.assertFalse(W._HEALTHTEST_NEGATED_RE.search(
            "adaptive-proportion health test bounds this to 200 bits "
            "per NIST SP 800-90B"))

    def test_a_negation_far_from_the_phrase_does_not_suppress_it(self):
        """The proximity window is bounded on purpose: a negation many
        clauses earlier in a long cell must not blanket-exempt every later
        mention of a health test in that same cell."""
        far = ("not applicable to the seed generation path. " + ("x" * 60) +
              " confirmed via repetition health test, bounds entropy loss "
              "to detectable-only")
        self.assertFalse(W._HEALTHTEST_NEGATED_RE.search(far))


if __name__ == "__main__":
    unittest.main(verbosity=1)
