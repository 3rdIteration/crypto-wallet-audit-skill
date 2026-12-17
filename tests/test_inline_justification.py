#!/usr/bin/env python3
"""A self-describing cell answers the key it decorates AND its justification.

trezor-firmware's ent_assemble spent 174 requests and 29.7M tokens, then failed
its gate, over one site block that wrote

    - ordering_binding: n/a-commutative - XOR is commutative so input order does
      not change output and no domain separation is needed ...

Two blocking errors came out of that: MIX-SITE-KEYS said ordering_justification
was missing, and ORD-COMMUTATIVE-MISUSE said n/a-commutative was unjustified --
against 33 words of justification sitting in the cell. The combiner cell was
decorated the same way ("XOR - in-place block-wise XOR of ..."), so `comb`
compared exactly to "XOR" matched nothing either.

Same family as the comparisons swept in 34f71c6 and 2b8123a.
"""

import unittest
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator import mixing                              # noqa: E402
from entropy_validator.taxonomy import (COMBINERS, vocab_rest,    # noqa: E402
                                        vocab_token)

DECORATED_ORDERING = ("n/a-commutative - XOR is commutative so input order does "
                      "not change output and no domain separation is needed")
DECORATED_COMBINER = ("XOR — in-place block-wise XOR of SE output with the "
                      "MCU TRNG buffer, processed in 32-byte blocks")


class Blk:
    """Minimal stand-in for a parsed site block."""

    def __init__(self, **kv):
        self.kv = kv


class TestVocabRest(unittest.TestCase):
    def test_it_returns_what_vocab_token_discards(self):
        self.assertEqual(vocab_token(DECORATED_ORDERING), "n/a-commutative")
        rest = vocab_rest(DECORATED_ORDERING)
        self.assertTrue(rest.startswith("XOR is commutative"))
        self.assertGreaterEqual(mixing._words(rest), 5)

    def test_an_undecorated_cell_has_no_remainder(self):
        for cell in ("n/a-commutative", "`length-prefixed`", "  none  "):
            with self.subTest(cell=cell):
                self.assertEqual(vocab_rest(cell), "")

    def test_a_parenthetical_is_a_remainder_too(self):
        self.assertEqual(vocab_rest("V-DERIVED (COMPUTED ON-DEVICE)"),
                         "COMPUTED ON-DEVICE")

    def test_it_is_safe_on_empty_input(self):
        self.assertEqual(vocab_rest(""), "")
        self.assertEqual(vocab_rest(None), "")


class TestInlineJustification(unittest.TestCase):
    def test_the_pair_is_explicit_not_derived_from_the_name(self):
        """ordering_justification justifies ordering_BINDING; stripping the
        suffix yields "ordering", which is not a key in any site block."""
        self.assertEqual(mixing.JUSTIFIES["ordering_justification"],
                         "ordering_binding")

    def test_an_inline_justification_satisfies_the_missing_key(self):
        blk = Blk(ordering_binding=DECORATED_ORDERING)
        self.assertTrue(mixing._justified_inline("ordering_justification", blk))

    def test_a_bare_token_does_not_satisfy_it(self):
        blk = Blk(ordering_binding="n/a-commutative")
        self.assertFalse(mixing._justified_inline("ordering_justification", blk))

    def test_too_short_an_explanation_does_not_satisfy_it(self):
        blk = Blk(ordering_binding="n/a-commutative - XOR commutes")
        self.assertFalse(mixing._justified_inline("ordering_justification", blk))

    def test_an_unrelated_missing_key_is_never_excused(self):
        blk = Blk(ordering_binding=DECORATED_ORDERING)
        for key in ("independence", "commitment", "width_out"):
            with self.subTest(key=key):
                self.assertFalse(mixing._justified_inline(key, blk))


class TestCombinerIsReadAsVocabulary(unittest.TestCase):
    def test_a_decorated_combiner_resolves_to_its_token(self):
        self.assertEqual(
            vocab_token(DECORATED_COMBINER, upper=True, vocab=COMBINERS), "XOR")

    def test_the_exact_comparison_that_used_to_run_would_have_failed(self):
        """Guards the regression, not the fix: this is what the code did."""
        self.assertNotEqual(DECORATED_COMBINER.strip("`").strip().upper(), "XOR")

    def test_a_decorated_replace_is_still_caught_as_mislabelled(self):
        """The dangerous direction: an exact compare MISSES a REPLACE site.

        MIX-REPLACE-MISLABELLED exists to stop a REPLACE hop being presented as
        mixing. Compared exactly, "REPLACE - the SE output overwrites the MCU
        buffer" is not "REPLACE", so the site passed silently.
        """
        decorated = "REPLACE — the SE output overwrites the MCU TRNG buffer"
        self.assertNotEqual(decorated.strip().upper(), "REPLACE")
        self.assertEqual(
            vocab_token(decorated, upper=True, vocab=COMBINERS), "REPLACE")


class TestInputCount(unittest.TestCase):
    """Both spellings of the key must be read."""

    def test_the_skeleton_spelling(self):
        self.assertEqual(mixing._input_count(Blk(input_ids="S-01, S-03")), 2)

    def test_the_spelling_real_reports_use(self):
        blk = Blk(inputs="S-03 (CPU serial), S-04 (time.time()), "
                         "S-01 (preview frames), S-02 (final image)")
        self.assertEqual(mixing._input_count(blk), 4)

    def test_a_single_source_site(self):
        blk = Blk(inputs="S-05 only (dice roll string of 50 or 99 characters)")
        self.assertEqual(mixing._input_count(blk), 1)

    def test_repeated_ids_count_once(self):
        self.assertEqual(mixing._input_count(Blk(inputs="S-01, S-01, S-01")), 1)

    def test_a_block_with_neither_key(self):
        self.assertEqual(mixing._input_count(Blk(combiner="XOR")), 0)


class TestNoControlCharactersInSource(unittest.TestCase):
    r"""A regex escape must survive being written to disk.

    `r"\bS-\d+\b"` reached the repository as a literal 0x08 BACKSPACE either
    side of the token, because a shell heredoc collapsed the escape. The regex
    then matched nothing, `single_input` was True for every site, and
    MIX-INDEP-EMPTY was silently disabled everywhere -- including on a genuine
    four-source site. ABSENCE_CLAIM_RE was damaged the same way, which is why
    absence claims were never exempted from the symbol-proximity checks: 14 of
    trezor-firmware's 23 entropy warnings were that, and nothing failed.

    Nothing here legitimately contains these bytes, so scanning for them is a
    cheap invariant that catches the whole class rather than the two instances.
    """

    FORBIDDEN = {0x07: "\\a", 0x08: "\\b", 0x0b: "\\v",
                 0x0c: "\\f", 0x1b: "\\e"}

    def test_no_source_file_contains_a_stray_control_character(self):
        offenders = []
        for path in sorted(ROOT.rglob("*.py")):
            if ".git" in path.parts:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for line_no, line in enumerate(text.splitlines(), 1):
                for code, esc in self.FORBIDDEN.items():
                    if chr(code) in line:
                        offenders.append(
                            "%s:%d has a literal 0x%02x where %s was meant"
                            % (path.relative_to(ROOT), line_no, code, esc))
        self.assertEqual(offenders, [], "\n" + "\n".join(offenders))

    def test_the_scan_would_actually_catch_one(self):
        """Guard against the scan passing because it inspects nothing."""
        planted = 'single_input = re.findall(r"%sS-%sd+%s", cell)' % (
            chr(8), chr(92), chr(8))
        hits = [c for c in self.FORBIDDEN if chr(c) in planted]
        self.assertEqual(hits, [0x08])


if __name__ == "__main__":
    unittest.main(verbosity=1)
