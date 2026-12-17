#!/usr/bin/env python3
"""read_file must hand back the citation, not just the lines.

From the ten-repo batch: citation errors were 0 on the three targets the
catalogue had seen and 31 of 56 on the six it had not.

    Jade      20 CIT-PATH-MISSING, every one "ambiguous" not absent:
              13x bare `psbt.c`, 5x bare `sign_tx.c`, 2 invented paths
              (`.../src/main/utils/psbt.c`; the real file is `.../src/psbt.c`
              and `src/main/utils/` is a Java convention the model supplied).
              One invented path was inside a fence caption.
    keepkey    6 CIT-BLOCK-MISMATCH on full, correct paths.

quote_file's own output was flawless. Everything hand-written was not -- and
read_file gave the model nothing to copy, returning

    60 | def declared_paths(repo: Path) -> list[str]:

so writing a citation meant reconstructing `harness/submodules.py:60-63` from
memory, the exact operation rule 1a forbids.

The guarantee here: the reference read_file prints names the path it actually
resolved and the range it actually returned, so copying it cannot be wrong.
"""

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402


def toolbox(repo=ROOT):
    tb = A.ToolBox.__new__(A.ToolBox)
    tb.repo = Path(repo).resolve()
    tb.skill_root = None
    tb.vendor = None
    tb.cfg = {"read_max_lines": 400}
    return tb


HEAD = re.compile(r"^\[([^\]]+)\]")


class TestTheReferenceIsPrinted(unittest.TestCase):
    def setUp(self):
        self.tb = toolbox()

    def _ref(self, *args):
        first = self.tb._t_read_file(*args).splitlines()[0]
        m = HEAD.match(first)
        self.assertIsNotNone(m, first)
        return m.group(1)

    def test_a_range_is_reported_as_a_range(self):
        self.assertEqual(self._ref("harness/submodules.py", 60, 63),
                         "harness/submodules.py:60-63")

    def test_one_line_has_no_range_suffix(self):
        self.assertEqual(self._ref("harness/submodules.py", 60, 60),
                         "harness/submodules.py:60")

    def test_the_path_is_full_not_a_basename(self):
        """The defect was bare basenames; the header must never be one."""
        self.assertIn("/", self._ref("harness/submodules.py", 1, 2))

    def test_the_lines_are_still_returned_unchanged(self):
        out = self.tb._t_read_file("harness/submodules.py", 64, 64)
        self.assertIn("64 | def declared_paths", out)


class TestTheReferenceMatchesWhatWasActuallyRead(unittest.TestCase):
    """A header that over-claims is worse than none: it would be copied."""

    def setUp(self):
        self.tb = toolbox()

    def test_a_range_past_the_end_reports_the_real_last_line(self):
        total = len((ROOT / "harness" / "submodules.py").read_text(
            encoding="utf-8").splitlines())
        first = self.tb._t_read_file("harness/submodules.py", total - 2,
                                     total + 500).splitlines()[0]
        self.assertIn(f":{total - 2}-{total}]", first)

    def test_the_reported_range_is_exactly_the_lines_shown(self):
        out = self.tb._t_read_file("harness/submodules.py", 10, 14)
        ref = HEAD.match(out).group(1)
        a, b = (int(x) for x in ref.rsplit(":", 1)[1].split("-"))
        shown = [l for l in out.splitlines()[1:] if re.match(r"^\d+ \| ", l)]
        self.assertEqual(len(shown), b - a + 1)
        self.assertTrue(shown[0].startswith(f"{a} | "))
        self.assertTrue(shown[-1].startswith(f"{b} | "))

    def test_an_empty_selection_still_says_so(self):
        out = self.tb._t_read_file("harness/submodules.py", 99999, 99999)
        self.assertIn("no lines", out)


class TestItPointsAtQuoteFile(unittest.TestCase):
    """Reading is not quoting — the 6 keepkey mismatches were on correct
    paths, so naming the path is not enough on its own."""

    def test_the_header_names_the_tool(self):
        out = toolbox()._t_read_file("harness/submodules.py", 1, 2)
        self.assertIn("quote_file", out.splitlines()[0])
        self.assertIn("do not retype", out.splitlines()[0])


class TestTheRepairRemediesNameTheTool(unittest.TestCase):
    """The repair prompt is where the model is most receptive, and neither
    citation remedy mentioned quote_file."""

    SRC = (ROOT / "harness" / "entropy_validator"
           / "citations.py").read_text(encoding="utf-8")

    def test_block_mismatch_tells_it_to_call_quote_file(self):
        i = self.SRC.index('"CIT-BLOCK-MISMATCH"')
        self.assertIn("quote_file", self.SRC[i:i + 1200])

    def test_path_missing_tells_it_to_copy_not_retype(self):
        i = self.SRC.index('"CIT-PATH-MISSING"')
        self.assertIn("copy the full path out of grep or read_file",
                      self.SRC[i:i + 4000])

    def test_it_no_longer_says_to_repeat_the_path(self):
        """The old wording said "repeat enough of that path" and a run
        concatenated the path onto itself three times over."""
        i = self.SRC.index('"CIT-PATH-MISSING"')
        self.assertNotIn("repeat enough of that path",
                         self.SRC[i:i + 4000])


if __name__ == "__main__":
    unittest.main(verbosity=1)
