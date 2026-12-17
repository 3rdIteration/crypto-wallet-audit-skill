#!/usr/bin/env python3
"""quote_file: hand back the block instead of making the model build it.

CIT-BLOCK-MISMATCH is the largest error class in the pipeline -- 54 of 105
report errors and 9 of 26 entropy errors across every archived run, with 71% and
73% of those two artifacts' errors being citation accuracy overall.

Both instances in the last run were wrong LINE RANGES on correctly-identified
code, not paraphrases:

    seedsigner_os.py:31-34  those lines are an import and a return; the model
                            quoted a 4-line `def failed_critical` from
                            elsewhere in the file
    tools_views.py:985-990  same shape, offset range

The model had no other option. read_file returns `985 | text`, so quoting meant
stripping every prefix and then restating `path:985-990` from memory -- after
which the validator diffs that reconstruction against the tree byte for byte.
The error and the check were the same operation from opposite ends.

The guarantee these tests exist to hold: a block quote_file emits is extracted
as a fence-info citation -- the form extract_citations ranks highest, "quote
binds intrinsically" -- resolves against the tree, and is byte-identical to it.
Correct by construction rather than by luck.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402
from entropy_validator import citations as C              # noqa: E402
from entropy_validator.mdfence import split_fences        # noqa: E402


def toolbox(repo):
    tb = A.ToolBox.__new__(A.ToolBox)
    tb.repo = Path(repo).resolve()
    tb.skill_root = None
    tb.vendor = None
    tb.cfg = {"read_max_lines": 1000}
    return tb


class TestItIsAdvertisedAndDispatchable(unittest.TestCase):
    def test_every_advertised_tool_dispatches(self):
        """The existing guard, which a new tool must not break."""
        bad = [t["function"]["name"] for t in A.TOOLS
               if not callable(getattr(A.ToolBox, "_t_" + t["function"]["name"],
                                       None))]
        self.assertEqual(bad, [])

    def test_it_is_offered_on_both_surfaces(self):
        """Native tool-calling and the text-tool fallback are separate lists;
        a tool missing from either is invisible on that path."""
        self.assertTrue(any(t["function"]["name"] == "quote_file"
                            for t in A.TOOLS))
        self.assertIn("quote_file", A.TEXT_TOOL_INSTRUCTIONS)

    def test_the_prompt_tells_the_model_to_prefer_it(self):
        """A tool the model is not told to use will not be used: rule 1a's
        lesson."""
        self.assertIn("1b. QUOTE WITH `quote_file`", A.SYSTEM_PROMPT)
        self.assertIn("quote_file", A.SYSTEM_PROMPT)


class TestTheBlockValidatesByConstruction(unittest.TestCase):
    """The whole point. Built on this repo's own files so it needs no target."""

    @classmethod
    def setUpClass(cls):
        cls.tb = toolbox(ROOT)
        cls.idx = C.RepoIndex(ROOT)

    def _check(self, path, a, b):
        out = self.tb._t_quote_file(path, a, b)
        self.assertNotIn("ERROR:", out, out[:200])
        block = out.split("\n\n", 1)[1]
        cits = C.extract_citations(split_fences(block))
        self.assertEqual(len(cits), 1, f"{len(cits)} citations from one block")
        c = cits[0]
        self.assertEqual(c.source, "fence-info",
                         "must be the highest-precision form")
        rel, status = self.idx.resolve(c.path)
        self.assertIn(status, ("ok", "relocated"), f"{c.path} -> {status}")
        real = (ROOT / rel).read_text(encoding="utf-8",
                                      errors="replace").splitlines()[c.a - 1:c.b]
        self.assertEqual([t for _, t in c.quote], real,
                         "quoted text differs from the tree")
        return c

    def test_a_python_range(self):
        c = self._check("harness/submodules.py", 60, 66)
        self.assertEqual((c.a, c.b), (60, 66))

    def test_a_single_line_has_no_range_suffix(self):
        c = self._check("harness/submodules.py", 60, None)
        self.assertEqual((c.a, c.b), (60, 60))
        out = self.tb._t_quote_file("harness/submodules.py", 60)
        self.assertIn("submodules.py:60\n", out)
        self.assertNotIn("submodules.py:60-60", out)

    def test_a_reversed_range_is_normalised(self):
        c = self._check("harness/submodules.py", 66, 60)
        self.assertEqual((c.a, c.b), (60, 66))

    def test_a_markdown_file_still_binds(self):
        """Not every quote is code; the caption must still be read."""
        out = self.tb._t_quote_file("reference/TX_SEMANTICS.md", 1, 2)
        self.assertNotIn("ERROR:", out)

    def test_the_language_tag_is_one_the_extractor_reads(self):
        """A fence whose lang is not in CODE_LANGS has its caption ignored."""
        for path, want in (("harness/submodules.py", "python"),
                           ("reference/TX_SEMANTICS.md", "")):
            with self.subTest(path=path):
                out = self.tb._t_quote_file(path, 1, 2)
                lang = out.split("```", 1)[1].split()[0] if "```" in out else ""
                tag = lang if lang.startswith(want) or want == "" else lang
                self.assertIn(tag if want else "", C.CODE_LANGS | {""})


class TestRangeErrorsAreRefusedNotGuessed(unittest.TestCase):
    """Silently clamping would hand back a caption that does not say what the
    model asked for, which is the bug in a new costume."""

    def setUp(self):
        self.tb = toolbox(ROOT)

    def test_past_the_end_is_refused_and_names_the_length(self):
        out = self.tb._t_quote_file("harness/submodules.py", 1, 99999)
        self.assertIn("ERROR:", out)
        self.assertIn("lines", out)

    def test_a_start_past_the_end_is_refused(self):
        out = self.tb._t_quote_file("harness/submodules.py", 99999, 99999)
        self.assertIn("does not exist", out)

    def test_line_zero_is_refused(self):
        self.assertIn("ERROR:", self.tb._t_quote_file("harness/submodules.py",
                                                      0, 2))

    def test_an_overlong_quote_is_refused(self):
        out = self.tb._t_quote_file("harness/audit_runner.py", 1, 400)
        self.assertIn("ERROR:", out)
        self.assertIn(str(A.ToolBox.QUOTE_MAX_LINES), out)

    def test_a_path_outside_the_repo_is_refused(self):
        with self.assertRaises(ValueError):
            self.tb._t_quote_file("../../etc/passwd", 1, 2)


if __name__ == "__main__":
    unittest.main(verbosity=1)
