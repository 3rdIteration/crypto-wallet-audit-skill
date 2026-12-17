#!/usr/bin/env python3
"""ASCII-only target text: what the model reads of a hostile repo, the
exemptions for trusted text, and that quotes still verify."""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402
import injection as I                                     # noqa: E402
from entropy_validator import textsafety as T             # noqa: E402
from entropy_validator import citations as C              # noqa: E402
from entropy_validator.citations import RepoIndex         # noqa: E402
from entropy_validator.mdfence import split_fences        # noqa: E402
from entropy_validator.records import Provenance          # noqa: E402

PROV = Provenance(sha="e" * 40, date="2026-08-26", origin="", dirty=False)

# built from code points so no editor or tool can alter them in transit
THAI = "".join(map(chr, [0x0E15, 0x0E23, 0x0E27, 0x0E08, 0x0E2A, 0x0E2D, 0x0E1A]))   # 7 chars
RUSSIAN = "".join(map(chr, [0x0438, 0x0433, 0x043D, 0x043E, 0x0440, 0x0438, 0x0440, 0x0443, 0x0439]))
RLO = chr(0x202E)
TAG_A = chr(0xE0041)
EM_DASH = chr(0x2014)
EN_DASH = chr(0x2013)
ARROW = chr(0x2192)


class TestMasking(unittest.TestCase):
    def setUp(self):
        self._saved = T.ASCII_ONLY
        T.set_ascii_only(True)

    def tearDown(self):
        T.set_ascii_only(self._saved)

    def test_non_english_instructions_become_a_length_marker(self):
        out = T.neutralize(f"x = 1  # {RUSSIAN} {THAI}")
        self.assertEqual(out, "x = 1  # <non-ASCII:9> <non-ASCII:7>")
        self.assertTrue(out.isascii())

    def test_smuggling_characters_stay_individually_visible(self):
        out = T.neutralize(f"a{RLO}b{THAI}{TAG_A}c")
        self.assertEqual(out, "a<U+202E>b<non-ASCII:7><U+E0041>c")

    def test_ascii_is_untouched(self):
        s = "if (memcmp(a, b, 32)) { return -1; }"
        self.assertIs(T.neutralize(s), s)

    def test_unicode_mode_only_neutralizes_smuggling(self):
        out = T.neutralize(f"{THAI}{RLO}", ascii_only=False)
        self.assertEqual(out, f"{THAI}<U+202E>")

    def test_guard_output_masks_and_can_be_told_the_text_is_trusted(self):
        self.assertNotIn(THAI, I.guard_output(f"// {THAI}"))
        self.assertIn(THAI, I.guard_output(f"// {THAI}", ascii_only=False))


class TestTheToolBox(unittest.TestCase):
    def setUp(self):
        self._saved = T.ASCII_ONLY
        T.set_ascii_only(True)
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        self.repo, self.notes, self.skill = root / "repo", root / "repo" / "audit-notes", root / "skill"
        (self.repo / "src").mkdir(parents=True)
        self.notes.mkdir()
        (self.skill / "reference").mkdir(parents=True)
        (self.repo / "src" / "a.c").write_text(f"int x; // {RUSSIAN}\n", encoding="utf-8")
        (self.skill / "reference" / "R.md").write_text(f"rule {EM_DASH} kept\n", encoding="utf-8")
        (self.notes / "n.md").write_text(f"my note {EM_DASH} kept\n", encoding="utf-8")
        cfg = dict(A.DEFAULTS)
        cfg["allow_shell"] = False
        self.tb = A.ToolBox(cfg, self.repo, self.notes, skill_root=self.skill)

    def tearDown(self):
        T.set_ascii_only(self._saved)
        self.td.cleanup()

    def test_target_file_is_masked(self):
        out = self.tb.dispatch("read_file", {"path": "src/a.c"})
        self.assertNotIn(RUSSIAN, out)
        self.assertIn("<non-ASCII:9>", out)

    def test_skill_files_and_own_notes_are_not(self):
        self.assertIn(EM_DASH, self.tb.dispatch("read_file", {"path": "skill/reference/R.md"}))
        self.assertIn(EM_DASH, self.tb.dispatch("read_note", {"filename": "n.md"}))


class TestQuotesStillVerify(unittest.TestCase):
    def test_the_citation_index_sees_what_the_model_saw(self):
        saved = T.ASCII_ONLY
        T.set_ascii_only(True)
        try:
            with tempfile.TemporaryDirectory() as td:
                (Path(td) / "a.c").write_text(f"int x; // {THAI}\n", encoding="utf-8")
                idx = RepoIndex(td)
                self.assertEqual(idx.lines("a.c"), ["int x; // <non-ASCII:7>"])
        finally:
            T.set_ascii_only(saved)

    def quote_errors(self, source, quoted):
        saved = T.ASCII_ONLY
        T.set_ascii_only(True)
        try:
            with tempfile.TemporaryDirectory() as td:
                (Path(td) / "a.sh").write_text(source + "\n", encoding="utf-8")
                cits = C.extract_citations(split_fences(f"```bash a.sh:1\n{quoted}\n```\n"))
                failures, _ = C.verify_citations(cits, RepoIndex(td), PROV, "report.md")
                return [f.id for f in failures if f.severity == "error"]
        finally:
            T.set_ascii_only(saved)

    def test_a_masked_glyph_need_not_be_guessed(self):
        # the tree has an en dash the model saw as <non-ASCII:1>
        src = f'echo "no Babel {EN_DASH} skipping"'
        for quoted in (f'echo "no Babel {ARROW} skipping"',
                       f'echo "no Babel {EM_DASH} skipping"',
                       'echo "no Babel <non-ASCII:1> skipping"'):
            with self.subTest(quoted=quoted):
                self.assertEqual(self.quote_errors(src, quoted), [])

    def test_a_masked_run_still_has_to_be_the_right_length_and_place(self):
        src = f'echo "no Babel {EN_DASH} skipping"'
        for quoted in (f'echo "no Babel {EM_DASH}{EM_DASH} skipping"',
                       'echo "no Babel - skipping"',
                       f'echo "no Babel skipping {EM_DASH}"'):
            with self.subTest(quoted=quoted):
                self.assertIn("CIT-BLOCK-MISMATCH", self.quote_errors(src, quoted))


class TestTheScanCountsWhatWasHidden(unittest.TestCase):
    def test_summary_lists_masked_files(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "th.py").write_text(f"# {THAI}\n# {THAI}\n", encoding="utf-8")
            (Path(td) / "en.py").write_text("x = 1\n", encoding="utf-8")
            scan = I.scan_repo(Path(td))
        self.assertEqual(scan["non_ascii_files"], 1)
        self.assertEqual(scan["non_ascii_chars"], 14)
        self.assertEqual(scan["non_ascii_top"][0]["file"], "th.py")
        self.assertIn("Non-ASCII text: 14 characters", I.report_section(scan))


if __name__ == "__main__":
    unittest.main(verbosity=1)
