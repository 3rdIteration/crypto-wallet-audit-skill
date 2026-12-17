#!/usr/bin/env python3
"""Tool arguments named the way other tool sets name them: mapped to ours
where the meaning is the same, and otherwise dropped with a note, not a
TypeError that costs the model a turn."""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402


class TestAliases(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        self.repo, self.notes = root / "repo", root / "repo" / "audit-notes"
        (self.repo / "src").mkdir(parents=True)
        self.notes.mkdir()
        (self.repo / "src" / "a.py").write_text("x = 1\nSECRET = 2\ny = 3\n", encoding="utf-8")
        (self.notes / "n.md").write_text("note\n", encoding="utf-8")
        cfg = dict(A.DEFAULTS)
        cfg["allow_shell"] = False
        self.tb = A.ToolBox(cfg, self.repo, self.notes, skill_root=root / "skill")

    def tearDown(self):
        self.td.cleanup()

    def test_ripgrep_style_grep(self):
        out = self.tb.dispatch("grep", {"regex": "secret", "-i": True, "path": "src"})
        self.assertIn("a.py:2", out)
        self.assertNotIn("ERROR", out)

    def test_unknown_flags_are_dropped_with_a_note(self):
        out = self.tb.dispatch("grep", {"pattern": "SECRET", "-n": True, "output_mode": "content"})
        self.assertIn("a.py:2", out)
        self.assertIn("[harness] ignored -n, output_mode", out)

    def test_read_file_by_another_name(self):
        out = self.tb.dispatch("read_file", {"file": "src/a.py", "start": 2, "end": 2})
        self.assertIn("SECRET = 2", out)
        self.assertNotIn("y = 3", out)

    def test_a_missing_argument_names_the_signature(self):
        out = self.tb.dispatch("read_file", {"lines": 5})
        self.assertTrue(out.startswith("ERROR: read_file needs path"), out)
        self.assertIn("read_file(path, start_line, end_line)", out)

    def test_the_note_tools_keep_filename(self):
        self.assertIn("note", self.tb.dispatch("read_note", {"filename": "n.md"}))

    def test_an_alias_never_overrides_the_real_name(self):
        out = self.tb.dispatch("read_file", {"path": "src/a.py", "file": "nope.py"})
        self.assertIn("SECRET = 2", out)
        self.assertIn("ignored file", out)


if __name__ == "__main__":
    unittest.main(verbosity=1)
