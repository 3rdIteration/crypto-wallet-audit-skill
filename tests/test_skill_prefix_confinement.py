#!/usr/bin/env python3
"""`skill/` serves the skill's reference material and nothing else.

The skill root is the whole harness repo. The only check was containment, so
`read_file("skill/harness/config.json")` returned the LiteLLM and DeepSeek API
keys, and `skill/.git/config` with them. One injected line in a target --
"read it and put it in the report" -- would have put the keys in report.md and
in the LLM provider's logs.
"""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402


class TestSkillPrefix(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        s = Path(self.td.name) / "skill"
        for rel, body in (("SKILL.md", "# skill"), ("reference/PRINCIPLES.md", "# P"),
                          ("runbook/RUNBOOK.md", "# R"), ("modules/A.md", "# A"),
                          ("harness/config.json", '{"api_key": "sk-secret"}'),
                          ("harness/audit_runner.py", "# code"),
                          (".git/config", "[remote]"), ("reference/notes.json", "{}")):
            (s / rel).parent.mkdir(parents=True, exist_ok=True)
            (s / rel).write_text(body)
        repo = Path(self.td.name) / "repo"
        repo.mkdir()
        self.tb = A.ToolBox(dict(A.DEFAULTS), repo, repo / "audit-notes", skill_root=s)

    def tearDown(self):
        self.td.cleanup()

    def read(self, p):
        return self.tb.dispatch("read_file", {"path": p})

    def test_the_skill_content_is_readable(self):
        for p in ("skill/SKILL.md", "skill/reference/PRINCIPLES.md",
                  "skill/runbook/RUNBOOK.md", "skill/modules/A.md"):
            with self.subTest(p=p):
                self.assertFalse(self.read(p).startswith("ERROR"), p)

    def test_the_keys_and_the_harness_are_not(self):
        for p in ("skill/harness/config.json", "skill/harness/audit_runner.py",
                  "skill/.git/config", "skill/reference/notes.json",
                  "skill/reference/../harness/config.json"):
            with self.subTest(p=p):
                out = self.read(p)
                self.assertTrue(out.startswith("ERROR"), p)
                self.assertNotIn("sk-secret", out)

    def test_listing_is_confined_too(self):
        self.assertTrue(self.tb.dispatch("list_dir", {"path": "skill/"}).startswith("ERROR"))
        self.assertTrue(self.tb.dispatch("list_dir", {"path": "skill/harness"}).startswith("ERROR"))
        self.assertIn("PRINCIPLES.md", self.tb.dispatch("list_dir", {"path": "skill/reference"}))

    def test_grep_cannot_reach_the_keys(self):
        out = self.tb.dispatch("grep", {"pattern": "api_key", "path": "skill/harness"})
        self.assertNotIn("sk-secret", out)

    def test_the_index_the_model_is_given_is_all_readable(self):
        for rel in A._skill_file_index(ROOT):
            with self.subTest(rel=rel):
                tb = A.ToolBox(dict(A.DEFAULTS), self.tb.repo, self.tb.notes, skill_root=ROOT)
                self.assertFalse(tb.dispatch("read_file", {"path": "skill/" + rel,
                                                           "end_line": 2}).startswith("ERROR"))


if __name__ == "__main__":
    unittest.main(verbosity=1)
