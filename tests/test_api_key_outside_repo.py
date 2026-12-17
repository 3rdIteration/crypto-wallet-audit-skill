#!/usr/bin/env python3
"""API keys live outside the harness repo.

They sat in harness/config*.json, in the repo the model reads skill/ files
from; read_file("skill/harness/config.json") returned them. The read path is
closed (test_skill_prefix_confinement.py); this keeps the next one finding
nothing.
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402

INSIDE = ROOT / "harness" / "config.test.json"


class TestResolveApiKey(unittest.TestCase):
    def test_from_a_file_outside_the_repo(self):
        with tempfile.TemporaryDirectory() as td:
            kf = Path(td) / "deepseek.key"
            kf.write_text("sk-from-file\n")
            cfg = {"api_key_file": str(kf)}
            src = A.resolve_api_key(cfg, INSIDE)
            self.assertEqual(cfg["api_key"], "sk-from-file")
            self.assertIn("file", src)
            self.assertNotIn("sk-from-file", src)        # the source, never the key

    def test_from_the_environment(self):
        cfg = {"api_key_env": "WALLET_AUDIT_TEST_KEY"}
        with mock.patch.dict(os.environ, {"WALLET_AUDIT_TEST_KEY": "sk-from-env"}):
            A.resolve_api_key(cfg, INSIDE)
        self.assertEqual(cfg["api_key"], "sk-from-env")

    def test_a_missing_variable_or_file_stops_the_run(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("WALLET_AUDIT_NOPE", None)
            with self.assertRaises(SystemExit):
                A.resolve_api_key({"api_key_env": "WALLET_AUDIT_NOPE"}, INSIDE)
        with self.assertRaises(SystemExit):
            A.resolve_api_key({"api_key_file": "~/definitely/not/here.key"}, INSIDE)

    def test_a_key_file_inside_the_repo_is_refused(self):
        with self.assertRaises(SystemExit):
            A.resolve_api_key({"api_key_file": str(ROOT / "harness" / "x.key")}, INSIDE)

    def test_an_inline_key_in_the_repo_is_warned_about(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            A.resolve_api_key({"api_key": "sk-real-looking"}, INSIDE)
        self.assertIn("WARNING", buf.getvalue())
        self.assertNotIn("sk-real-looking", buf.getvalue())

    def test_the_lm_studio_placeholder_is_not(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(A.resolve_api_key({"api_key": "lm-studio"}, INSIDE), "")
        self.assertEqual(buf.getvalue(), "")

    def test_your_configs_hold_no_key(self):
        """The local configs (git-ignored, so only present on this machine)."""
        import json
        for name in ("config.json", "config.flash.json", "config.deepseek.json"):
            p = ROOT / "harness" / name
            if not p.exists():
                continue
            with self.subTest(config=name):
                c = json.loads(p.read_text(encoding="utf-8"))
                self.assertIn(str(c.get("api_key", "")).lower(), A._PLACEHOLDER_KEYS)


if __name__ == "__main__":
    unittest.main(verbosity=1)
