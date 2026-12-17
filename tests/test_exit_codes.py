#!/usr/bin/env python3
"""A run that completed nothing must not report success.

The batch summary from the engine failure that prompted this, verbatim:

    seedsigner-shieldsigner      FAILED (exit 2)
    seedsigner-stock             OK
    specter-diy                  OK
    [batch] 1 repo(s) failed: seedsigner-shieldsigner

Exactly inverted. stock and specter died in phase0_recon having written nothing
but dependencies.md; shieldsigner completed fourteen phases with both gated
artifacts validating clean, and was the only one reported failed.

The cause was one `return`. `if not all_stats: print("No phases completed.");
return` sat BEFORE the sys.exit(2)/sys.exit(3) checks at the end of main(), so a
bare return gave exit 0 and the batch read it as OK -- making a fatal error on
the very first phase, the worst available outcome, report the best code.
"""

import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "harness" / "audit_runner.py"
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402

HAVE_GIT = shutil.which("git") is not None


class TestStatusNaming(unittest.TestCase):
    """"FAILED (exit 2)" did not distinguish an engine that never loaded from a
    report that missed a gate, and those want different responses."""

    def test_each_code_is_named(self):
        self.assertEqual(A._run_status(0), "OK")
        self.assertIn("fatal", A._run_status(2))
        self.assertIn("GATES", A._run_status(3))
        self.assertIn("no phases", A._run_status(5))
        self.assertIn("interrupt", A._run_status(130))

    def test_a_gates_failure_is_not_called_a_failure_to_run(self):
        """It produced a report; the batch summary must not lump it in with a
        repo that never started."""
        self.assertFalse(A._run_status(3).startswith("FAILED"))
        self.assertTrue(A._run_status(2).startswith("FAILED"))
        self.assertTrue(A._run_status(5).startswith("FAILED"))

    def test_an_unknown_code_still_reads_as_failure(self):
        self.assertIn("exit 7", A._run_status(7))


@unittest.skipUnless(HAVE_GIT, "git not available")
class TestZeroPhasesExitsNonZero(unittest.TestCase):
    """The regression, end to end: point the runner at an unreachable engine so
    phase0 dies, and assert the process does not claim success."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = ROOT / "tests" / "_exitcode_fixture"
        shutil.rmtree(cls.tmp, ignore_errors=True)
        (cls.tmp / "src").mkdir(parents=True)
        (cls.tmp / "src" / "main.c").write_text("int main(){return 0;}\n",
                                                encoding="utf-8")
        ident = ["-c", "user.name=t", "-c", "user.email=t@t"]
        for argv in (["git", "init", "-q", "."],
                     ["git", *ident, "add", "-A"],
                     ["git", *ident, "commit", "-qm", "fixture"]):
            subprocess.run(argv, cwd=str(cls.tmp), capture_output=True,
                           timeout=120)

        # A config whose engine cannot answer. Port 1 is reserved and refuses
        # immediately, so phase0 fails fast rather than waiting out a timeout.
        cfg = json.loads((ROOT / "harness" / "config.json").read_text(
            encoding="utf-8"))
        cfg.update({"base_url": "http://127.0.0.1:1/v1",
                    "target_repo": str(cls.tmp),
                    "max_retries": 1, "retry_delay": 0,
                    "server_down_wait": 0,
                    "request_timeout": 10,
                    # the model screen would wait out the dead engine too;
                    # tests/test_model_screen.py covers that it stops early
                    "model_screen": {"enabled": False}})
        cls.cfg_path = cls.tmp / "deadengine.json"
        cls.cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        def _clear(func, p, _exc):
            try:
                os.chmod(p, 0o700)
                func(p)
            except OSError:
                pass
        shutil.rmtree(cls.tmp, onerror=_clear)

    def _run(self):
        return subprocess.run(
            [sys.executable, str(RUNNER), "--config", str(self.cfg_path),
             "--repo", str(self.tmp), "--allow-dirty", "--allow-no-remote", "--no-submodule-init"],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=900,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"})

    def test_it_does_not_exit_zero(self):
        """The whole bug in one assertion."""
        p = self._run()
        self.assertNotEqual(p.returncode, 0,
                            "a run that completed no phases reported success\n"
                            + (p.stdout or "")[-1200:])

    def test_it_reports_no_phases_completed(self):
        p = self._run()
        self.assertIn("No phases completed", p.stdout + p.stderr)

    def test_the_code_is_one_the_batch_summary_names(self):
        p = self._run()
        self.assertIn(p.returncode, (2, 5),
                      f"exit {p.returncode} is not a named failure code; "
                      f"the batch summary would print a bare number")
        self.assertTrue(A._run_status(p.returncode).startswith("FAILED"))


if __name__ == "__main__":
    unittest.main(verbosity=1)
