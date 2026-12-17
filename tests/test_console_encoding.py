#!/usr/bin/env python3
"""A cosmetic print must never be able to end a phase.

Every repo in a five-repo batch died at phase0, ~25 minutes apart, on this:

    File "harness/audit_runner.py", line 1427, in run_conversation
      print(f"  [{phase_name}] {content.strip().splitlines()[-1][:160]}")
    UnicodeEncodeError: 'charmap' codec can't encode character '\\u2192'

That line echoes the model's own prose so the operator can watch a phase go by.
qwen3.8 writes arrows and check marks in its narration; Windows hands Python a
cp1252 stdout; the encode raises and takes a multi-hour audit down with
everything unwritten. Redirecting to a file makes it likelier rather than
safer, because a piped stdout takes the locale encoding instead of the
console's -- which is why `> batch.log` reproduced it every time.

Two defences, tested separately, because either alone leaves the hole open:
the process reconfigures stdio to UTF-8 at import, and the tee refuses to
propagate an encode error from the console no matter what the encoding is.
"""

import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "harness" / "audit_runner.py"

sys.path.insert(0, str(ROOT / "harness"))

#: The two that actually appeared in the failing batch's tracebacks.
KILLERS = "→✔"          # → ✔


class TestStdioIsForcedToUtf8(unittest.TestCase):
    def test_the_glyphs_that_killed_the_batch_now_print(self):
        """Run a real child with a cp1252 stdio and print the killers."""
        code = ("import sys; sys.path.insert(0, r'%s')\n"
                "import audit_runner\n"
                "print('  [phase0_recon] chain %s ok')\n"
                % (ROOT / "harness", KILLERS))
        p = subprocess.run([sys.executable, "-c", code],
                           capture_output=True, timeout=120,
                           env={**__import__("os").environ,
                                "PYTHONIOENCODING": "cp1252"})
        self.assertEqual(p.returncode, 0,
                         p.stderr.decode("utf-8", "replace")[-1500:])
        self.assertNotIn(b"UnicodeEncodeError", p.stderr)

    def test_it_survives_a_redirected_stdout(self):
        """The batch was redirected to a log; a pipe takes the locale
        encoding, which is how this reproduced every single time."""
        code = ("import sys; sys.path.insert(0, r'%s')\n"
                "import audit_runner\n"
                "print('%s')\n" % (ROOT / "harness", KILLERS))
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "batch.log"
            with open(out, "wb") as fh:
                p = subprocess.run([sys.executable, "-c", code], stdout=fh,
                                   stderr=subprocess.PIPE, timeout=120,
                                   env={**__import__("os").environ,
                                        "PYTHONIOENCODING": "cp1252"})
            self.assertEqual(p.returncode, 0,
                             p.stderr.decode("utf-8", "replace")[-1500:])
            self.assertIn(KILLERS, out.read_text(encoding="utf-8"))


class TestTeeNeverPropagatesAnEncodeError(unittest.TestCase):
    """Belt and braces: even on a console that cannot be reconfigured, the
    durable copy is what matters and the phase must continue."""

    class _Cp1252Stream(io.TextIOBase):
        encoding = "cp1252"

        def __init__(self):
            self.written = []

        def write(self, s):
            s.encode("cp1252")        # raises exactly as the real console does
            self.written.append(s)
            return len(s)

    def test_the_bare_stream_really_does_raise(self):
        """Guard the guard: if this stops raising, the test below proves
        nothing."""
        with self.assertRaises(UnicodeEncodeError):
            self._Cp1252Stream().write(KILLERS)

    def test_the_tee_writes_on_and_keeps_the_log_exact(self):
        import audit_runner
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "console.log"
            stream = self._Cp1252Stream()
            tee = audit_runner.Tee(stream, log)
            tee.write(f"  [phase0_recon] chain {KILLERS} ok\n")
            tee.close()
            # the console got a lossy but printable substitute ...
            self.assertTrue(stream.written)
            # ... and the log kept the real characters
            self.assertIn(KILLERS, log.read_text(encoding="utf-8"))

    def test_ordinary_text_is_untouched(self):
        import audit_runner
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "console.log"
            stream = self._Cp1252Stream()
            tee = audit_runner.Tee(stream, log)
            tee.write("plain ascii line\n")
            tee.close()
            self.assertEqual(stream.written, ["plain ascii line\n"])
            self.assertEqual(log.read_text(encoding="utf-8"),
                             "plain ascii line\n")


if __name__ == "__main__":
    unittest.main(verbosity=1)
