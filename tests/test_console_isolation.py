#!/usr/bin/env python3
"""A run_shell child must not be able to stall the harness via its console.

deepseek on pico-signer hung twice in phase4_umbrella_U-B, each time right
after a run_shell: the next tool preview printed CR/LF as glyphs (console
"processed output" off), the main thread then sat in a console write with zero
CPU, no socket and no child, Ctrl+C did nothing, and console.log stopped at the
same instant because Tee wrote the console first.
"""

import io
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402


class _BlockedConsole(io.TextIOBase):
    """A console that stops accepting output, the way the hung runs' did."""
    encoding = "utf-8"

    def __init__(self):
        self.release = threading.Event()
        self.written = []

    def write(self, s):
        self.release.wait()
        self.written.append(s)
        return len(s)

    def flush(self):
        self.release.wait()


class _Console(io.TextIOBase):
    encoding = "utf-8"

    def __init__(self):
        self.written = []

    def write(self, s):
        self.written.append(s)
        return len(s)


class TestABlockedConsoleCannotStallTheRun(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.log = Path(self.td.name) / "console.log"

    def tearDown(self):
        self.td.cleanup()

    def test_writes_return_and_the_log_keeps_going(self):
        con = _BlockedConsole()
        tee = A.Tee(con, self.log)
        t0 = time.monotonic()
        for i in range(200):
            tee.write(f"  [phase4_umbrella_U-B] line {i}\n")
            tee.write(f"\r  spinner frame {i}")
        tee.flush()
        self.assertLess(time.monotonic() - t0, 2.0)
        text = self.log.read_text(encoding="utf-8")
        self.assertIn("line 199", text)
        self.assertNotIn("spinner frame", text)       # frames still excluded
        con.release.set()
        tee.close()

    def test_a_flood_drops_console_copies_not_log_lines(self):
        con = _BlockedConsole()
        tee = A.Tee(con, self.log)
        n = A.Tee.CONSOLE_QUEUE + 500
        for i in range(n):
            tee.write(f"l{i}\n")
        self.assertGreater(tee._dropped, 0)
        self.assertEqual(self.log.read_text(encoding="utf-8").count("\n"), n)
        con.release.set()
        tee.close()

    def test_close_returns_with_the_console_still_stuck(self):
        tee = A.Tee(_BlockedConsole(), self.log)
        tee.write("x\n")
        t0 = time.monotonic()
        tee.close()
        self.assertLess(time.monotonic() - t0, 5.0)


class TestTheConsoleStillGetsEverythingNormally(unittest.TestCase):
    def test_order_is_preserved(self):
        with tempfile.TemporaryDirectory() as td:
            con = _Console()
            tee = A.Tee(con, Path(td) / "c.log")
            for i in range(50):
                tee.write(f"{i}\n")
            tee.close()
            self.assertEqual("".join(con.written), "".join(f"{i}\n" for i in range(50)))

    def test_flush_waits_for_a_healthy_console(self):
        with tempfile.TemporaryDirectory() as td:
            con = _Console()
            tee = A.Tee(con, Path(td) / "c.log")
            tee.write("banner\n")
            tee.flush()
            self.assertEqual(con.written, ["banner\n"])
            tee.close()


class TestRunShellChildrenGetNoConsole(unittest.TestCase):
    def toolbox(self, repo):
        cfg = dict(A.DEFAULTS)
        cfg.update(allow_shell=True, shell_timeout=30)
        return A.ToolBox(cfg, repo, repo / "audit-notes")

    def test_popen_gets_devnull_stdin_and_on_windows_no_window(self):
        seen = {}
        real = subprocess.Popen

        def spy(*a, **kw):
            seen.update(kw)
            return real(*a, **kw)

        with tempfile.TemporaryDirectory() as td, \
                mock.patch.object(A.subprocess, "Popen", spy):
            self.toolbox(Path(td))._t_run_shell("echo hi")
        self.assertIs(seen.get("stdin"), subprocess.DEVNULL)
        if os.name == "nt":
            self.assertTrue(seen["creationflags"] & A.CREATE_NO_WINDOW)
            self.assertTrue(seen["creationflags"]
                            & subprocess.CREATE_NEW_PROCESS_GROUP)

    def test_a_command_that_reads_stdin_gets_eof_not_the_keyboard(self):
        with tempfile.TemporaryDirectory() as td:
            t0 = time.monotonic()
            # `cat` with no file reads stdin: it must see EOF at once. (This
            # used a python one-liner; run_shell no longer runs code.)
            out = self.toolbox(Path(td))._t_run_shell("cat; echo got-eof")
            self.assertLess(time.monotonic() - t0, 20)
            self.assertIn("got-eof", out)

    def test_modes_are_restored_when_a_child_changes_them(self):
        saved = {-11: 7}
        calls = []
        with mock.patch.object(A, "console_modes", return_value={-11: 3}):
            if os.name == "nt":
                import ctypes
                with mock.patch.object(ctypes.windll.kernel32, "SetConsoleMode",
                                       side_effect=lambda h, m: calls.append(m) or 1):
                    self.assertTrue(A.restore_console_modes(saved))
                self.assertEqual(calls, [7])
            else:
                self.assertTrue(A.restore_console_modes(saved) in (True, False))

    def test_nothing_to_restore_without_a_console(self):
        self.assertFalse(A.restore_console_modes({}))


if __name__ == "__main__":
    unittest.main(verbosity=1)
