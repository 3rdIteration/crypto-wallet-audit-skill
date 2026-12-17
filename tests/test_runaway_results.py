#!/usr/bin/env python3
"""Two ways a long batch died that the model could do nothing about.

krux, phase1_sweeps: a shell script wrote 1.6 MB of grep output into
sweeps.md, the model read_note'd it, and the next request carried 550k tokens
to a 262k-token server. trim_messages never touches the newest messages, so a
single oversized result went out untrimmed and HTTP 400 ended the phase.

trezor-firmware, phase2c_tx_final: LiteLLM stopped accepting connections. The
retry loop backed off 2+4+8+16s and gave up after ~30s, discarding the last
phase of a two-hour run over a restart that takes minutes.
"""

import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402


def toolbox(notes, cap):
    tb = A.ToolBox.__new__(A.ToolBox)
    tb.notes = Path(notes).resolve()
    tb.cfg = {"read_note_max_chars": cap}
    return tb


class TestReadNoteIsBounded(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.notes = Path(self.tmp.name)
        self.lines = [f"line {n:05d} " + "x" * 40 for n in range(1, 2001)]
        (self.notes / "sweeps.md").write_text("\n".join(self.lines) + "\n",
                                              encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_small_note_comes_back_whole_and_unannotated(self):
        tb = toolbox(self.notes, 10**9)
        self.assertEqual(tb._t_read_note("sweeps.md"),
                         "\n".join(self.lines) + "\n")

    def test_a_large_note_is_cut_on_a_line_and_says_where_to_resume(self):
        tb = toolbox(self.notes, 5000)
        out = tb._t_read_note("sweeps.md")
        self.assertLess(len(out), 5300)
        self.assertIn("line 00001", out)
        self.assertRegex(out, r"start_line=\d+")
        resume = int(out.rsplit("start_line=", 1)[1].split(")")[0])
        self.assertIn(f"line {resume - 1:05d}", out)
        self.assertNotIn(f"line {resume:05d}", out)

    def test_a_line_range_reads_the_part_a_validator_error_names(self):
        tb = toolbox(self.notes, 5000)
        out = tb._t_read_note("sweeps.md", start_line=1500, end_line=1502)
        self.assertTrue(out.startswith("line 01500"))
        self.assertIn("line 01502", out)
        self.assertNotIn("line 01503", out)
        self.assertIn("lines 1500-1502 of 2000", out)

    def test_it_is_advertised_with_the_range_parameters(self):
        spec = next(t for t in A.TOOLS if t["function"]["name"] == "read_note")
        props = spec["function"]["parameters"]["properties"]
        self.assertIn("start_line", props)
        self.assertIn("end_line", props)


class TestNoSingleResultOutgrowsTheContext(unittest.TestCase):
    def test_small_results_pass_through(self):
        self.assertEqual(A.cap_tool_result("ok", 400000), "ok")

    def test_an_oversized_result_is_cut_to_a_third_of_the_budget(self):
        out = A.cap_tool_result("y" * 2_000_000, 435_200)
        self.assertLess(len(out), 435_200 // 3 + 300)
        self.assertIn("truncated", out)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TestARefusingServerIsWaitedOut(unittest.TestCase):
    def test_a_server_that_comes_back_is_retried(self):
        """Refused twice, then accepting: stubbed, because a refused connect
        on Windows takes ~2s and a real listener races the first probe."""
        attempts = []

        def connect(addr, timeout=None):
            attempts.append(addr)
            if len(attempts) < 3:
                raise ConnectionRefusedError
            return socket.socket()

        real = socket.create_connection
        socket.create_connection = connect
        try:
            self.assertTrue(A.wait_for_server(
                "http://192.0.2.1:4000/v1", budget_s=10, poll_s=0.01))
        finally:
            socket.create_connection = real
        self.assertEqual(attempts[0], ("192.0.2.1", 4000))
        self.assertEqual(len(attempts), 3)

    def test_a_server_that_never_returns_gives_up_at_the_budget(self):
        port = free_port()
        t0 = time.monotonic()
        self.assertFalse(A.wait_for_server(
            f"http://127.0.0.1:{port}/v1", budget_s=0.6, poll_s=0.2))
        self.assertLess(time.monotonic() - t0, 5)

    def test_a_server_that_is_up_is_not_waited_for(self):
        """The error was something other than the server being down."""
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        try:
            port = listener.getsockname()[1]
            self.assertFalse(A.wait_for_server(
                f"http://127.0.0.1:{port}/v1", budget_s=60, poll_s=0.2))
        finally:
            listener.close()

    def test_a_zero_budget_does_not_wait(self):
        t0 = time.monotonic()
        self.assertFalse(A.wait_for_server(
            f"http://127.0.0.1:{free_port()}/v1", budget_s=0))
        self.assertLess(time.monotonic() - t0, 2)


if __name__ == "__main__":
    unittest.main()
