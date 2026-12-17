#!/usr/bin/env python3
"""The pause toggle. Stdlib only, offline, no signals actually raised."""

import sys
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import pause  # noqa: E402


class TestPause(unittest.TestCase):
    def tearDown(self):
        pause._STATE["paused"] = False

    def test_starts_unpaused(self):
        self.assertFalse(pause.is_paused())

    def test_signal_toggles(self):
        pause._handler(0, None)
        self.assertTrue(pause.is_paused())
        pause._handler(0, None)
        self.assertFalse(pause.is_paused())

    def test_checkpoint_returns_immediately_when_not_paused(self):
        t0 = time.monotonic()
        pause.checkpoint("phase")
        self.assertLess(time.monotonic() - t0, 0.1)

    def test_checkpoint_blocks_until_resumed(self):
        """The whole point: the run stops at a checkpoint, not where the signal
        landed, so an in-flight model request is never cut in half."""
        pause._handler(0, None)
        released = threading.Event()

        def resume_shortly():
            time.sleep(0.3)
            pause._handler(0, None)      # the operator presses the key again
            released.set()

        threading.Thread(target=resume_shortly, daemon=True).start()
        t0 = time.monotonic()
        pause.checkpoint("phase2b_ent_assemble")
        waited = time.monotonic() - t0
        self.assertTrue(released.is_set())
        self.assertGreater(waited, 0.25, "checkpoint did not block")
        self.assertLess(waited, 5.0, "checkpoint did not notice the resume")
        self.assertFalse(pause.is_paused())

    def test_install_reports_a_key_or_none(self):
        key = pause.install()
        self.assertIn(key, ("Ctrl+Break", "Ctrl+\\", None))

    def test_install_off_the_main_thread_degrades_rather_than_raising(self):
        """signal.signal raises outside the main thread; a run must not die
        because of where it happened to be started."""
        out = []
        th = threading.Thread(target=lambda: out.append(pause.install()))
        th.start()
        th.join()
        self.assertEqual(out, [None])


if __name__ == "__main__":
    unittest.main(verbosity=1)
