#!/usr/bin/env python3
"""Check the model is resident before starting, instead of per phase.

Three repos failed in 5m28s, every one with

    Failed to load model "qwen3.6-27b-nvidia-nvfp4-mtp".
    Error: Engine protocol startup was aborted.

The engine was not broken and VRAM was not short: `lms load` of that exact
model succeeded in 8.14s at the full 262144 context and served normally
afterwards. What fails is LM Studio's JIT auto-load, triggered by a request
naming a model that is not resident -- and the harness rediscovered that one
phase at a time on a 15s backoff, three times over.

These tests use a stub transport rather than a live LM Studio, so they pin the
decision logic on a machine with no engine running at all.
"""

import json
import sys
import unittest
from io import BytesIO
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402

CFG = {"base_url": "http://127.0.0.1:1234/v1", "model": "wanted-model"}


def api(rows):
    """A fake /api/v0/models response."""
    return BytesIO(json.dumps({"data": rows}).encode())


class _Ctx:
    """urlopen's context-manager shape."""
    def __init__(self, body): self.body = body
    def __enter__(self): return self.body
    def __exit__(self, *a): return False
    def read(self): return self.body.read()


def with_models(rows):
    return mock.patch.object(A.urllib.request, "urlopen",
                             lambda *a, **k: _Ctx(api(rows)))


class TestStateDetection(unittest.TestCase):
    def test_loaded_is_detected(self):
        with with_models([{"id": "wanted-model", "state": "loaded"}]):
            self.assertIs(A.model_is_loaded(CFG), True)

    def test_not_loaded_is_detected(self):
        with with_models([{"id": "wanted-model", "state": "not-loaded"}]):
            self.assertIs(A.model_is_loaded(CFG), False)

    def test_a_model_absent_from_the_list_is_not_loaded(self):
        with with_models([{"id": "something-else", "state": "loaded"}]):
            self.assertIs(A.model_is_loaded(CFG), False)

    def test_an_unreachable_api_is_unknown_not_false(self):
        """None must be distinguishable from False: 'cannot tell' has to leave
        the model alone, while False may act."""
        def boom(*a, **k):
            raise OSError("refused")
        with mock.patch.object(A.urllib.request, "urlopen", boom):
            self.assertIsNone(A.model_is_loaded(CFG))


class TestPreflightDecisions(unittest.TestCase):
    def test_already_loaded_runs_no_command(self):
        with with_models([{"id": "wanted-model", "state": "loaded"}]), \
             mock.patch.object(A.subprocess, "run") as run:
            A.preflight_model(CFG)
            run.assert_not_called()

    def test_unknown_state_runs_no_command(self):
        """If LM Studio cannot be asked, do nothing rather than guess."""
        def boom(*a, **k):
            raise OSError("refused")
        with mock.patch.object(A.urllib.request, "urlopen", boom), \
             mock.patch.object(A.subprocess, "run") as run:
            A.preflight_model(CFG)
            run.assert_not_called()

    def test_absent_model_is_loaded_once(self):
        calls = []

        def fake_run(argv, **k):
            calls.append(argv)
            return mock.Mock(returncode=0, stdout="", stderr="")

        states = iter([[{"id": "wanted-model", "state": "not-loaded"}],
                       [{"id": "wanted-model", "state": "loaded"}]])
        with mock.patch.object(A.urllib.request, "urlopen",
                               lambda *a, **k: _Ctx(api(next(states)))), \
             mock.patch.object(A, "_lms_cli", lambda: "lms"), \
             mock.patch.object(A.subprocess, "run", fake_run):
            A.preflight_model(CFG)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][:3], ["lms", "load", "wanted-model"])

    def test_it_never_unloads_anything(self):
        """The operator's other models are their business, and co-residency is
        not what broke the batch."""
        calls = []

        def fake_run(argv, **k):
            calls.append(argv)
            return mock.Mock(returncode=0, stdout="", stderr="")

        states = iter([[{"id": "wanted-model", "state": "not-loaded"},
                        {"id": "someone-elses-4b", "state": "loaded"}],
                       [{"id": "wanted-model", "state": "loaded"}]])
        with mock.patch.object(A.urllib.request, "urlopen",
                               lambda *a, **k: _Ctx(api(next(states)))), \
             mock.patch.object(A, "_lms_cli", lambda: "lms"), \
             mock.patch.object(A.subprocess, "run", fake_run):
            A.preflight_model(CFG)
        flat = " ".join(" ".join(c) for c in calls)
        self.assertNotIn("unload", flat)
        self.assertNotIn("someone-elses-4b", flat)

    def test_a_failed_load_stops_the_run(self):
        with with_models([{"id": "wanted-model", "state": "not-loaded"}]), \
             mock.patch.object(A, "_lms_cli", lambda: "lms"), \
             mock.patch.object(A.subprocess, "run",
                               lambda *a, **k: mock.Mock(
                                   returncode=1, stdout="",
                                   stderr="Engine protocol startup was aborted")):
            with self.assertRaises(SystemExit) as cm:
                A.preflight_model(CFG)
        self.assertIn("could not load", str(cm.exception))
        self.assertIn("aborted", str(cm.exception))

    def test_no_cli_stops_with_advice_naming_the_jit_abort(self):
        """The message has to say what to do; the raw abort text does not."""
        with with_models([{"id": "wanted-model", "state": "not-loaded"}]), \
             mock.patch.object(A, "_lms_cli", lambda: None):
            with self.assertRaises(SystemExit) as cm:
                A.preflight_model(CFG)
        msg = str(cm.exception)
        self.assertIn("Load it in LM Studio", msg)
        self.assertIn("JIT-load", msg)


if __name__ == "__main__":
    unittest.main(verbosity=1)
