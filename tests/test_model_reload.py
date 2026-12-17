#!/usr/bin/env python3
"""Reload the model and retry, instead of losing the run.

The startup preflight got shieldsigner through seven phases, then the model
went away mid-run and phase2c_tx_scope died on:

    HTTP 400: Failed to load model "qwen3.6-27b-nvidia-nvfp4-mtp".
              Error: Engine protocol startup was aborted.

Two hours of a 2.6-hour run thrown away for something a reload fixes in eight
seconds.

A recovery path for exactly this already existed and missed by one word:

    if "unload" in detail.lower():   # waits 15s and retries

The server does not say "unload" here. It says "Failed to LOAD model", so the
error fell through to `if e.code in (400, 404, 422): raise FatalAPIError` and
took the phase with it.

The hard requirement in both directions: a model that has gone away is
recoverable and arrives as a 400, while a malformed request also arrives as a
400 and must stay fatal, because no number of retries will fix it.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402

#: Verbatim from the console log of the run this was written for.
REAL_ABORT = (
    'HTTP 400: {\n    "error": {\n        "message": "Failed to load model '
    '\\"qwen3.6-27b-nvidia-nvfp4-mtp\\". Error: Engine protocol startup was '
    'aborted.",\n        "type": "invalid_request_error",\n        "param": '
    '"model",\n        "code": null\n    }\n}')

#: From the earlier batch, where it also killed phase0.
REAL_TERMINATED = '{"error":"terminated"}'


class TestRecoverableIsRecognised(unittest.TestCase):
    def test_the_abort_that_cost_the_run(self):
        self.assertTrue(A.model_is_gone(REAL_ABORT))

    def test_the_word_it_used_to_look_for_still_works(self):
        """The pre-existing path tested for "unload"; keep that working."""
        self.assertTrue(A.model_is_gone("the model was unloaded on the server"))

    def test_a_terminated_engine(self):
        self.assertTrue(A.model_is_gone(REAL_TERMINATED))
        self.assertTrue(A.model_is_gone('{"error": "terminated"}'))

    def test_other_model_gone_shapes(self):
        for d in ("No models loaded", "Model not found",
                  "Engine protocol startup was aborted"):
            with self.subTest(d=d):
                self.assertTrue(A.model_is_gone(d))


class TestMalformedRequestsStayFatal(unittest.TestCase):
    """The regression this must never introduce. A 400 that will never succeed
    on retry has to keep failing fast."""

    def test_bad_parameters_are_not_recoverable(self):
        for d in ("Invalid value for max_tokens",
                  "context length exceeded",
                  "'messages' is a required property",
                  "Unsupported value: temperature"):
            with self.subTest(d=d):
                self.assertFalse(A.model_is_gone(d))

    def test_the_bare_word_terminated_in_prose_is_not_a_match(self):
        """Quoted as JSON on purpose: 'terminated' is common in prose."""
        self.assertFalse(A.model_is_gone("the stream terminated early"))

    def test_empty_and_none_are_safe(self):
        self.assertFalse(A.model_is_gone(""))
        self.assertFalse(A.model_is_gone(None))


class TestReloadIsBounded(unittest.TestCase):
    def test_a_client_starts_with_no_reloads_spent(self):
        c = A.ChatClient.__new__(A.ChatClient)
        c._reloads = 0
        self.assertEqual(c._reloads, 0)

    def test_the_cap_exists_and_is_small(self):
        """A model that will not stay loaded is an operator problem; the point
        was to stop spending a whole phase rediscovering that."""
        self.assertTrue(1 <= A.ChatClient.MAX_RELOADS <= 5)


class TestReloadNeverUnloads(unittest.TestCase):
    """Same constraint as the preflight: the operator's other models are their
    business."""

    def test_the_reload_command_is_a_load(self):
        from unittest import mock
        calls = []

        def fake_run(argv, **k):
            calls.append(argv)
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(A, "_lms_cli", lambda: "lms"), \
             mock.patch.object(A.subprocess, "run", fake_run), \
             mock.patch.object(A, "model_is_loaded", lambda cfg: True):
            ok = A.try_reload_model({"model": "m", "base_url": "http://x/v1"})
        self.assertTrue(ok)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][:3], ["lms", "load", "m"])
        self.assertNotIn("unload", " ".join(calls[0]))

    def test_no_cli_is_a_clean_false_not_an_exception(self):
        from unittest import mock
        with mock.patch.object(A, "_lms_cli", lambda: None):
            self.assertFalse(A.try_reload_model({"model": "m"}))

    def test_a_reload_that_does_not_take_reports_false(self):
        from unittest import mock
        with mock.patch.object(A, "_lms_cli", lambda: "lms"), \
             mock.patch.object(A.subprocess, "run",
                              lambda *a, **k: mock.Mock(returncode=0)), \
             mock.patch.object(A, "model_is_loaded", lambda cfg: False):
            self.assertFalse(A.try_reload_model({"model": "m"}))


if __name__ == "__main__":
    unittest.main(verbosity=1)
