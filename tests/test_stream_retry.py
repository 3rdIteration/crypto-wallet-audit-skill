#!/usr/bin/env python3
"""A local inference engine that falls over must not cost a whole run.

specter-diy lost phase5 of a 70M-token run to three back-to-back stream
failures -- "terminated", then "Engine protocol predict request failed: fetch
failed" twice. That progression is an engine that has crashed and is
restarting, not a request that can never succeed; reissuing instantly three
times asks a recovering server the same question before it can answer.

The retry loop now backs off between attempts and, when streaming keeps
failing, falls back to non-streaming once before giving up -- a broken stream
is frequently still a serviceable request.
"""

import unittest
import sys
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as ar                                        # noqa: E402


def _client():
    """A ChatClient with no socket and no server."""
    c = ar.ChatClient.__new__(ar.ChatClient)
    c.cfg = dict(ar.DEFAULTS)
    c.tool_mode = "native"
    c._native_failed = False
    c._no_stream = False
    c.req_count = 0
    c.usage = {"prompt_tokens": 0, "completion_tokens": 0}
    c.last_note = ""
    return c


MSGS = [{"role": "user", "content": "go"}]
OK = ({"role": "assistant", "content": "done"},
      {"mode": "native", "usage": {}, "prompt_chars": 10})


class TestStreamRetryBudget(unittest.TestCase):
    def test_the_constant_is_larger_than_the_three_that_failed(self):
        self.assertGreaterEqual(ar.STREAM_RETRIES, 4)


class TestBackoff(unittest.TestCase):
    """The point of the change is the WAIT, not the extra attempt."""

    def test_it_sleeps_between_attempts_and_the_delay_grows(self):
        c = _client()
        slept = []
        with mock.patch.object(ar.ChatClient, "_open", return_value=object()), \
             mock.patch.object(ar.ChatClient, "_consume_stream",
                               side_effect=ar.RetryableStreamError("terminated")), \
             mock.patch.object(ar.ChatClient, "_consume_sync", return_value=OK), \
             mock.patch.object(ar.time, "sleep", side_effect=slept.append):
            c.complete(MSGS, use_tools=True)
        self.assertEqual(len(slept), ar.STREAM_RETRIES)
        self.assertEqual(slept, sorted(slept), "backoff must not shrink")
        self.assertGreater(slept[-1], slept[0], "backoff must actually grow")

    def test_the_backoff_is_capped(self):
        c = _client()
        slept = []
        with mock.patch.object(ar.ChatClient, "_open", return_value=object()), \
             mock.patch.object(ar.ChatClient, "_consume_stream",
                               side_effect=ar.RetryableStreamError("x")), \
             mock.patch.object(ar.ChatClient, "_consume_sync", return_value=OK), \
             mock.patch.object(ar.time, "sleep", side_effect=slept.append):
            c.complete(MSGS, use_tools=True)
        self.assertLessEqual(max(slept), 30.0)


class TestNonStreamingFallback(unittest.TestCase):
    def test_persistent_stream_failure_falls_back_instead_of_raising(self):
        c = _client()
        with mock.patch.object(ar.ChatClient, "_open", return_value=object()), \
             mock.patch.object(ar.ChatClient, "_consume_stream",
                               side_effect=ar.RetryableStreamError("terminated")), \
             mock.patch.object(ar.ChatClient, "_consume_sync",
                               return_value=OK) as sync, \
             mock.patch.object(ar.time, "sleep"):
            msg, _meta = c.complete(MSGS, use_tools=True)
        self.assertEqual(msg["content"], "done")
        self.assertTrue(sync.called, "never fell back to non-streaming")
        self.assertTrue(c._no_stream)

    def test_it_does_not_loop_forever_when_both_modes_fail(self):
        """The fallback must be once-only: with _no_stream already set, the
        retry loop is not reachable a second time."""
        c = _client()
        c._no_stream = True
        with mock.patch.object(ar.ChatClient, "_open", return_value=object()), \
             mock.patch.object(ar.ChatClient, "_consume_sync",
                               side_effect=RuntimeError("sync also down")), \
             mock.patch.object(ar.time, "sleep"):
            with self.assertRaises(RuntimeError):
                c.complete(MSGS, use_tools=True)

    def test_a_recovering_engine_succeeds_on_a_later_attempt(self):
        """The case this exists for: fails twice, then comes back."""
        c = _client()
        seq = [ar.RetryableStreamError("terminated"),
               ar.RetryableStreamError("fetch failed"),
               OK]

        def _consume(*_a, **_k):
            item = seq.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

        with mock.patch.object(ar.ChatClient, "_open", return_value=object()), \
             mock.patch.object(ar.ChatClient, "_consume_stream",
                               side_effect=_consume), \
             mock.patch.object(ar.ChatClient, "_consume_sync") as sync, \
             mock.patch.object(ar.time, "sleep"):
            msg, _meta = c.complete(MSGS, use_tools=True)
        self.assertEqual(msg["content"], "done")
        self.assertFalse(sync.called, "recovered on stream; must not fall back")
        self.assertFalse(c._no_stream)


class TestCitationPathRule(unittest.TestCase):
    """39% of every blocking error ever recorded (382 of 971) was
    CIT-PATH-MISSING, and the samples are overwhelmingly ambiguous basenames
    rather than absent files -- `main.c:101` where the tree holds 99 main.c.
    grep and read_file hand the model the full path; nothing told it to keep
    them."""

    def test_the_system_prompt_demands_a_repo_root_relative_path(self):
        p = ar.SYSTEM_PROMPT
        self.assertIn("CITE THE WHOLE PATH", p)
        self.assertIn("from the repo root", p)

    def test_it_shows_both_the_right_and_the_wrong_form(self):
        """An instruction the model can pattern-match beats a rule it has to
        interpret."""
        p = ar.SYSTEM_PROMPT
        self.assertIn("core/src/apps/bitcoin/sign_tx/bitcoin.py:961", p)
        self.assertIn("never `bitcoin.py:961`", p)

    def test_it_survives_into_the_message_the_model_actually_sees(self):
        self.assertIn("CITE THE WHOLE PATH", ar.SYSTEM_PROMPT)
        self.assertNotIn("{", ar.SYSTEM_PROMPT.split("1a.")[1][:200],
                         "rule 1a must not contain an unfilled format slot")


class TestPsbtVersionsVocabulary(unittest.TestCase):
    """A closed vocabulary that cannot express a true state forces the model
    to write something false in order to pass."""

    def test_none_is_a_legal_answer(self):
        from entropy_validator.txtaxonomy import PSBT_VERSIONS
        self.assertIn("none", PSBT_VERSIONS)

    def test_the_real_versions_are_still_there(self):
        from entropy_validator.txtaxonomy import PSBT_VERSIONS
        self.assertIn("v0", PSBT_VERSIONS)
        self.assertIn("v2", PSBT_VERSIONS)

    def test_prose_is_still_rejected(self):
        """'none' must not become a licence for free text."""
        from entropy_validator.txtaxonomy import PSBT_VERSIONS
        self.assertNotIn("proprietary streaming protocol", PSBT_VERSIONS)


if __name__ == "__main__":
    unittest.main(verbosity=1)
