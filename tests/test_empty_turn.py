#!/usr/bin/env python3
"""An empty turn with no tool call is a stall, not a finished phase.

phase4_umbrella_U-C on two Satochip repos made 35 reads, announced "let me check
a few more areas before writing the report", then returned empty messages with no
tool calls. run_conversation took that as completion, the gate failed on a file
that was never written, and the phase burned 962k tokens producing nothing.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as ar  # noqa: E402


class FakeClient:
    """Returns a scripted sequence of assistant messages."""

    def __init__(self, script):
        self.script = list(script)
        self.seen = []
        self.cfg = dict(ar.DEFAULTS)

    def complete(self, messages, use_tools=True):
        self.seen.append(list(messages))
        if self.script and isinstance(self.script[0], Exception):
            raise self.script.pop(0)
        msg = self.script.pop(0) if self.script else {"role": "assistant",
                                                      "content": ""}
        msg = dict(msg)
        meta = {"mode": "native", "usage": {}, "prompt_chars": 100,
                "finish_reason": msg.pop("_finish", "stop")}
        return msg, meta


class FakeBox:
    calls = 0

    def dispatch(self, name, args):
        return "ok"


def drive(client, tmp, phase="phase4_umbrella_U-C"):
    log = open(tmp, "w", encoding="utf-8")
    try:
        return ar.run_conversation(
            client, FakeBox(), [{"role": "user", "content": "go"}], phase, log)
    finally:
        log.close()


class TestEmptyTurn(unittest.TestCase):
    def setUp(self):
        self.tmp = str(ROOT / "_t.jsonl")

    def tearDown(self):
        Path(self.tmp).unlink(missing_ok=True)

    def test_an_empty_turn_is_re_prompted_once(self):
        client = FakeClient([
            {"role": "assistant", "content": ""},                 # the stall
            {"role": "assistant", "content": "PHASE DONE"},       # after nudge
        ])
        text, _stats = drive(client, self.tmp, "phase4_umbrella_U-C")
        self.assertEqual(text, "PHASE DONE")
        # the nudge must actually have been sent, and must name the remedy
        sent = client.seen[-1][-1]
        self.assertEqual(sent["role"], "user")
        self.assertIn("write_note", sent["content"])
        self.assertIn("empty response", sent["content"])

    def test_a_second_empty_turn_ends_the_phase(self):
        """A persistently mute model must not loop here."""
        client = FakeClient([{"role": "assistant", "content": ""},
                             {"role": "assistant", "content": ""}])
        text, _stats = drive(client, self.tmp, "p")
        self.assertEqual(text, "")
        self.assertEqual(len(client.seen), 2, "did not stop after one nudge")

    def test_a_normal_text_answer_is_still_accepted_immediately(self):
        """Content with no tool call is a finished phase, not a stall."""
        client = FakeClient([{"role": "assistant", "content": "PHASE DONE"}])
        text, _stats = drive(client, self.tmp, "p")
        self.assertEqual(text, "PHASE DONE")
        self.assertEqual(len(client.seen), 1, "an answered turn was re-prompted")


class TestCutOff(unittest.TestCase):
    """A reply that ran into max_tokens before any tool call lost its work.

    shieldsigner's report repair spent 65,536 tokens reasoning, twice, with
    nothing to show; the empty-reply nudge then asked for a write_note, which
    for a repair is the full rewrite the repair prompt forbids.
    """

    def setUp(self):
        self.tmp = str(ROOT / "_t3.jsonl")

    def tearDown(self):
        Path(self.tmp).unlink(missing_ok=True)

    def test_a_cut_off_turn_asks_for_one_step_not_a_rewrite(self):
        client = FakeClient([{"role": "assistant", "content": "", "_finish": "length"},
                             {"role": "assistant", "content": "PHASE DONE"}])
        text, _ = drive(client, self.tmp, "phase5_report")
        self.assertEqual(text, "PHASE DONE")
        sent = client.seen[-1][-1]["content"]
        self.assertIn("output limit", sent)
        self.assertIn("edit_note", sent)
        self.assertIn("in parts", sent)
        self.assertNotIn("write it now", sent)

    def test_cut_offs_are_retried_twice_then_left_to_the_stall_check(self):
        client = FakeClient([{"role": "assistant", "content": "", "_finish": "length"}] * 4)
        text, _ = drive(client, self.tmp, "p")
        self.assertEqual(text, "")
        # two cut-off nudges, then the one empty-turn nudge, then it stops
        self.assertEqual(len(client.seen), 4)


class TestContextOverflow(unittest.TestCase):
    def setUp(self):
        self.tmp = str(ROOT / "_t4.jsonl")

    def tearDown(self):
        Path(self.tmp).unlink(missing_ok=True)

    def test_an_overflow_trims_and_asks_again(self):
        client = FakeClient([ar.ContextOverflow("HTTP 400: context_length_exceeded"),
                             {"role": "assistant", "content": "PHASE DONE"}])
        text, _ = drive(client, self.tmp, "phase5_report")
        self.assertEqual(text, "PHASE DONE")

    def test_it_gives_up_after_two(self):
        client = FakeClient([ar.ContextOverflow("x")] * 3)
        with self.assertRaises(ar.ContextOverflow):
            drive(client, self.tmp, "p")

    def test_the_client_does_not_change_tool_mode_over_it(self):
        c = ar.ChatClient.__new__(ar.ChatClient)
        c.cfg = dict(ar.DEFAULTS, model="m", stream=True)
        c.tool_mode, c._native_failed, c._no_stream, c.req_count = "auto", False, False, 0
        c.usage = {"prompt_tokens": 0, "completion_tokens": 0}

        def refuse(payload):
            raise ar.FatalAPIError('HTTP 400: {"error":{"code":"context_length_exceeded"}}')
        c._open = refuse
        with self.assertRaises(ar.ContextOverflow):
            c._complete([{"role": "user", "content": "x"}], use_tools=True)
        self.assertFalse(c._native_failed)
        self.assertFalse(c._no_stream)


class TestRepairContext(unittest.TestCase):
    """shieldsigner's report brief was ~426k chars, none of it trimmable, and
    its repairs overflowed the window three times; past half the budget a
    repair starts over with a small brief instead."""

    class Client:
        def __init__(self, used):
            self.cfg = dict(ar.DEFAULTS, context_tokens=196608, max_tokens=98304,
                            min_reply_tokens=24576)
            self.used = used

        def calibrated(self):
            return True

        def est_tokens(self, messages):
            return self.used

    def fresh(self):
        return [{"role": "system", "content": "s"}, {"role": "user", "content": "repair"}]

    def test_a_full_conversation_is_replaced(self):
        old = [{"role": "user", "content": "big"}]
        self.assertEqual(ar.repair_context(old, self.Client(150_000), self.fresh, "p"),
                         self.fresh())

    def test_one_with_room_carries_on(self):
        old = [{"role": "user", "content": "small"}]
        self.assertIs(ar.repair_context(old, self.Client(20_000), self.fresh, "p"), old)

    def test_phases_without_a_repair_brief_are_untouched(self):
        old = [{"role": "user", "content": "big"}]
        self.assertIs(ar.repair_context(old, self.Client(150_000), None, "p"), old)


class TestAnnouncedContinuation(unittest.TestCase):
    """The stall that actually cost a phase was not silence.

    phase3_deepdives on trezor-firmware made 72 tool calls, none of them
    write_note, and signed off with "Let me trace through the remaining leads
    systematically." The loop read that as a finished phase; findings.md was
    never written and the gate failed on a missing file after 5.0M tokens.
    """

    def setUp(self):
        self.tmp = str(ROOT / "_t2.jsonl")

    def tearDown(self):
        Path(self.tmp).unlink(missing_ok=True)

    def test_a_turn_that_announces_more_work_is_re_prompted(self):
        client = FakeClient([
            {"role": "assistant", "content":
             "Let me trace through the remaining leads systematically."},
            {"role": "assistant", "content": "Wrote findings.md. PHASE DONE"},
        ])
        text, _ = drive(client, self.tmp, "phase3_deepdives")
        self.assertIn("PHASE DONE", text)
        sent = client.seen[-1][-1]
        self.assertEqual(sent["role"], "user")
        self.assertIn("write_note", sent["content"])
        self.assertIn("PHASE DONE", sent["content"])

    def test_it_still_stops_after_one_nudge(self):
        """A model that will not say PHASE DONE must not loop forever."""
        client = FakeClient([
            {"role": "assistant", "content": "Now let me check a few more."},
            {"role": "assistant", "content": "Still working on it."},
        ])
        text, _ = drive(client, self.tmp, "p")
        self.assertEqual(text, "Still working on it.")
        self.assertEqual(len(client.seen), 2, "did not stop after one nudge")

    def test_phase_done_is_accepted_without_a_nudge(self):
        client = FakeClient([{"role": "assistant",
                              "content": "All leads resolved.\n\nPHASE DONE"}])
        _text, _ = drive(client, self.tmp, "p")
        self.assertEqual(len(client.seen), 1, "a finished phase was re-prompted")

if __name__ == "__main__":
    unittest.main(verbosity=1)
