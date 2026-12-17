#!/usr/bin/env python3
"""Trim the context in one cut, so the prefix cache survives.

trim_messages elided the OLDEST large tool output, just after the brief, and
only enough to fit. That edits the prompt near its start, so the next request
misses the server's prefix cache on nearly the whole context -- and the next
tool result went over budget again, so once a phase reached the cap almost
every request re-read everything. flash on pico-signer elided 151 times in
twelve phases; 27b on specter-diy, 83.

Measured here as what the cache sees: the number of requests whose prompt
prefix changed.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402

TOOL = 5000          # chars per tool output: well over the 2000-char floor


def convo(n_tools):
    msgs = [{"role": "system", "content": "s" * 3000},
            {"role": "user", "content": "brief " * 500}]
    for i in range(n_tools):
        msgs.append({"role": "assistant", "content": f"call {i}"})
        msgs.append({"role": "tool", "content": f"{i:04d}" + "x" * TOOL})
    return msgs


def prefix_breaks(target_ratio, steps=60, budget=60_000):
    """Grow a conversation one tool result per request; count the requests
    whose prompt differs from the previous one before its new tail."""
    msgs = convo(8)
    sent = None
    breaks = 0
    for i in range(steps):
        msgs.append({"role": "assistant", "content": f"step {i}"})
        msgs.append({"role": "tool", "content": f"s{i:03d}" + "y" * TOOL})
        target = None if target_ratio is None else int(budget * target_ratio)
        A.trim_messages(msgs, budget, target)
        now = [m["content"] for m in msgs]
        if sent is not None and now[:len(sent)] != sent:
            breaks += 1
        sent = now
    return breaks


class TestTheCacheSurvives(unittest.TestCase):
    def test_the_old_behaviour_breaks_the_prefix_on_most_requests(self):
        """The failure being fixed, so the comparison below means something."""
        self.assertGreater(prefix_breaks(None), 40)

    def test_one_cut_breaks_it_rarely(self):
        old, new = prefix_breaks(None), prefix_breaks(0.6)
        self.assertLess(new * 5, old, (old, new))

    def test_after_a_cut_the_prompt_is_at_the_target(self):
        msgs = convo(30)
        budget = A.est_prompt_chars(msgs) - 1000
        A.trim_messages(msgs, budget, int(budget * 0.6))
        self.assertLessEqual(A.est_prompt_chars(msgs), int(budget * 0.6))



class TestTheModelsOwnNotesGoFirst(unittest.TestCase):
    """A write_note's text is on disk; a tool output has to be re-run.

    shieldsigner's report phase held all 160 KB of report.md as write_note
    arguments, which the guard never touched, and overflowed the window.
    """

    def convo(self):
        import json
        msgs = convo(4)
        msgs.append({"role": "assistant", "content": "", "tool_calls": [
            {"id": "w1", "type": "function", "function": {"name": "write_note", "arguments":
                json.dumps({"filename": "report.md", "content": "R" * 40000})}}]})
        msgs.append({"role": "tool", "content": "written"})
        msgs += [{"role": "user", "content": "go on"}] * 4
        return msgs

    def test_note_arguments_are_elided_before_tool_outputs(self):
        import json
        msgs = self.convo()
        A.trim_messages(msgs, A.est_prompt_chars(msgs) - 10000)
        args = json.loads(msgs[10]["tool_calls"][0]["function"]["arguments"])
        self.assertEqual(args["filename"], "report.md")
        self.assertIn("read_note report.md", args["content"])
        # the evidence the model read is still there
        self.assertTrue(all(m["content"] != A.ELIDE_STUB for m in msgs if m["role"] == "tool"))

    def test_the_rest_is_unchanged_when_notes_are_enough(self):
        msgs = self.convo()
        before = [m.get("content") for m in msgs]
        A.trim_messages(msgs, A.est_prompt_chars(msgs) - 10000)
        self.assertEqual([m.get("content") for m in msgs], before)


class TestWhatItMustNotChange(unittest.TestCase):
    def test_under_budget_nothing_is_touched(self):
        msgs = convo(5)
        before = [dict(m) for m in msgs]
        self.assertEqual(A.trim_messages(msgs, 10**9, 10), 0)
        self.assertEqual(msgs, before)

    def test_system_brief_and_last_four_are_kept(self):
        msgs = convo(30)
        head, tail = [dict(m) for m in msgs[:2]], [dict(m) for m in msgs[-4:]]
        A.trim_messages(msgs, 1000, 10)
        self.assertEqual(msgs[:2], head)
        self.assertEqual(msgs[-4:], tail)

    def test_without_a_target_it_behaves_as_before(self):
        msgs = convo(30)
        budget = A.est_prompt_chars(msgs) - 1000
        self.assertEqual(A.trim_messages(msgs, budget), 1)

    def test_a_target_above_the_budget_is_clamped(self):
        msgs = convo(30)
        budget = A.est_prompt_chars(msgs) - 1000
        A.trim_messages(msgs, budget, budget * 10)
        self.assertLessEqual(A.est_prompt_chars(msgs), budget)

    def test_the_default_is_sixty_percent(self):
        self.assertEqual(A.DEFAULTS["context_trim_target"], 0.6)


class TestCacheAccounting(unittest.TestCase):
    """The hit rate decides both cost (DeepSeek bills a hit at 1/50 of a
    miss) and speed on a local backend, and the stats used to drop it."""

    def test_deepseek(self):
        u = {"prompt_tokens": 296, "prompt_cache_hit_tokens": 128,
             "prompt_cache_miss_tokens": 168,
             "prompt_tokens_details": {"cached_tokens": 128},
             "completion_tokens_details": {"reasoning_tokens": 458}}
        self.assertEqual(A.usage_extras(u), (128, 458))

    def test_openai_shape(self):
        self.assertEqual(A.usage_extras(
            {"prompt_tokens_details": {"cached_tokens": 900}}), (900, 0))

    def test_anthropic_shape(self):
        self.assertEqual(A.usage_extras({"cache_read_input_tokens": 77}), (77, 0))

    def test_a_backend_that_reports_nothing(self):
        self.assertEqual(A.usage_extras({}), (0, 0))
        self.assertEqual(A.usage_extras(None), (0, 0))

    def test_an_explicit_zero_is_not_overridden(self):
        """DeepSeek's own field wins even at 0: a miss is a miss."""
        u = {"prompt_cache_hit_tokens": 0,
             "prompt_tokens_details": {"cached_tokens": 5}}
        self.assertEqual(A.usage_extras(u)[0], 0)


class TestThePromptBudgetLeavesRoomForTheReply(unittest.TestCase):
    """context_tokens is the model's real limit and the reply shares it. The
    guard used to admit 222k of prompt on a 262k model with a 65k reply cap."""

    def cfg(self, ctx, reply, margin=0.85):
        return {"context_tokens": ctx, "max_tokens": reply,
                "context_safety_margin": margin}

    def test_prompt_plus_a_full_reply_fits_the_model(self):
        for ctx, reply in ((262144, 65536), (1048576, 65536), (131072, 32768)):
            pb = A.prompt_budget_tokens(self.cfg(ctx, reply))
            self.assertLessEqual(pb + reply, ctx, (ctx, reply))

    def test_the_qwen_numbers(self):
        self.assertEqual(A.prompt_budget_tokens(self.cfg(262144, 65536)), 167116)

    def test_no_reply_cap_reserves_nothing(self):
        """max_tokens 0 is the DEFAULTS value: behaviour there is unchanged."""
        self.assertEqual(A.prompt_budget_tokens(self.cfg(131072, 0)),
                         int(131072 * 0.85))

    def test_a_reply_cap_that_fills_the_window_is_refused(self):
        with self.assertRaises(ValueError):
            A.prompt_budget_tokens(self.cfg(65536, 65536))

    def test_run_conversation_uses_it(self):
        src = (ROOT / "harness" / "audit_runner.py").read_text(encoding="utf-8")
        self.assertIn("b = int(prompt_budget_tokens(client.cfg, bool(cal and cal()))", src)


if __name__ == "__main__":
    unittest.main(verbosity=1)
