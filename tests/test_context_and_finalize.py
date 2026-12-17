#!/usr/bin/env python3
"""Three things the flash-next pico-signer run lost time or phases to: the
prompt budget left a third of the window idle, the tool cap made the artifact
unwritable, and a server that passed Qwen's tool-call XML through as text."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402


def cfg(**kw):
    c = {"context_tokens": 262144, "max_tokens": 65536, "context_safety_margin": 0.85}
    c.update(kw)
    return c


class TestTheBudgetUsesTheWindow(unittest.TestCase):
    def test_without_the_floor_nothing_changes(self):
        self.assertEqual(A.prompt_budget_tokens(cfg()), 167116)

    def test_a_reply_floor_and_calibration_open_it_up(self):
        c = cfg(min_reply_tokens=16384)
        self.assertEqual(A.prompt_budget_tokens(c), int((262144 - 16384) * 0.85))
        self.assertEqual(A.prompt_budget_tokens(c, calibrated=True),
                         int((262144 - 16384) * 0.95))

    def client(self, **kw):
        c = A.ChatClient.__new__(A.ChatClient)
        c.cfg = cfg(**kw)
        return c

    def test_the_reply_cap_shrinks_as_the_prompt_grows(self):
        c = self.client(min_reply_tokens=16384)
        small = [{"role": "user", "content": "x" * 40_000}]          # ~10k tokens
        big = [{"role": "user", "content": "x" * 900_000}]           # ~225k tokens
        self.assertEqual(c.reply_cap(small), 65536)
        cap = c.reply_cap(big)
        self.assertGreaterEqual(cap, 16384)
        self.assertLess(cap, 65536)
        self.assertLessEqual(225_000 * 1.03 + cap, 262144)

    def test_no_floor_means_the_configured_cap(self):
        c = self.client()
        self.assertEqual(c.reply_cap([{"role": "user", "content": "x" * 900_000}]), 65536)

    def test_calibration_rises_fast_and_falls_slowly(self):
        c = self.client()
        self.assertFalse(c.calibrated())
        self.assertEqual(c.tokens_per_char(), 0.25)
        c.calibrate(100_000, 30_000)
        self.assertAlmostEqual(c.tokens_per_char(), 0.30)
        c.calibrate(100_000, 20_000)
        self.assertGreater(c.tokens_per_char(), 0.27)
        c.calibrate(1_000, 900)                                      # too small: ignored
        self.assertGreater(c.tokens_per_char(), 0.27)


class TestXmlToolCalls(unittest.TestCase):
    def test_qwen_xml_calls_are_run(self):
        text = ("<tool_call>\n<function=grep>\n<parameter=pattern>\nfoo\\s*=\n</parameter>\n"
                "<parameter=path>\nsrc\n</parameter>\n</function>\n</tool_call>\n"
                "<tool_call>\n<function=read_file>\n<parameter=path>\na.py\n</parameter>\n"
                "<parameter=start_line>\n10\n</parameter>\n</function>\n</tool_call>")
        self.assertEqual(A.parse_text_calls(text),
                         [("grep", {"pattern": "foo\\s*=", "path": "src"}),
                          ("read_file", {"path": "a.py", "start_line": 10})])

    def test_fenced_calls_still_win(self):
        text = '```tool\n{"name": "list_dir", "arguments": {"path": "."}}\n```'
        self.assertEqual(A.parse_text_calls(text), [("list_dir", {"path": "."})])


class FakeBox:
    def __init__(self):
        self.calls, self.ran = 0, []

    def dispatch(self, name, args):
        self.calls += 1
        self.ran.append(name)
        return "ok"


class TestTheCapLeavesTheArtifactWritable(unittest.TestCase):
    def test_after_the_cap_only_note_tools_run(self):
        box = FakeBox()
        self.assertEqual(A._finalizing_dispatch(box, "grep", {}, None), "ok")
        out = A._finalizing_dispatch(box, "grep", {}, 99)
        self.assertTrue(out.startswith("REFUSED"))
        self.assertEqual(A._finalizing_dispatch(box, "write_note", {}, 99), "ok")
        self.assertEqual(box.ran, ["grep", "write_note"])
        self.assertEqual(box.calls, 3)              # a refusal still counts

    def test_a_capped_conversation_can_still_write(self):
        replies = iter(
            [{"role": "assistant", "tool_calls": [
                {"id": "1", "function": {"name": "grep", "arguments": "{}"}}]}] * 3
            + [{"role": "assistant", "tool_calls": [
                {"id": "2", "function": {"name": "write_note",
                                         "arguments": json.dumps({"filename": "f.md"})}}]},
               {"role": "assistant", "content": "PHASE DONE"}])

        class Client:
            cfg = cfg(max_tool_calls_per_phase=3)
            last_note = ""

            def complete(self, messages, use_tools):
                self.tools_seen = use_tools
                msg = next(replies)
                return msg, {"mode": "native", "usage": {}, "prompt_chars": 100}

            def calibrated(self):
                return False

            def tokens_per_char(self):
                return 0.25

        box = FakeBox()
        with tempfile.TemporaryFile("w+") as log:
            final, st = A.run_conversation(Client(), box, [{"role": "user", "content": "go"}],
                                           "phase3_deepdives", log)
        self.assertIn("write_note", box.ran)
        self.assertEqual(final, "PHASE DONE")


class TestTheBreakerKnowsAMissingFile(unittest.TestCase):
    def test_gate_files(self):
        self.assertEqual(A._gate_file("phase3_deepdives"), "findings.md")
        self.assertEqual(A._gate_file("phase4_umbrella_U-E"), "umbrella-U-E.md")
        self.assertIsNone(A._gate_file("phase2_critical10"))


if __name__ == "__main__":
    unittest.main(verbosity=1)
