#!/usr/bin/env python3
"""The report phase on seedsigner-stock (LiteLLM medium run, 2026-11-05).

Two harness flaws ended it, 4h10m into the run:

1. Its brief was 403k chars (every note, capped) and is never trimmed. The
   guard only elided tool outputs over 2000 chars; once those were gone, ~300
   small read_note results were left and nothing was eligible. ninfer's log
   shows the prompt creeping from 165k to 196k tokens over 150 requests past
   a 163k budget, until the 196,608 window refused it -- and the overflow
   retry "elided 0 more". The 60% trim target (391k chars) was below the
   brief itself, so it could never be met either.

2. The guard shows an old write_note's text as "[1,669 chars, elided by the
   harness: this call already ran -- ...]". The model copied that into new
   write_note calls three times, wrote the stub into report.md, and decided
   "the write_note append elides large content".
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402

BRIEF = 400_000


def small_reads(n, size=1500, brief=BRIEF):
    """A report phase late in life: a huge brief, then many small reads."""
    msgs = [{"role": "system", "content": "s" * 3000},
            {"role": "user", "content": "b" * brief}]
    for i in range(n):
        msgs.append({"role": "assistant", "content": f"read {i}", "tool_calls": [
            {"id": f"r{i}", "type": "function", "function": {
                "name": "read_note",
                "arguments": json.dumps({"filename": "report.md", "start_line": i,
                                         "end_line": i + 6})}}]})
        msgs.append({"role": "tool", "content": f"{i:04d}" + "x" * size})
    return msgs


class TestSmallOutputsAreTheLastResort(unittest.TestCase):
    def test_a_prompt_of_small_outputs_gets_back_under_budget(self):
        msgs = small_reads(200)
        budget = A.est_prompt_chars(msgs) - 50_000
        n = A.trim_messages(msgs, budget, int(budget * 0.6))
        self.assertGreater(n, 0)
        self.assertLessEqual(A.est_prompt_chars(msgs), budget)

    def test_the_overflow_retry_finds_something(self):
        """run_conversation's ContextOverflow path: no target, 75% of now."""
        msgs = small_reads(200)
        self.assertGreater(A.trim_messages(msgs, int(A.est_prompt_chars(msgs) * 0.75)), 0)

    def test_large_outputs_still_go_first(self):
        msgs = small_reads(40)
        msgs[5] = dict(msgs[5], content="L" * 30_000)          # one big, old
        budget = A.est_prompt_chars(msgs) - 20_000
        A.trim_messages(msgs, budget)
        self.assertEqual(msgs[5]["content"], A.ELIDE_STUB)
        small = [m for m in msgs[2:-4] if m["role"] == "tool" and m is not msgs[5]]
        self.assertTrue(all(m["content"] != A.ELIDE_STUB for m in small),
                        "small outputs were cut although the big one was enough")

    def test_outputs_under_the_floor_are_kept(self):
        msgs = small_reads(100, size=200)
        A.trim_messages(msgs, A.est_prompt_chars(msgs) - 1000)
        self.assertTrue(all(m["content"] != A.ELIDE_STUB
                            for m in msgs if m["role"] == "tool"))

    def test_the_newest_four_are_kept(self):
        msgs = small_reads(200)
        tail = [dict(m) for m in msgs[-4:]]
        A.trim_messages(msgs, 1000, 10)
        self.assertEqual(msgs[-4:], tail)


class TestTheTargetIsAShareOfTheRoom(unittest.TestCase):
    def stock(self):
        msgs = small_reads(150)
        budget = A.est_prompt_chars(msgs) - 50_000
        assert int(budget * 0.6) < BRIEF                     # the stock case
        return msgs, budget

    def test_a_brief_bigger_than_the_target_does_not_empty_the_history(self):
        msgs, budget = self.stock()
        A.trim_messages(msgs, budget, int(budget * 0.6))
        kept = [m for m in msgs[2:] if m["role"] == "tool" and m["content"] != A.ELIDE_STUB]
        # the elided calls and their stubs still cost ~290 chars a pair, so
        # the newest dozen reads survive; the plain 60% target kept none
        self.assertGreaterEqual(len(kept), 10, "the cut emptied the history")

    def test_the_cut_keeps_thirty_percent_of_the_room(self):
        msgs, budget = self.stock()
        head = A.est_prompt_chars(msgs[:2])
        A.trim_messages(msgs, budget, int(budget * 0.6))
        goal = head + int((budget - head) * 0.3)
        self.assertLessEqual(A.est_prompt_chars(msgs), goal)
        self.assertGreater(A.est_prompt_chars(msgs), goal - 5000)

    def test_a_small_brief_keeps_the_plain_target(self):
        """The cache test's numbers: the plain 60% is the binding goal."""
        msgs = small_reads(150, size=5000, brief=3000)
        budget = A.est_prompt_chars(msgs) - 50_000
        A.trim_messages(msgs, budget, int(budget * 0.6))
        self.assertLessEqual(A.est_prompt_chars(msgs), int(budget * 0.6))


class TestAnEchoedStubIsRefused(unittest.TestCase):
    STUB = ("[1,669 chars, elided by the harness: this call already ran -- "
            "read_note report.md for the file as it is now]")

    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        repo = Path(self.d.name) / "repo"
        (repo / "src").mkdir(parents=True)
        self.notes = repo / "audit-notes"
        self.notes.mkdir()
        self.tb = A.ToolBox(A.DEFAULTS, repo, self.notes)
        self.tb.dispatch("write_note", {"filename": "report.md",
                                        "content": "# Report\n\nexactly 1 hit in src/).\n"})

    def tearDown(self):
        self.d.cleanup()

    def report(self):
        return (self.notes / "report.md").read_text(encoding="utf-8")

    def test_the_stock_append(self):
        before = self.report()
        out = self.tb.dispatch("write_note", {"filename": "report.md",
                                              "append": True, "content": self.STUB})
        self.assertTrue(out.startswith("REFUSED"), out)
        self.assertIn("EARLIER calls", out)
        self.assertEqual(self.report(), before)

    def test_edit_note_may_not_add_one(self):
        out = self.tb.dispatch("edit_note", {"filename": "report.md",
                                             "old_string": "exactly 1 hit in src/).",
                                             "new_string": "exactly 1 hit.\n" + self.STUB})
        self.assertTrue(out.startswith("REFUSED"), out)

    def test_edit_note_may_remove_one(self):
        """How a stub already in a note is cleaned up."""
        (self.notes / "report.md").write_text(
            "# Report\n\nexactly 1 hit in src/).\n" + self.STUB + "\n", encoding="utf-8")
        out = self.tb.dispatch("edit_note", {"filename": "report.md",
                                             "old_string": "src/).\n" + self.STUB,
                                             "new_string": "src/).\n\n---"})
        self.assertTrue(out.startswith("OK"), out)
        self.assertNotIn("elided by the harness", self.report())

    def test_ordinary_writes_are_unaffected(self):
        out = self.tb.dispatch("write_note", {"filename": "report.md", "append": True,
                                              "content": "## Strengths\n\nchars, elided\n"})
        self.assertTrue(out.startswith("OK"), out)

    def test_the_stub_is_what_the_guard_writes(self):
        """The refusal keys on the guard's own wording: keep them in step."""
        msgs = [{"role": "system", "content": ""}, {"role": "user", "content": ""},
                {"role": "assistant", "content": "", "tool_calls": [
                    {"id": "w", "type": "function", "function": {"name": "write_note",
                     "arguments": json.dumps({"filename": "report.md",
                                              "content": "R" * 5000})}}]}]
        self.assertTrue(A._elide_note_args(msgs, 2))
        raw = msgs[2]["tool_calls"][0]["function"]["arguments"]
        self.assertRegex(json.loads(raw)["content"], A.ELIDED_ARG_RE)

    def test_an_elided_call_is_not_elided_again(self):
        msgs = [{"role": "system", "content": ""}, {"role": "user", "content": ""},
                {"role": "assistant", "content": "", "tool_calls": [
                    {"id": "w", "type": "function", "function": {"name": "write_note",
                     "arguments": json.dumps({"filename": "report.md",
                                              "content": "R" * 5000})}}]}]
        A._elide_note_args(msgs, 2)
        self.assertFalse(A._elide_note_args(msgs, 2, min_raw=0))


if __name__ == "__main__":
    unittest.main(verbosity=1)
