#!/usr/bin/env python3
"""phase6_freeform: the audit the model plans itself, after the report.

On seedsigner (2026-11-05) Qwen3.8 Flash Next, given one plain prompt in
opencode, found two allocation bugs the 25-finding structured report missed
-- and ran on the host, `git pull`ed and `pip install -e .`d the target. The
phase keeps the free hand (no runbook, its own plan, sub-agents) inside the
harness's sandbox, keeps it off the structured run's notes, checks its quotes,
and compares what it found with the report.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402
import freeform as FF                                     # noqa: E402
import pool as P                                          # noqa: E402
from entropy_validator import validate_freeform           # noqa: E402
from entropy_validator.records import Provenance          # noqa: E402

PROV = Provenance(sha="f" * 40, date="2026-11-05", origin="", dirty=False)

DECODE = "\n".join(f"line{i}" for i in range(1, 760))


def ff_report(*blocks, tail="## Done well\n\nx\n\n## Coverage\n\ny\n"):
    return "# Free-form security audit\n\nsummary\n\n## Findings\n\n" + "".join(blocks) + tail


def ff(fid, title, sev, loc, quote=""):
    return (f"## [{fid}] {title}\n- **Severity:** {sev}\n- **Location:** {loc}\n"
            f"- **Attacker:** a QR code\n- **Impact:** dos\n- **Evidence:**\n\n{quote}\n"
            f"- **Remediation:** bound it.\n\n")


STRUCTURED = ("# Report\n\n## Summary\n\n## Findings\n\n"
              "## [F-012] BC-UR seq_len unbounded\n- **Severity:** Low\n"
              "- **Location:** `src/seedsigner/helpers/ur2/fountain_decoder.py:272-276`\n\n"
              "## [U-C-3] Specter segments\n- **Severity:** Low\n"
              "- **Location:** src/seedsigner/models/decode_qr.py:667\n\n"
              "## Strengths\n\n### Design\n\n## Coverage statement\n\ntext\n")


class TestThePool(unittest.TestCase):
    def test_its_own_category_and_track(self):
        self.assertEqual(P.phase_category(FF.PHASE), "freeform")
        self.assertEqual(P.phase_track(FF.PHASE), "freeform")
        self.assertIn("freeform", P.CATEGORIES)

    def test_it_runs_last(self):
        order = ["phase0_recon", "phase1_sweeps", "phase5_report", FF.PHASE]
        self.assertEqual(P.phase_deps(order)[FF.PHASE],
                         {"phase0_recon", "phase1_sweeps", "phase5_report"})

    def test_a_freeform_backend_takes_it_and_nothing_else(self):
        order = ["phase0_recon", "phase1_sweeps", "phase5_report", FF.PHASE]
        pool = [P.Backend("27b", {"model": "27b"}, 1, ("author", "legwork", "judge"), True),
                P.Backend("flash", {"model": "flash"}, 1, ("freeform",), True)]
        ran = {}
        s = P.Scheduler(pool, order)
        done, fail = s.run(lambda ph, b, slot: ran.setdefault(ph, b.name) and {})
        self.assertIsNone(fail)
        self.assertEqual(ran[FF.PHASE], "flash")
        self.assertTrue(all(b == "27b" for ph, b in ran.items() if ph != FF.PHASE))

    def test_a_backend_with_no_categories_serves_it(self):
        """One model and freeform_phase on: no config change needed."""
        b = P.build_pool({"model": "m"}, ROOT)
        P.check_coverage(b, [FF.PHASE])

    def test_structured_only_backends_leave_it_unserved(self):
        pool = [P.Backend("27b", {}, 1, ("author", "legwork", "judge"), True)]
        with self.assertRaises(ValueError):
            P.check_coverage(pool, ["phase0_recon", FF.PHASE])

    def test_an_older_pool_falls_back_to_its_author(self):
        """On by default, so a pool listing only the three old categories
        must still start: the author backend takes the pass."""
        pool = [P.Backend("27b", {}, 1, ("legwork",), True),
                P.Backend("ds", {}, 1, ("author", "judge"), True)]
        phases = ["phase0_recon", "phase5_report", FF.PHASE]
        ov, note = P.freeform_fallback(pool, phases, None)
        self.assertIn("author backend", note)
        P.check_coverage(pool, phases, ov)
        self.assertEqual(P.phase_category(FF.PHASE, ov), "author")

    def test_no_fallback_when_something_serves_it_or_it_is_placed(self):
        phases = [FF.PHASE]
        served = [P.Backend("f", {}, 1, ("freeform",), True)]
        self.assertEqual(P.freeform_fallback(served, phases, None), (None, None))
        placed = {"phase6_*": "judge"}
        old = [P.Backend("j", {}, 1, ("judge",), True)]
        self.assertEqual(P.freeform_fallback(old, phases, placed), (placed, None))
        self.assertEqual(P.freeform_fallback(old, ["phase0_recon"], None), (None, None))


class TestTheReport(unittest.TestCase):
    def test_parse(self):
        t = ff_report(ff("FF-001", "zlib bomb", "Medium", "src/seedsigner/models/decode_qr.py:749"),
                      ff("FF-002", "Policy list", "**High**", "`src/seedsigner/models/decode_qr.py:582-590`"))
        items = FF.parse(t)
        self.assertEqual([i.fid for i in items], ["FF-001", "FF-002"])
        self.assertEqual(items[1].severity, "High")
        self.assertEqual(items[1].locations[0], ("src/seedsigner/models/decode_qr.py", 582, 590))

    def test_a_quote_caption_is_a_location_too(self):
        q = "```python src/a.py:10-12\nx\ny\nz\n```\n"
        it = FF.parse(ff_report(ff("FF-001", "t", "Low", "see below", q)))[0]
        self.assertIn(("src/a.py", 10, 12), it.locations)

    def test_a_quoted_heading_does_not_end_a_finding(self):
        q = "```markdown README.md:1-2\n## Not a heading\n- **Severity:** Info\n```\n"
        t = ff_report(ff("FF-001", "t", "Low", "src/a.py:3", q))
        self.assertEqual(FF.parse(t)[0].severity, "Low")

    def test_structure(self):
        self.assertFalse(FF.check_structure("(audit-notes/freeform-report.md does not exist yet)")[0])
        self.assertTrue(FF.check_structure(ff_report(tail="No findings.\n"))[0])
        ok, why = FF.check_structure(ff_report(ff("FF-001", "t", "Severe", "nowhere")))
        self.assertFalse(ok)
        self.assertIn("FF-001 lacks Severity and Location", why)
        self.assertFalse(FF.check_structure("# Free-form security audit\n\nall good\n")[0])

    def test_compare_by_cited_code(self):
        t = ff_report(
            ff("FF-001", "seq_len", "High", "src/seedsigner/helpers/ur2/fountain_decoder.py:274"),
            ff("FF-002", "zlib", "Medium", "src/seedsigner/models/decode_qr.py:749"),
            ff("FF-003", "segments", "High", "seedsigner/models/decode_qr.py:669"))
        pairs = FF.compare(FF.parse(t), FF.parse_report(STRUCTURED))
        self.assertEqual([m for _i, m in pairs], [["F-012"], [], ["U-C-3"]])

    def test_the_section_names_what_only_it_found(self):
        t = ff_report(ff("FF-001", "zlib", "Medium", "src/seedsigner/models/decode_qr.py:749"),
                      ff("FF-002", "seq_len", "High",
                         "src/seedsigner/helpers/ur2/fountain_decoder.py:274"))
        s = FF.section(t, STRUCTURED, "Qwen3.8 Flash Next")
        self.assertIn("by Qwen3.8 Flash Next", s)
        self.assertIn("2 finding(s) (1 High, 1 Medium); 1 cite code that no finding above cites.", s)
        self.assertIn("| FF-001 | Medium | zlib | `src/seedsigner/models/decode_qr.py:749` | **none** |", s)
        self.assertIn("| F-012 |", s)

    def test_write_report_section_replaces_its_own(self):
        with tempfile.TemporaryDirectory() as d:
            n = Path(d)
            (n / "report.md").write_text(STRUCTURED, encoding="utf-8")
            self.assertFalse(FF.write_report_section(n))           # no free-form report
            (n / FF.REPORT).write_text(ff_report(ff("FF-001", "a", "Low", "x.py:1")),
                                       encoding="utf-8")
            self.assertTrue(FF.write_report_section(n))
            (n / FF.REPORT).write_text(ff_report(ff("FF-001", "b", "Low", "x.py:1")),
                                       encoding="utf-8")
            self.assertTrue(FF.write_report_section(n))
            t = (n / "report.md").read_text(encoding="utf-8")
            self.assertEqual(t.count(FF.SECTION_HEADING), 1)
            self.assertIn("| FF-001 | Low | b |", t)
            self.assertTrue(t.startswith(STRUCTURED.rstrip("\n")))


class TestItsQuotesAreChecked(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.repo = Path(self.d.name)
        f = self.repo / "src/seedsigner/models/decode_qr.py"
        f.parent.mkdir(parents=True)
        f.write_text(DECODE + "\n", encoding="utf-8")

    def tearDown(self):
        self.d.cleanup()

    def test_a_true_quote_passes(self):
        q = "```python src/seedsigner/models/decode_qr.py:749-750\nline749\nline750\n```\n"
        res = validate_freeform(ff_report(ff("FF-001", "t", "Low",
                                             "src/seedsigner/models/decode_qr.py:749", q)),
                                self.repo, PROV)
        self.assertTrue(res.ok, res.gate_text())
        self.assertGreater(res.derived["citations_checked"], 0)

    def test_a_wrong_quote_fails(self):
        q = "```python src/seedsigner/models/decode_qr.py:749-750\nz.decompress(rv)\nline750\n```\n"
        res = validate_freeform(ff_report(ff("FF-001", "t", "Low",
                                             "src/seedsigner/models/decode_qr.py:749", q)),
                                self.repo, PROV)
        self.assertFalse(res.ok)
        self.assertEqual(res.record_name, "freeform-validation.json")

    def test_runbook_rules_do_not_apply(self):
        """No Attacker/Impact vocabulary, no Follow-through: not its rules."""
        t = ff_report(ff("FF-001", "t", "High", "src/seedsigner/models/decode_qr.py:749"))
        self.assertTrue(validate_freeform(t, self.repo, PROV).ok)


class TestTheToolsAreScoped(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        repo = Path(self.d.name) / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
        self.notes = repo / "audit-notes"
        self.notes.mkdir()
        (self.notes / "report.md").write_text("# the structured report\n", encoding="utf-8")
        self.tb = A.ToolBox(A.DEFAULTS, repo, self.notes, skill_root=ROOT)
        self.tb.freeform_pass = True

    def tearDown(self):
        self.d.cleanup()

    def call(self, name, **args):
        return self.tb.dispatch(name, args)

    def test_its_own_notes_work(self):
        self.assertTrue(self.call("write_note", filename=FF.REPORT, content="# r").startswith("OK"))
        self.assertIn("# r", self.call("read_note", filename=f"audit-notes/{FF.REPORT}"))
        self.assertTrue(self.call("write_note", filename="freeform-scratch.md",
                                  content="s").startswith("OK"))

    def test_the_structured_notes_are_refused(self):
        for out in (self.call("read_note", filename="report.md"),
                    self.call("write_note", filename="findings.md", content="x"),
                    self.call("edit_note", filename="report.md", old_string="the",
                              new_string="a"),
                    self.call("read_file", path="audit-notes/report.md"),
                    self.call("list_dir", path="audit-notes"),
                    self.call("run_shell", command="cat /repo/audit-notes/report.md")):
            self.assertIn("independent of the structured audit", out)
        self.assertEqual((self.notes / "report.md").read_text(encoding="utf-8"),
                         "# the structured report\n")

    def test_an_exclusion_glob_is_not_a_read(self):
        self.assertIsNone(A.NOTES_LABEL_RE.search("rg -g '!audit-notes*' foo"))

    def test_the_runbook_is_refused(self):
        self.assertIn("without the skill's runbook",
                      self.call("read_file", path="skill/runbook/RUNBOOK.md"))

    def test_the_target_is_readable(self):
        self.assertIn("x = 1", self.call("read_file", path="src/a.py"))

    def test_a_normal_phase_is_unaffected(self):
        self.tb.freeform_pass = False
        self.assertIn("structured report", self.call("read_note", filename="report.md"))

    def test_explore_needs_the_pass(self):
        self.assertIn("only available in the free-form and comment-blind passes",
                      self.call("explore", task="x"))
        self.tb.explorer = lambda tasks: " + ".join(f"report on {t}" for t in tasks)
        self.assertIn("report on look at a.py", self.call("explore", task="look at a.py"))
        self.assertEqual(self.call("explore", tasks=["a", "b"]), "report on a + report on b")
        self.assertIn("needs tasks", self.call("explore", tasks=[]))

    def test_an_explorer_has_only_the_read_only_tools(self):
        self.tb.allowed_tools = FF.EXPLORER_TOOL_NAMES
        self.assertIn("not available here", self.call("write_note", filename=FF.REPORT,
                                                      content="x"))
        self.assertIn("not available here", self.call("explore", task="x"))
        self.assertIn("x = 1", self.call("read_file", path="src/a.py"))

    def test_a_fatal_api_error_in_an_explorer_stops_the_run(self):
        def boom(task):
            raise A.FatalAPIError("backend gone")
        self.tb.explorer = boom
        with self.assertRaises(A.FatalAPIError):
            self.call("explore", task="x")


class FakeClient:
    def __init__(self, script):
        self.script, self.seen, self.cfg = list(script), [], dict(A.DEFAULTS)

    def complete(self, messages, use_tools=True):
        self.seen.append((list(messages), use_tools))
        msg = dict(self.script.pop(0) if self.script else {"role": "assistant", "content": ""})
        return msg, {"mode": "native", "usage": {}, "prompt_chars": 100,
                     "finish_reason": "stop"}


class Box:
    calls = 0

    def dispatch(self, name, args):
        self.calls += 1
        return "ok"


def call(i):
    return {"role": "assistant", "content": "", "tool_calls": [
        {"id": f"c{i}", "type": "function",
         "function": {"name": "grep", "arguments": json.dumps({"pattern": "x"})}}]}


class TestAnExplorerConversation(unittest.TestCase):
    def run_it(self, client, **kw):
        with tempfile.TemporaryDirectory() as d:
            with open(Path(d) / "log.jsonl", "w", encoding="utf-8") as log:
                return A.run_conversation(client, Box(), [{"role": "user", "content": "go"}],
                                          "phase6_freeform/explore-1", log, explorer=True, **kw)

    def test_its_final_message_is_the_report(self):
        text, st = self.run_it(FakeClient([call(1), {"role": "assistant",
                                                     "content": "FINDING x\nPHASE DONE"}]))
        self.assertIn("FINDING x", text)
        self.assertEqual(st["tool_calls"], 1)

    def test_a_stall_asks_for_the_report_not_a_write_note(self):
        c = FakeClient([{"role": "assistant", "content": "let me look further"},
                        {"role": "assistant", "content": "report\nPHASE DONE"}])
        self.run_it(c)
        nudge = c.seen[-1][0][-1]["content"]
        self.assertIn("report to the lead auditor", nudge)
        self.assertNotIn("write_note", nudge)

    def test_its_own_budget_ends_it_with_a_report(self):
        # three calls spend the budget; the next request is the no-tools close
        c = FakeClient([call(i) for i in range(3)] + [{"role": "assistant",
                                                       "content": "partial report"}])
        text, st = self.run_it(c, max_calls=3)
        self.assertEqual(text, "partial report")
        self.assertEqual(st["tool_calls"], 3)
        self.assertFalse(c.seen[-1][1], "the closing request must have no tools")


class TestTheBrief(unittest.TestCase):
    def test_no_runbook_and_no_pull(self):
        t = FF.task("The tree is pinned at commit abc.", 6)
        self.assertIn("nothing to pull", t)
        self.assertIn("at most 6 sub-agents", t)
        self.assertIn("tasks=[...]", t)
        self.assertIn("## [FF-001] <title>", t)
        self.assertNotIn("RUNBOOK", t + FF.system_prompt())

    def test_the_depth_nudge_asks_for_breadth_not_a_defect(self):
        """It may not steer: no defect class, no file, just 'what have you
        not traced'."""
        t = FF.depth_nudge(1, 3)
        self.assertIn("at least 2 more", t)
        self.assertIn(f"audit-notes/{FF.REPORT}", t)
        for steer in ("allocat", "zlib", "decompress", "overflow", "decode_qr", "psbt"):
            self.assertNotIn(steer, t.lower())
        self.assertIn("blind-report.md", FF.depth_nudge(0, 3, FF.BLIND))
        self.assertEqual(A.DEFAULTS["freeform_min_explorers"], 3)

    def test_the_phase_is_on_by_default(self):
        self.assertTrue(A.DEFAULTS["freeform_phase"])


if __name__ == "__main__":
    unittest.main()
