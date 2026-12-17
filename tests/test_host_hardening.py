#!/usr/bin/env python3
"""Host-side hardening against a hostile target.

1. git runs with overrides that switch off what a repository can configure.
2. terminal control sequences in target text are shown, not acted on.
3. report.md and the notes are made safe to open.
4. notes file names are plain document names.
6. per-run token and request ceilings.
7. a rootless container engine is preferred when one is available.
"""

import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402
import defang as D                                        # noqa: E402
import sandbox as S                                       # noqa: E402
from entropy_validator import gitsafe as G                # noqa: E402

ESC = chr(0x1B)


class TestGitOverrides(unittest.TestCase):
    def test_the_command_line_switches_off_what_a_repo_can_configure(self):
        c = G.cmd(Path(tempfile.gettempdir()), "status")
        joined = " ".join(c)
        for opt in ("core.fsmonitor=false", "protocol.allow=never",
                    "protocol.https.allow=always", "credential.helper=",
                    "core.sshCommand=false", f"core.hooksPath={G.NO_HOOKS}"):
            with self.subTest(opt=opt):
                self.assertIn(opt, joined)
        self.assertLess(c.index("-C"), c.index("status"))
        self.assertFalse(Path(G.NO_HOOKS).exists())

    def test_the_environment_is_https_only_and_never_prompts(self):
        e = G.env()
        self.assertEqual(e["GIT_ALLOW_PROTOCOL"], "https")
        self.assertEqual(e["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(e["GIT_LFS_SKIP_SMUDGE"], "1")

    def test_filter_drivers_named_in_the_repo_config_are_blanked(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / ".git").mkdir()
            (Path(td) / ".git" / "config").write_text(
                '[core]\n\tbare = false\n[filter "lfs"]\n\tsmudge = placeholder\n')
            c = " ".join(G.cmd(Path(td), "status"))
            self.assertIn("filter.lfs.smudge=", c)
            self.assertIn("filter.lfs.required=false", c)

    def test_hazardous_config_keys_are_reported(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / ".git").mkdir()
            (Path(td) / ".git" / "config").write_text(
                "[core]\n\tbare = false\n\tfsmonitor = placeholder\n"
                '[remote "origin"]\n\turl = https://example.invalid/x.git\n')
            found = G.hazards(Path(td))
            self.assertEqual(found, ["core.fsmonitor ="])

    def test_an_ordinary_clone_config_has_no_hazards(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / ".git").mkdir()
            (Path(td) / ".git" / "config").write_text(
                "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n"
                '[remote "origin"]\n\turl = https://example.invalid/x.git\n'
                '[branch "main"]\n\tremote = origin\n[submodule "lib"]\n\tactive = true\n')
            self.assertEqual(G.hazards(Path(td)), [])

    def test_every_git_call_site_uses_it(self):
        for rel in ("harness/submodules.py", "harness/entropy_validator/provenance.py",
                    "harness/entropy_validator/citations.py"):
            src = (ROOT / rel).read_text(encoding="utf-8")
            with self.subTest(rel=rel):
                self.assertNotIn('["git", "-C"', src)
                self.assertIn("gitsafe.cmd(", src)


class TestTerminalControlSequences(unittest.TestCase):
    def test_escape_sequences_are_shown_not_acted_on(self):
        out = A.sanitize_terminal(f"ok {ESC}]0;title{chr(7)} {ESC}[2J done")
        self.assertNotIn(ESC, out)
        self.assertIn("^[", out)

    def test_c1_controls_too(self):
        self.assertEqual(A.sanitize_terminal("a" + chr(0x9B) + "b"), "a<U+009B>b")

    def test_tabs_newlines_and_the_spinner_carriage_return_survive(self):
        s = "\r  [phase] spinner\tframe\n"
        self.assertEqual(A.sanitize_terminal(s), s)

    def test_the_tee_applies_it_to_console_and_log(self):
        class Con(io.TextIOBase):
            encoding = "utf-8"

            def __init__(self):
                self.w = []

            def write(self, s):
                self.w.append(s)
                return len(s)
        with tempfile.TemporaryDirectory() as td:
            con, log = Con(), Path(td) / "c.log"
            tee = A.Tee(con, log)
            tee.write(f"preview {ESC}[31mred\n")
            tee.close()
            self.assertNotIn(ESC, "".join(con.w))
            self.assertNotIn(ESC, log.read_text(encoding="utf-8"))


class TestReportsAreSafeToOpen(unittest.TestCase):
    def test_images_html_and_script_links_are_inert(self):
        t = ("See ![p](https://example.invalid/p.png), <img src=x>, "
             "[c](javascript:void(0)).\n")
        new, n = D.defang_markdown(t)
        self.assertEqual(n, 3)
        self.assertNotIn("![", new)
        self.assertNotIn("<img", new)
        self.assertIn("blocked-javascript:", new)

    def test_code_is_left_exactly_as_written(self):
        t = "`<img>` and:\n```c\n#include <stdio.h>\n![x](y)\n```\n"
        self.assertEqual(D.defang_markdown(t), (t, 0))

    def test_inert_formatting_tags_stay(self):
        self.assertEqual(D.defang_markdown("a<br>b <sub>2</sub>\n")[1], 0)

    def test_idempotent(self):
        once, _ = D.defang_markdown("![a](b) <div>\n")
        self.assertEqual(D.defang_markdown(once)[1], 0)

    def test_the_run_applies_it_last(self):
        src = (ROOT / "harness" / "audit_runner.py").read_text(encoding="utf-8")
        i, j = src.index("injection.write_report_section(notes, inj_scan)"), \
            src.index("defang.defang_notes(notes)")
        self.assertLess(i, j)


class TestNotesNames(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        r = Path(self.td.name)
        self.tb = A.ToolBox(dict(A.DEFAULTS), r, r / "audit-notes-flash")

    def tearDown(self):
        self.td.cleanup()

    def test_ordinary_names_and_the_label(self):
        for n in ("report.md", "entropy.md.part", "injection-scan.json",
                  "audit-notes/umbrella-U-A.md", "audit-notes-flash/x.txt"):
            with self.subTest(n=n):
                self.assertEqual(self.tb._in_notes(n).parent, self.tb.notes)

    def test_refused(self):
        for n in ("nul", "NUL.md", "con.md", "COM1.txt", "report.md:hidden",
                  "fix_entropy.py", "run.bat", "findings/TXL-01.md",
                  "entropy.md.mixing", "../x.md", ".hidden.md"):
            with self.subTest(n=n):
                with self.assertRaises(ValueError):
                    self.tb._in_notes(n)


class TestRunBudget(unittest.TestCase):
    def client(self, **cfg):
        c = A.ChatClient.__new__(A.ChatClient)
        c.cfg = {**A.DEFAULTS, **cfg}
        c.usage = {"prompt_tokens": 0, "completion_tokens": 0}
        c.req_count = 0
        return c

    def test_under_budget_is_fine(self):
        self.client().check_budget()

    def test_each_ceiling_stops_the_run(self):
        for field, set_usage in (
                ("max_run_tokens", lambda c: c.usage.update(prompt_tokens=10)),
                ("max_run_output_tokens", lambda c: c.usage.update(completion_tokens=10)),
                ("max_run_requests", lambda c: setattr(c, "req_count", 10))):
            with self.subTest(field=field):
                c = self.client(**{field: 10})
                set_usage(c)
                with self.assertRaises(A.BudgetExceeded):
                    c.check_budget()

    def test_zero_disables_a_ceiling(self):
        c = self.client(max_run_requests=0)
        c.req_count = 10 ** 9
        c.check_budget()

    def test_the_defaults_are_twice_the_largest_run(self):
        self.assertEqual(A.DEFAULTS["max_run_tokens"], 550_000_000)
        self.assertEqual(A.DEFAULTS["max_run_requests"], 4700)
        self.assertEqual(A.DEFAULTS["max_run_output_tokens"], 10_500_000)


class TestRootlessEngineFirst(unittest.TestCase):
    def test_a_rootless_engine_wins(self):
        outs = {"docker": "linux|[\"name=seccomp\"]", "podman": "linux|[\"name=rootless\"]"}

        def run(args, timeout=0):
            r = mock.Mock()
            r.returncode, r.stdout = 0, outs[Path(args[0]).name]
            return r
        with mock.patch.object(S.shutil, "which", side_effect=lambda n: n), \
                mock.patch.object(S, "_run", side_effect=run):
            self.assertEqual(S.find_engine(), "podman")


if __name__ == "__main__":
    unittest.main(verbosity=1)
