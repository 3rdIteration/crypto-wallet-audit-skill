#!/usr/bin/env python3
"""run_shell is read-only: search and read commands, never code.

2026-11-08: the free-form passes were caught running Python in the sandbox
(the 27b four times, Flash Next once, in their first ten minutes). The
container has no network and mounts the target noexec, but an interpreter
needs no exec bit, and the user's ruling was that even a model-written
Python one-liner is too much risk. The model traces code by reading it and
reports what it could not trace.
"""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                   # noqa: E402
import freeform as FF                                      # noqa: E402
import shellpolicy as S                                    # noqa: E402

READS = [
    "rg -n 'def sign' src",
    "sed -n '120,180p' src/a.py",
    "sed -n '/def foo/,/^def /p' a.py",
    "cd /repo && ls && wc -l src/*.py | sort -n | tail",
    "grep -rn foo src 2>/dev/null | head -20; echo ---",
    'EX="-g !x/**"; ls src $EX 2>/dev/null; echo done',
    "find . -path ./x -prune -o -name main.c -print",
    "find . -not -path './a/*' -name '*.md'",
    "cat a.py 2>&1 | head",
    "uniq -c a",
    "xxd a | head",
]

CODE = [
    "python3 -c 'print(1)'",
    "python3 - <<'EOF'\nprint(1)\nEOF",
    "cd /repo && python3 -m pytest tests",
    "awk '{print}' a",
    "perl -e 1", "node -e 1", "ruby -e 1",
    "bash x.sh", "sh -c 'ls'", "ls | sh", "env python3",
    "./build.sh", "/usr/bin/python3 a.py", "tools/mnemonic.py",
    "git log",
    "make all",
    "find . -exec cat {} ;", "find . -delete",
    "rg --pre cat x", "rg -z x",
    "sort --compress-program=sh a", "sort -o out a",
    "sed 's/x/y/e' a", "sed -i 's/a/b/' f", "sed -n 'w /tmp/x' a",
    "cat a > /tmp/x", "echo x >> f",
    "echo $(id)", "ls `id`", "diff <(ls) b",
    "xargs cat", "X=1 ls", "PATH=/tmp", "sleep 1 &", "(ls)",
    "uniq a b", "xxd -r a b",
    # binary parsers: a crafted binary that exploits one would run code
    "file a", "strings -n 8 bin", "objdump -d x.elf", "readelf -a x.elf", "nm x.o",
    "size x.elf",
]


class TestThePolicy(unittest.TestCase):
    def test_reading_and_searching_pass(self):
        for c in READS:
            with self.subTest(c=c):
                self.assertIsNone(S.check(c))

    def test_nothing_that_runs_code_or_writes_passes(self):
        for c in CODE:
            with self.subTest(c=c):
                out = S.check(c)
                self.assertIsNotNone(out)
                self.assertTrue(out.startswith("REFUSED:"))
                self.assertIn("read-only", out)

    def test_the_refusal_says_to_read_instead(self):
        self.assertIn("Read the code", S.check("python3 -c 1"))


class TestTheEnvironmentStaysPrivate(unittest.TestCase):
    """The harness's environment can hold an API key (the PR-review container
    passes it as PR_REVIEW_API_KEY): no command may read it back."""

    def test_no_expansion_of_variables_the_command_did_not_set(self):
        for c in ("echo $PR_REVIEW_API_KEY", "echo ${GITHUB_TOKEN}", 'printf %s "$HOME"',
                  "echo ${#PR_REVIEW_API_KEY}", "rg -n $SECRET src"):
            self.assertIsNotNone(S.check(c), c)

    def test_no_proc_or_sys(self):
        for c in ("cat /proc/self/environ", "cat /proc/1/environ", "ls /proc/1",
                  "rg -n x /sys/class", "xxd /proc/self/environ"):
            self.assertIsNotNone(S.check(c), c)

    def test_ordinary_searches_still_pass(self):
        for c in ('EX="-g !x"; rg -n foo $EX src', 'rg -n "foo$" src', "rg -n environment src",
                  "cat src/proc/a.c", 'rg -n "procedure" src'):
            self.assertIsNone(S.check(c), c)


class TestTheToolRefusesBeforeAnythingRuns(unittest.TestCase):
    def test_host_mode_too(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d) / "r"
            repo.mkdir()
            (repo / "a.py").write_text("x = 1\n")
            cfg = dict(A.DEFAULTS, allow_shell=True)
            tb = A.ToolBox(cfg, repo, repo / "audit-notes", skill_root=ROOT)
            tb.sandbox = None
            out = tb.dispatch("run_shell", {"command": "python3 -c \"open('pwned','w')\""})
            self.assertIn("REFUSED", out)
            self.assertFalse((repo / "pwned").exists())
            self.assertIn("x = 1", tb.dispatch("run_shell", {"command": "cat a.py"}))


class TestThePromptsSayItAndAskForUntracedCode(unittest.TestCase):
    def test_structured_phases(self):
        self.assertIn("TRACE BY READING", A.SYSTEM_PROMPT)
        self.assertIn("UNTRACED", A.SYSTEM_PROMPT)
        src = (ROOT / "harness" / "audit_runner.py").read_text(encoding="utf-8")
        self.assertIn("'### Untraced code' list", src)

    def test_freeform_and_blind_passes(self):
        for p in FF.PASSES:
            self.assertIn("Run nothing", FF.system_prompt(p))
            self.assertIn("Untraced", FF.task("pin.", 3, p))

    def test_the_template_has_the_section(self):
        t = (ROOT / "reference" / "FINDING_TEMPLATE.md").read_text(encoding="utf-8")
        self.assertIn("### Untraced code", t)
        self.assertNotIn("run_shell: python", t)

    def test_the_tool_description_says_read_only(self):
        (desc,) = [t["function"]["description"] for t in A.TOOLS
                   if t["function"]["name"] == "run_shell"]
        self.assertIn("Read-only", desc)


if __name__ == "__main__":
    unittest.main()
