#!/usr/bin/env python3
"""Diff review: planning a change into groups, the gates, and a run against a
fake model server on a two-commit repo."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))
sys.path.insert(0, str(ROOT / "tests"))

import diff_review as DR                                  # noqa: E402
from test_pool_runner import fake_server                  # noqa: E402

SIGN_A = """int check_pin(int tries) {
    if (tries > 3) {
        return -1;
    }
    return 0;
}
"""
SIGN_B = """int check_pin(int tries) {
    return 0;
}

int sign_tx(const char *tx) {
    return check_pin(0);
}
"""


def run_git(repo, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                    "-c", "commit.gpgsign=false", *args],
                   cwd=repo, check=True, capture_output=True)


def make_repo(root: Path) -> Path:
    repo = root / "demo"
    (repo / "src").mkdir(parents=True)
    run_git(repo, "init", "-q", "-b", "main")
    (repo / "src" / "sign.c").write_text(SIGN_A)
    (repo / "src" / "old_helper.c").write_text("int helper(void) { return 1; }\n")
    run_git(repo, "add", "-A")
    run_git(repo, "commit", "-q", "-m", "first")
    (repo / "src" / "sign.c").write_text(SIGN_B)
    (repo / "src" / "old_helper.c").unlink()
    (repo / "docs").mkdir()
    (repo / "docs" / "notes.md").write_text("# notes\n")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_sign.py").write_text("assert True\n")
    (repo / "src" / "translations").mkdir()
    (repo / "src" / "translations" / "de.py").write_text("T = {}\n")
    run_git(repo, "add", "-A")
    run_git(repo, "commit", "-q", "-m", "Drop the PIN retry limit")
    return repo


def fenced(obj):
    return "Done.\n```json\n" + json.dumps(obj) + "\n```\nPHASE DONE"


class Args:
    path = None
    include_tests = include_docs = security_only = False
    group_files, group_chars = 6, 60000


class TestPlan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        cls.repo = make_repo(Path(cls.td.name))

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def test_a_single_commit_is_its_parent_to_it(self):
        a, b = DR.parse_range(self.repo, "HEAD")
        self.assertEqual(a, DR.resolve(self.repo, "HEAD~1"))
        self.assertEqual(b, DR.resolve(self.repo, "HEAD"))
        self.assertEqual(DR.parse_range(self.repo, "HEAD~1..HEAD"), (a, b))

    def test_docs_tests_and_translations_are_listed_not_reviewed(self):
        a, b = DR.parse_range(self.repo, "HEAD")
        p = DR.plan(self.repo, a, b, Args())
        reviewed = [r["path"] for g in p["groups"] for r in g]
        self.assertEqual(sorted(reviewed), ["src/old_helper.c", "src/sign.c"])
        why = {s["path"]: s["why"] for s in p["skipped"]}
        self.assertEqual(why["docs/notes.md"], "documentation or asset")
        self.assertEqual(why["tests/test_sign.py"], "test code")
        self.assertEqual(why["src/translations/de.py"], "translations")

    def test_a_deleted_file_is_reviewed(self):
        # removing code can remove a check; the old version is what is read
        a, b = DR.parse_range(self.repo, "HEAD")
        rows = {r["path"]: r for r in DR.changed_files(self.repo, a, b)}
        self.assertEqual(rows["src/old_helper.c"]["status"], "D")
        self.assertEqual(rows["src/sign.c"]["deleted"], 3)

    def test_functions_come_from_headers_and_new_definitions(self):
        a, b = DR.parse_range(self.repo, "HEAD")
        row = next(r for r in DR.changed_files(self.repo, a, b) if r["path"] == "src/sign.c")
        fns = DR.touched_functions(DR.file_diff(self.repo, a, b, row, context=0))
        self.assertIn("check_pin", fns)
        self.assertIn("sign_tx", fns)

    def test_groups_are_bounded(self):
        rows = [{"path": f"src/f{i}.c", "tag": "code", "diff": "x" * 100} for i in range(9)]
        sizes = [len(g) for g in DR.make_groups(rows, max_files=4)]
        self.assertEqual(sizes, [4, 4, 1])
        big = [{"path": "src/a.c", "tag": "code", "diff": "x" * 50},
               {"path": "src/b.c", "tag": "code", "diff": "x" * 500}]
        self.assertEqual([len(g) for g in DR.make_groups(big, max_chars=300)], [1, 1])

    def test_security_directories_come_first(self):
        rows = [{"path": "app/ui.c", "tag": "code", "diff": ""},
                {"path": "crypto/sign.c", "tag": "security", "diff": ""}]
        self.assertEqual(DR.make_groups(rows)[0][0]["path"], "crypto/sign.c")

    def test_wallet_logic_paths_are_security(self):
        row = {"path": "src/rust/bitbox02-rust/src/hww/api/bitcoin/policies.rs",
               "submodule": False, "binary": False, "status": "M"}
        self.assertEqual(DR.classify(row), "security")


class TestOldFiles(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def test_old_files_get_the_line_endings_the_tree_has(self):
        # under core.autocrlf git archive writes CRLF; the old copy must match,
        # or every line of an unchanged file reads as rewritten
        repo = self.root / "crlf"
        repo.mkdir()
        run_git(repo, "init", "-q", "-b", "main")
        run_git(repo, "config", "core.autocrlf", "true")
        (repo / "a.py").write_bytes(b"x = 1\ny = 2\n")
        (repo / "b.py").write_bytes(b"z = 1\n")
        run_git(repo, "add", "-A")
        run_git(repo, "commit", "-q", "-m", "one")
        (repo / "b.py").write_bytes(b"z = 2\n")
        run_git(repo, "commit", "-q", "-am", "two")
        a, b = DR.parse_range(repo, "HEAD")
        tree = DR.bench.materialize(repo, "crlf", b, self.root / "cache")
        out = self.root / "out"
        rows = DR.changed_files(repo, a, b)
        self.assertEqual(DR.write_before(repo, a, rows, out), 1)
        old = (out / "before" / "b.py").read_bytes()
        self.assertEqual(old.endswith(b"\r\n"), (tree / "b.py").read_bytes().endswith(b"\r\n"))

    def test_one_commit_extracted_from_several_threads_at_once(self):
        import threading
        repo = make_repo(self.root)
        b = DR.resolve(repo, "HEAD")
        errs, trees = [], []

        def go():
            try:
                trees.append(DR.bench.materialize(repo, "demo", b, self.root / "cache"))
            except Exception as e:
                errs.append(e)
        ts = [threading.Thread(target=go) for _ in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(60)
        self.assertEqual(errs, [])
        self.assertEqual(len(set(trees)), 1)
        self.assertTrue((trees[0] / "src" / "sign.c").exists())

    def test_grep_reaches_the_old_files_but_not_by_default(self):
        tree = self.root / "tree"
        (tree / "src").mkdir(parents=True)
        (tree / "src" / "p.py").write_text("fee = outputs - inputs\n")
        notes = self.root / "run"
        (notes / "before" / "src").mkdir(parents=True)
        (notes / "before" / "src" / "p.py").write_text("fee = inputs - outputs\n")
        cfg = dict(DR.AR.DEFAULTS)
        cfg.update({"allow_shell": False, "injection_scan": False})
        tb = DR.build_toolbox(cfg, tree, notes, shell=False)
        hits = tb._t_grep("fee", path="audit-notes/before")
        self.assertIn("audit-notes/before/src/p.py", hits)
        self.assertIn("inputs - outputs", hits)
        default = tb._t_grep("fee")
        self.assertIn("src/p.py", default)
        self.assertNotIn("before", default)
        tb._rg = None                                    # the Python fallback too
        self.assertIn("audit-notes/before/src/p.py", tb._t_grep("fee", path="audit-notes/before"))


class TestGates(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.notes = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def test_clean_needs_only_the_answer(self):
        ok, why, ans = DR.group_gate(self.notes, "g01", fenced({"verdict": "CLEAN"}), False)
        self.assertTrue(ok, why)

    def test_no_answer_block(self):
        ok, why, _ = DR.group_gate(self.notes, "g01", "PHASE DONE", False)
        self.assertFalse(ok)
        self.assertIn("answer block", why)

    def test_defect_needs_its_findings_file(self):
        ok, why, ans = DR.group_gate(self.notes, "g01", fenced(
            {"verdict": "DEFECT", "findings": ["F-G01-1"]}), False)
        self.assertFalse(ok)
        self.assertIn("findings-g01.md", why)
        self.assertEqual(ans["verdict"], "DEFECT")

    def test_listed_findings_must_exist(self):
        (self.notes / "findings-g01.md").write_text("## [F-G01-1] PIN limit removed\n\nbody\n")
        ok, why, _ = DR.group_gate(self.notes, "g01", fenced(
            {"verdict": "DEFECT", "findings": ["F-G01-2"]}), False)
        self.assertFalse(ok)
        self.assertIn("F-G01-2", why)

    def test_clean_with_findings_is_contradictory(self):
        (self.notes / "findings-g01.md").write_text("## [F-G01-1] PIN limit removed\n\nbody\n")
        ok, why, _ = DR.group_gate(self.notes, "g01", fenced({"verdict": "CLEAN"}), False)
        self.assertFalse(ok)
        self.assertIn("verdict CLEAN", why)

    def test_prior_findings_need_a_status(self):
        ok, why, _ = DR.group_gate(self.notes, "g01", fenced({"verdict": "CLEAN"}), True)
        self.assertFalse(ok)
        self.assertIn("prior_findings", why)

    def test_context_note_sections_and_files(self):
        groups = [[{"path": "src/sign.c"}]]
        ok, why = DR.context_gate(self.notes, groups)
        self.assertFalse(ok)
        (self.notes / DR.CONTEXT_NOTE).write_text(
            "## Target and trust boundaries\n## Changed functions and their callers\n"
            "## Build and shipping\n## Review focus\n")
        ok, why = DR.context_gate(self.notes, groups)
        self.assertFalse(ok)
        self.assertIn("sign.c", why)
        with open(self.notes / DR.CONTEXT_NOTE, "a") as f:
            f.write("sign.c: check_pin, called from sign_tx\n")
        self.assertTrue(DR.context_gate(self.notes, groups)[0])


class TestPrior(unittest.TestCase):
    def test_only_findings_naming_the_files(self):
        text = ("## [F-001] Retry limit\n**Location:** src/sign.c:2\n\n"
                "## [F-002] Unrelated\n**Location:** src/usb.c:9\n")
        got = DR.prior_findings_for(text, ["src/sign.c"])
        self.assertIn("F-001", got)
        self.assertNotIn("F-002", got)

    def test_a_generic_basename_alone_does_not_match(self):
        text = "## [F-001] X\n**Location:** other/main.c:2\n"
        self.assertEqual(DR.prior_findings_for(text, ["src/main.c"]), "")


class TestRun(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        self.repo = make_repo(self.dir)
        self.srv, self.seen = fake_server()
        self.cfg = self.dir / "config.json"
        self.cfg.write_text(json.dumps({
            "base_url": f"http://127.0.0.1:{self.srv.server_address[1]}/v1",
            "api_key": "test", "model": "fake", "stream": False,
            "max_retries": 1, "request_timeout": 30, "gate_retries": 1,
            "notes_root": "in-repo"}))

    def tearDown(self):
        self.srv.shutdown()
        self.td.cleanup()

    def run_review(self, *extra):
        return DR.main(["--repo", str(self.repo), "--config", str(self.cfg), "--no-shell",
                        "--cache-dir", str(self.dir / "cache"), *extra])

    def test_a_clean_review_records_the_last_commit(self):
        self.srv.RequestHandlerClass.reply = fenced(
            {"verdict": "CLEAN", "change_effect": "neutral", "evidence": ["src/sign.c:1"],
             "reason": "fine"})
        # a stack profile from an earlier audit stands in for the context pass
        (self.repo / "audit-notes").mkdir()
        (self.repo / "audit-notes" / "stack-profile.md").write_text("## Platform\nC firmware\n")
        rc = self.run_review("--commit", "HEAD")
        self.assertEqual(rc, 0)
        a, b = DR.parse_range(self.repo, "HEAD")
        out = self.repo / "audit-notes" / "diff-reviews" / f"{a[:12]}..{b[:12]}"
        doc = json.loads((out / "results.json").read_text(encoding="utf-8"))
        self.assertEqual([g["verdict"] for g in doc["groups"]], ["CLEAN"])
        self.assertEqual(doc["context_source"], "earlier audit's stack-profile.md")
        self.assertIn("docs/notes.md", [s["path"] for s in doc["skipped"]])
        # the old version is readable beside the new tree, the new tree is B
        self.assertEqual((out / "before" / "src" / "sign.c").read_text(), SIGN_A)
        self.assertIn("No confirmed findings", (out / "findings.md").read_text())
        self.assertIn("CLEAN", (out / "diff-review.md").read_text())
        state = json.loads((self.repo / "audit-notes" / DR.STATE_NAME).read_text())
        self.assertEqual(state["last_reviewed"], b)
        # and the next run starts there: nothing new yet
        self.assertEqual(self.run_review("--since-last"), 0)

    def test_an_unbacked_defect_is_kept_but_not_recorded(self):
        self.srv.RequestHandlerClass.reply = fenced(
            {"verdict": "DEFECT", "findings": ["F-G01-1"], "reason": "limit removed"})
        rc = self.run_review("--commit", "HEAD", "--context", "never")
        a, b = DR.parse_range(self.repo, "HEAD")
        out = self.repo / "audit-notes" / "diff-reviews" / f"{a[:12]}..{b[:12]}"
        doc = json.loads((out / "results.json").read_text(encoding="utf-8"))
        g = doc["groups"][0]
        self.assertEqual(g["verdict"], "DEFECT")
        self.assertFalse(g["gate_ok"])
        self.assertIn("findings-g01.md", g["gate_why"])
        # an answered group counts, even with its findings unproven
        self.assertEqual(rc, 0)

    def test_the_context_pass_runs_without_an_earlier_audit(self):
        self.srv.RequestHandlerClass.reply = fenced({"verdict": "CLEAN"})
        self.run_review("--commit", "HEAD")
        a, b = DR.parse_range(self.repo, "HEAD")
        out = self.repo / "audit-notes" / "diff-reviews" / f"{a[:12]}..{b[:12]}"
        doc = json.loads((out / "results.json").read_text(encoding="utf-8"))
        # the fake model writes no note, so the gate fails, and says why
        self.assertFalse(doc["context"]["gate_ok"])
        self.assertIn(DR.CONTEXT_NOTE, doc["context"]["gate_why"])
        self.assertTrue((out / "logs" / "context.jsonl").exists())

    def test_default_layout_keeps_the_repo_clean(self):
        # notes_root unset: <dir>/audits/<repo>/, the earlier run's profile found there
        cfg = json.loads(self.cfg.read_text())
        cfg["notes_root"] = str(self.dir / "audits")      # outside the repo
        self.cfg.write_text(json.dumps(cfg))
        self.srv.RequestHandlerClass.reply = fenced(
            {"verdict": "CLEAN", "change_effect": "neutral", "evidence": ["src/sign.c:1"],
             "reason": "fine"})
        base = self.dir / "audits" / self.repo.name
        (base / "20261201-0900-qwen4").mkdir(parents=True)
        (base / "20261201-0900-qwen4" / "stack-profile.md").write_text("## Platform\nC\n")
        self.assertEqual(self.run_review("--commit", "HEAD"), 0)
        a, b = DR.parse_range(self.repo, "HEAD")
        out = base / "diff-reviews" / f"{a[:12]}..{b[:12]}"
        doc = json.loads((out / "results.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["context_source"], "earlier audit's stack-profile.md")
        self.assertTrue((base / DR.STATE_NAME).is_file())
        self.assertFalse((self.repo / "audit-notes").exists())

    def test_dry_run_calls_no_model(self):
        self.assertEqual(self.run_review("--commit", "HEAD", "--dry-run"), 0)
        self.assertEqual(self.seen, [])
        self.assertFalse((self.repo / "audit-notes").exists())


if __name__ == "__main__":
    unittest.main()
