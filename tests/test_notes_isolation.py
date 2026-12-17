#!/usr/bin/env python3
"""No tool may hand a run another run's notes.

From 10-16, two runs read another run's notes as their own:

    flash on pico-signer   notes_dirname audit-notes-flash, read_file'd
                           `audit-notes/stack-profile.md` and got the 27b
                           run's profile. write_note mapped the label to the
                           run's own dir; read_file resolved it physically.
    27b on ERA-firmware-p  read `audit-notes.20260814-0328-.../stack-profile.md`,
                           the August audit archived that morning. os.walk and
                           rg skipped `audit-notes*`; the direct tools did not.

The guarantee: `audit-notes/...` always means THIS run's notes, and every
other `audit-notes*` directory is refused or hidden.
"""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402

ARCHIVE = "audit-notes.20260814-0328-qwen36-27b-nvfp4-de92c45e"


def make_repo():
    d = Path(tempfile.mkdtemp())
    (d / "src").mkdir()
    (d / "src" / "main.c").write_text("int main(void) { return 0; }\n")
    for name, body in (("audit-notes", "27b profile\n"),
                       ("audit-notes-flash", "flash profile\n"),
                       (ARCHIVE, "august profile\n")):
        (d / name).mkdir()
        (d / name / "stack-profile.md").write_text(body)
    return d


def toolbox(repo, notes_dirname):
    cfg = dict(A.DEFAULTS)
    cfg.update(allow_shell=True, shell_timeout=30, notes_dirname=notes_dirname)
    return A.ToolBox(cfg, repo, repo / notes_dirname)


class _Base(unittest.TestCase):
    NOTES = "audit-notes"
    OWN_BODY = "27b profile"

    def setUp(self):
        self.repo = make_repo()
        self.tb = toolbox(self.repo, self.NOTES)

    def tearDown(self):
        shutil.rmtree(self.repo, ignore_errors=True)

    def call(self, name, **args):
        return self.tb.dispatch(name, args)

    # -- the label is this run's notes ----------------------------------------
    def test_the_label_reads_this_runs_notes(self):
        out = self.call("read_file", path="audit-notes/stack-profile.md")
        self.assertIn(self.OWN_BODY, out)

    def test_quote_file_on_the_label_reads_this_runs_notes(self):
        out = self.call("quote_file", path="audit-notes/stack-profile.md",
                        start_line=1)
        self.assertIn(self.OWN_BODY, out)

    # -- an archive is refused, however it is named ---------------------------
    def test_read_file_refuses_an_archive(self):
        out = self.call("read_file", path=f"{ARCHIVE}/stack-profile.md")
        self.assertTrue(out.startswith("ERROR"), out)
        self.assertNotIn("august", out)

    def test_quote_file_refuses_an_archive(self):
        out = self.call("quote_file", path=f"{ARCHIVE}/stack-profile.md",
                        start_line=1)
        self.assertTrue(out.startswith("ERROR"), out)

    def test_a_traversal_into_an_archive_is_refused(self):
        out = self.call("read_file", path=f"src/../{ARCHIVE}/stack-profile.md")
        self.assertTrue(out.startswith("ERROR"), out)
        self.assertNotIn("august", out)

    def test_list_dir_of_an_archive_is_refused(self):
        self.assertTrue(self.call("list_dir", path=ARCHIVE).startswith("ERROR"))

    def test_list_dir_hides_other_runs(self):
        out = self.call("list_dir", path=".")
        self.assertNotIn(ARCHIVE, out)
        self.assertIn("d audit-notes", out.splitlines())
        self.assertIn("d src", out.splitlines())

    # -- run_shell ------------------------------------------------------------
    def test_shell_refuses_a_named_archive(self):
        out = self.call("run_shell", command=f"cat {ARCHIVE}/stack-profile.md")
        self.assertTrue(out.startswith("ERROR"), out)

    def test_shell_refuses_a_wildcard_that_reaches_in(self):
        out = self.call("run_shell", command="cat audit-notes*/stack-profile.md")
        self.assertTrue(out.startswith("ERROR"), out)
        self.assertNotIn("august", out)

    def test_shell_keeps_an_exclusion_glob(self):
        """The sweeps exclude notes this way; refusing it would break them."""
        out = self.call("run_shell",
                        command="ls -d src '!audit-notes*' '!audit-notes*/**' "
                                "2>/dev/null; echo done")
        self.assertFalse(out.startswith("ERROR"), out)
        self.assertIn("done", out)

    def test_shell_listings_drop_other_runs(self):
        out = self.call("run_shell", command="ls -a")
        self.assertNotIn(ARCHIVE, out)
        self.assertIn("src", out)

    def test_find_output_drops_other_runs(self):
        out = self.call("run_shell", command="find . -name stack-profile.md")
        self.assertNotIn(ARCHIVE, out)


    # -- naming a notes dir in order to EXCLUDE it is not reading it ---------
    # deepseek on pico-signer, phase1: `EX="-g !audit-notes/** ..."; rg ... $EX`
    # was refused twice -- the model was doing exactly what the sweeps ask.
    def test_shell_allows_exclusions_that_name_another_run(self):
        for cmd in (f'EX="-g !{ARCHIVE}/**"; ls src $EX 2>/dev/null; echo done',
                    f"grep -rn --exclude-dir={ARCHIVE} main src; echo done",
                    f"grep -rn --exclude-dir {ARCHIVE} main src; echo done",
                    f"find . -path ./{ARCHIVE} -prune -o -name main.c -print",
                    f"find . -not -path './{ARCHIVE}/*' -name main.c"):
            out = self.call("run_shell", command=cmd)
            self.assertFalse(out.startswith("ERROR"), (cmd, out))

    def test_an_excluding_find_still_hides_the_archive(self):
        out = self.call("run_shell",
                        command=f"find . -not -path './{ARCHIVE}/*' -name '*.md'")
        self.assertNotIn(ARCHIVE, out)
        self.assertNotIn("august", out)

    def test_shell_still_refuses_a_search_inside_an_archive(self):
        for cmd in (f"rg profile {ARCHIVE}/", f"find {ARCHIVE} -name '*.md'",
                    f"ls {ARCHIVE}"):
            self.assertTrue(self.call("run_shell", command=cmd).startswith("ERROR"), cmd)


class TestDefaultNotesDir(_Base):
    """A normal batch run: its own notes are `audit-notes/`."""

    def test_its_own_notes_still_work_through_the_shell(self):
        out = self.call("run_shell", command="cat audit-notes/stack-profile.md")
        self.assertIn("27b profile", out)

    def test_a_sibling_run_is_hidden_too(self):
        out = self.call("list_dir", path=".")
        self.assertNotIn("audit-notes-flash", out)
        self.assertTrue(self.call(
            "read_file", path="audit-notes-flash/stack-profile.md"
        ).startswith("ERROR"))


class TestSiblingNotesDir(_Base):
    """The flash comparison run: its notes are audit-notes-flash, and the
    27b run's sit in audit-notes/ right next to them."""
    NOTES = "audit-notes-flash"
    OWN_BODY = "flash profile"

    def test_the_label_does_not_reach_the_other_run(self):
        out = self.call("read_file", path="audit-notes/stack-profile.md")
        self.assertNotIn("27b profile", out)

    def test_its_physical_name_also_works(self):
        out = self.call("read_file", path="audit-notes-flash/stack-profile.md")
        self.assertIn("flash profile", out)

    def test_list_dir_of_the_label_lists_its_own_notes(self):
        out = self.call("list_dir", path="audit-notes")
        self.assertIn("f stack-profile.md", out)

    def test_shell_refuses_the_other_runs_dir(self):
        """In the shell `audit-notes/` is the physical 27b dir, so it is
        refused here, not silently served."""
        out = self.call("run_shell",
                        command="cat audit-notes/harness-run-state.json")
        self.assertTrue(out.startswith("ERROR"), out)

    def test_the_root_listing_shows_its_notes_under_the_label(self):
        lines = self.call("list_dir", path=".").splitlines()
        self.assertIn("d audit-notes", lines)
        self.assertNotIn("d audit-notes-flash", lines)
        self.assertEqual(lines.count("d audit-notes"), 1)


class TestWithoutNotes(unittest.TestCase):
    """Toolboxes built with __new__ (other tests) have no notes attribute and
    must behave exactly as before."""

    def test_no_notes_attribute_is_not_an_error(self):
        repo = make_repo()
        try:
            tb = A.ToolBox.__new__(A.ToolBox)
            tb.repo, tb.skill_root, tb.vendor = repo.resolve(), None, None
            tb.cfg = {"read_max_lines": 400}
            self.assertIn("august", tb._t_read_file(f"{ARCHIVE}/stack-profile.md"))
        finally:
            shutil.rmtree(repo, ignore_errors=True)


del _Base

if __name__ == "__main__":
    unittest.main(verbosity=1)
