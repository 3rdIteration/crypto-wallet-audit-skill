#!/usr/bin/env python3
"""test_tree_hash_provenance.py — tree-hash pinning for targets without usable
git history (no .git, broken submodule pointer file). stdlib unittest only; no
network, no model.

Run from anywhere:  python tests/test_tree_hash_provenance.py
"""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator.provenance import (TREE_HASH_EXEMPTION, ProvenanceError,
                                          _tree_hash, resolve_provenance)


def make_tree(base: Path):
    (base / "src").mkdir(parents=True)
    (base / "src" / "main.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
    (base / "README.md").write_text("# demo\n", encoding="utf-8")


class TestTreeHash(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_deterministic_and_40_hex(self):
        make_tree(self.base / "repo")
        h1, d1 = _tree_hash(self.base / "repo")
        h2, _ = _tree_hash(self.base / "repo")
        self.assertEqual(h1, h2)
        self.assertRegex(h1, r"^[0-9a-f]{40}$")
        self.assertRegex(d1, r"^\d{4}-\d{2}-\d{2}$")

    def test_content_change_changes_hash(self):
        make_tree(self.base / "repo")
        h1, _ = _tree_hash(self.base / "repo")
        (self.base / "repo" / "src" / "main.c").write_text(
            "int main(void){return 1;}\n", encoding="utf-8")
        h2, _ = _tree_hash(self.base / "repo")
        self.assertNotEqual(h1, h2)

    def test_notes_dirs_excluded_from_pin(self):
        make_tree(self.base / "repo")
        notes = self.base / "repo" / "audit-notes"
        notes.mkdir()
        (notes / "findings.md").write_text("x\n", encoding="utf-8")
        partial = self.base / "repo" / "audit-notes.partial-20260101-000000"
        partial.mkdir()
        (partial / "console.log").write_text("y\n", encoding="utf-8")
        h_before, _ = _tree_hash(self.base / "repo")
        # writing more notes must not move the pin (resume stability)
        (notes / "report.md").write_text("z\n", encoding="utf-8")
        h_after, _ = _tree_hash(self.base / "repo")
        self.assertEqual(h_before, h_after)

    def test_git_dir_excluded_from_pin(self):
        make_tree(self.base / "repo")
        g = self.base / "repo" / ".git"
        g.mkdir()
        (g / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        h1, _ = _tree_hash(self.base / "repo")
        (g / "config").write_text("[core]\n", encoding="utf-8")
        h2, _ = _tree_hash(self.base / "repo")
        self.assertEqual(h1, h2)

    def test_empty_tree_raises(self):
        (self.base / "empty").mkdir()
        with self.assertRaises(ProvenanceError):
            _tree_hash(self.base / "empty")


class TestResolveFallback(unittest.TestCase):
    """resolve_provenance must fall back to a tree-hash pin carrying the
    no-git-history exemption when HEAD is unresolvable, and keep using git
    commit pins for real repos."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_no_git_tree_gets_tree_hash_pin(self):
        make_tree(self.base / "plain")
        prov = resolve_provenance(self.base / "plain")
        self.assertIn(TREE_HASH_EXEMPTION, prov.exemptions)
        self.assertRegex(prov.sha, r"^[0-9a-f]{40}$")
        self.assertEqual(prov.origin, "")
        h, _ = _tree_hash(self.base / "plain")
        self.assertEqual(prov.sha, h)

    def test_broken_submodule_pointer_gets_tree_hash_pin(self):
        # a checkout copied out of its superproject: .git is a FILE pointing at a missing gitdir
        repo = self.base / "orphan"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "Applet.java").write_text("class Applet {}\n", encoding="utf-8")
        (repo / ".git").write_text(
            "gitdir: ../../.git/modules/applets/orphan\n", encoding="utf-8")
        prov = resolve_provenance(repo)
        self.assertIn(TREE_HASH_EXEMPTION, prov.exemptions)
        self.assertRegex(prov.sha, r"^[0-9a-f]{40}$")

    @unittest.skipUnless(shutil.which("git"), "git not available")
    def test_real_git_repo_still_pins_to_commit(self):
        repo = self.base / "gitrepo"
        make_tree(repo)

        def g(*a):
            subprocess.run(["git", "-C", str(repo), *a], check=True,
                           capture_output=True)

        g("init", "-q")
        g("add", "-A")
        g("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x")
        g("remote", "add", "origin", "https://example.test/x.git")
        head = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True,
            capture_output=True, text=True).stdout.strip()
        prov = resolve_provenance(repo)
        self.assertEqual(prov.sha, head)
        self.assertNotIn(TREE_HASH_EXEMPTION, prov.exemptions)


if __name__ == "__main__":
    unittest.main(verbosity=2)
