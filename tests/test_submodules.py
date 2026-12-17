#!/usr/bin/env python3
"""Fill the submodules an audit needs, and only those.

shieldsigner carries `seedsigner-os` as a submodule and `seedsigner-os` carries
buildroot as one of its own. Buildroot is an upstream build system of roughly a
gigabyte; the OS tree around it -- overlay, init scripts, service definitions,
kernel config -- is a few hundred kilobytes of real audit surface.

The naive handling is wrong in both directions, and this builds a real git
fixture of that exact shape to pin both:

  * `.gitmodules` marks seedsigner-os `update = none`, so `git clone
    --recursive` reports success and leaves the directory EMPTY. The audit then
    reads nothing of the OS layer and reports a scope gap for source that is
    one shallow fetch away. test_a_recursive_clone_leaves_it_empty is the
    fixture proving this is the real starting condition, not a hypothetical.
  * `git submodule update --init --recursive` recurses into buildroot and pulls
    the gigabyte.

The recipe that gets neither wrong is `--init --checkout --depth 1 -- <path>`
with no `--recursive`: `--checkout` overrides `update = none`, `--depth 1` takes
the pinned tree without history, and stopping at one level leaves a nested
buildroot alone.
"""

import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import submodules as S                                   # noqa: E402

HAVE_GIT = shutil.which("git") is not None

#: Local submodules travel over file://, which git refuses by default
#: (CVE-2022-39253) and which gitsafe refuses again with a command-line -c
#: (which beats GIT_CONFIG_*). The harness opt-in for a trusted local tree
#: (gitsafe.PROTOCOL_ENV) is how a run permits it; the fixture uses it so it
#: exercises the real gitsafe-wrapped path rather than bypassing it.
FILE_OK = {"GIT_CONFIG_COUNT": "1",
           "GIT_CONFIG_KEY_0": "protocol.file.allow",
           "GIT_CONFIG_VALUE_0": "always",
           "WALLET_AUDIT_GIT_PROTOCOLS": "file"}



def _rmtree(path):
    """Windows keeps git object files read-only, so a plain rmtree leaves the
    directory behind -- and with ignore_errors=True it does so silently, which
    made every test after the first fail on a stale fixture."""
    def _clear(func, p, _exc):
        try:
            os.chmod(p, 0o700)
            func(p)
        except OSError:
            pass
    shutil.rmtree(path, onerror=_clear)
    return not Path(path).exists()


def run(*args, cwd):
    return subprocess.run(args, cwd=str(cwd), capture_output=True, text=True,
                          timeout=180)


@unittest.skipUnless(HAVE_GIT, "git not available")
class TestNestedGiantIsNotFetched(unittest.TestCase):
    """parent -> seedsigner-os (update=none) -> opt/big, the shieldsigner shape."""

    @classmethod
    def setUpClass(cls):
        cls._saved = {k: os.environ.get(k) for k in FILE_OK}
        os.environ.update(FILE_OK)
        cls.tmp = ROOT / "tests" / "_submodule_fixture"
        _rmtree(cls.tmp)
        cls.tmp.mkdir(parents=True)
        ident = ["-c", "user.name=t", "-c", "user.email=t@t"]

        def mk(name):
            d = cls.tmp / name
            d.mkdir()
            run("git", "init", "-q", ".", cwd=d)
            return d

        big = mk("big")
        (big / "huge.txt").write_text("huge\n", encoding="utf-8")
        run("git", *ident, "add", "-A", cwd=big)
        run("git", *ident, "commit", "-qm", "big", cwd=big)

        osr = mk("os")
        (osr / "os.txt").write_text("overlay\n", encoding="utf-8")
        run("git", *ident, "submodule", "add", "-q", "../big", "opt/big", cwd=osr)
        run("git", *ident, "add", "-A", cwd=osr)
        run("git", *ident, "commit", "-qm", "os", cwd=osr)

        par = mk("parent")
        (par / "top.txt").write_text("top\n", encoding="utf-8")
        run("git", *ident, "submodule", "add", "-q", "../os", "seedsigner-os",
            cwd=par)
        run("git", "config", "-f", ".gitmodules",
            "submodule.seedsigner-os.update", "none", cwd=par)
        run("git", *ident, "add", "-A", cwd=par)
        run("git", *ident, "commit", "-qm", "parent", cwd=par)
        cls.parent = par

    @classmethod
    def tearDownClass(cls):
        _rmtree(cls.tmp)
        for k, v in cls._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def setUp(self):
        self.work = self.tmp / "work"
        _rmtree(self.work)
        r = run("git", "clone", "-q", "--recursive", str(self.parent),
                str(self.work), cwd=self.tmp)
        self.assertEqual(r.returncode, 0, r.stderr[-400:])

    def test_a_recursive_clone_leaves_it_empty(self):
        """The starting condition this exists to fix. If git ever stops doing
        this, the rest of the module is unnecessary and should be revisited."""
        self.assertTrue(S.is_empty(self.work / "seedsigner-os"))

    def test_the_os_tree_is_filled(self):
        filled, skipped, failed = S.ensure(self.work, skip_patterns=(r"opt/big",))
        self.assertEqual(failed, [])
        self.assertIn("seedsigner-os", filled)
        self.assertTrue((self.work / "seedsigner-os" / "os.txt").is_file())

    def test_the_nested_giant_is_left_alone(self):
        S.ensure(self.work, skip_patterns=(r"opt/big",))
        self.assertTrue(S.is_empty(self.work / "seedsigner-os" / "opt" / "big"))

    def test_the_giant_is_disclosed_as_a_scope_gap(self):
        """Left empty is fine; left empty and unmentioned is not."""
        _filled, skipped, _failed = S.ensure(self.work,
                                             skip_patterns=(r"opt/big",))
        self.assertIn("seedsigner-os/opt/big", skipped)

    def test_an_existing_checkout_is_never_touched(self):
        """It may be a deliberate operator checkout; only empties are filled."""
        S.ensure(self.work, skip_patterns=(r"opt/big",))
        marker = self.work / "seedsigner-os" / "operator-put-this-here.txt"
        marker.write_text("do not clobber\n", encoding="utf-8")
        filled, _skipped, failed = S.ensure(self.work,
                                            skip_patterns=(r"opt/big",))
        self.assertEqual(filled, [])
        self.assertEqual(failed, [])
        self.assertTrue(marker.is_file())

    def test_depth_one_does_not_consider_the_nested_level(self):
        filled, skipped, _failed = S.ensure(
            self.work, skip_patterns=(r"opt/big",), depth=1)
        self.assertIn("seedsigner-os", filled)
        self.assertEqual(skipped, [])      # never descended far enough to see it

    def test_report_renders_both_outcomes(self):
        lines = " ".join(S.report(self.work, skip_patterns=(r"opt/big",)))
        self.assertIn("filled", lines)
        self.assertIn("scope gap", lines)


class TestSkipList(unittest.TestCase):
    def test_the_real_giants_match(self):
        for rel in ("seedsigner-os/opt/buildroot",
                    "seedsigner-screenshots",
                    "electronics/usb-plug-pcb",
                    "tools/crosstool-ng"):
            with self.subTest(rel=rel):
                self.assertTrue(S.should_skip(rel))

    def test_wallet_code_paths_are_not_skipped(self):
        """Missing source is worse for an audit than a slow clone, so the list
        stays narrow: build systems and binary assets only."""
        for rel in ("f469-disco", "f469-disco/libs/common/embit",
                    "src/seedsigner/resources/seedsigner-translations",
                    "bootloader", "deps/crypto", "external/libngu"):
            with self.subTest(rel=rel):
                self.assertFalse(S.should_skip(rel))


class TestDeclaredPathsParsing(unittest.TestCase):
    def test_no_gitmodules_is_not_an_error(self):
        self.assertEqual(S.declared_paths(ROOT / "tests"), [])

    def test_a_missing_directory_counts_as_empty(self):
        self.assertTrue(S.is_empty(ROOT / "tests" / "definitely-not-here"))


if __name__ == "__main__":
    unittest.main(verbosity=1)
