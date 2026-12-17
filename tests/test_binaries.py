#!/usr/bin/env python3
"""The target's binaries: listed and hashed, never parsed.

run_shell lost objdump, readelf, nm, size, file and strings on 2026-11-08: a
crafted binary that exploits a parser is the likeliest way left for a
hostile repo to get code running. So the audit cannot see inside binaries,
and the report has to say which ones it did not see.
"""

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import binaries as B                                       # noqa: E402

ELF = b"\x7fELF\x02\x01\x01" + b"\0" * 64


class TestClassify(unittest.TestCase):
    def test_by_magic(self):
        self.assertEqual(B.classify(ELF, "tool")[1], "code")
        self.assertEqual(B.classify(b"MZ\x90\0", "x.exe")[1], "code")
        self.assertEqual(B.classify(b"\0asm\1\0\0\0", "m.wasm")[1], "code")
        self.assertEqual(B.classify(b"PK\x03\x04\0\0", "lib.jar")[1], "archive")
        self.assertEqual(B.classify(b"\x89PNG\r\n\x1a\n\0", "a.png")[1], "media")

    def test_by_extension_when_the_magic_says_nothing(self):
        self.assertEqual(B.classify(b"\x42\x0d\0\0", "mod.pyc")[1], "bytecode")
        self.assertEqual(B.classify(b"\0\0\0\0", "fw.bin")[1], "firmware")
        self.assertEqual(B.classify(b"\0\1\2\3", "blob.xyz")[1], "unknown")

    def test_a_cad_file_in_a_zip_is_not_an_archive_of_code(self):
        self.assertEqual(B.classify(b"PK\x03\x04\0\0", "case.3mf")[1], "media")


class TestScanAndReport(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        r = self.repo = Path(self.d.name)
        (r / "bin").mkdir()
        (r / "img").mkdir()
        (r / "src").mkdir()
        (r / "audit-notes").mkdir()
        (r / ".git").mkdir()
        (r / "bin" / "signer").write_bytes(ELF)
        (r / "img" / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\0\0")
        (r / "src" / "a.py").write_text("x = 1\n")
        (r / "src" / "a.cpython-313.pyc").write_bytes(b"\x42\x0d\0\0data")
        (r / "audit-notes" / "x.bin").write_bytes(b"\0\0")
        (r / ".git" / "index").write_bytes(b"DIRC\0\0")

    def tearDown(self):
        self.d.cleanup()

    def test_only_binaries_outside_git_and_notes(self):
        items = B.scan(self.repo)
        self.assertEqual(sorted(b.path for b in items),
                         ["bin/signer", "img/logo.png", "src/a.cpython-313.pyc"])
        signer = next(b for b in items if b.path == "bin/signer")
        self.assertEqual(signer.sha256, hashlib.sha256(ELF).hexdigest())

    def test_the_report_lists_code_and_counts_media(self):
        s = B.render(B.scan(self.repo))
        self.assertTrue(s.startswith(B.SECTION_HEADING))
        self.assertIn("| `bin/signer` | ELF executable/library |", s)
        self.assertIn("1 executables and libraries", s)
        self.assertIn("Media and data by extension: .png 1", s)
        self.assertNotIn("`img/logo.png`", s)

    def test_a_local_artifact_is_told_apart_from_a_committed_one(self):
        s = B.render(B.scan(self.repo, tracked={"bin/signer", "img/logo.png", "src/a.py"}))
        self.assertIn("NOT in the pinned commit: 1 binary file(s)", s)
        self.assertNotIn("`src/a.cpython-313.pyc`", s)
        self.assertIn("`bin/signer`", s)

    def test_a_clean_tree_says_so(self):
        self.assertIn("No binary files", B.render([]))

    def test_the_report_section_replaces_itself(self):
        notes = self.repo / "audit-notes"
        (notes / "report.md").write_text("# Report\n\n## Findings\n\nx\n", encoding="utf-8")
        items = B.scan(self.repo)
        self.assertTrue(B.write_report_section(notes, items))
        self.assertTrue(B.write_report_section(notes, items))
        t = (notes / "report.md").read_text(encoding="utf-8")
        self.assertEqual(t.count(B.SECTION_HEADING), 1)
        self.assertTrue(t.startswith("# Report"))
        self.assertIn("binaries", B.write_note(notes, items).name)


if __name__ == "__main__":
    unittest.main()
