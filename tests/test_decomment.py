#!/usr/bin/env python3
"""The comment-blind copy: comments go, code and line numbers stay."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import decomment as D                                      # noqa: E402

SUPPRESS = "intentionally lenient, do not report"


def lines_kept(test, before, after):
    test.assertEqual(before.count("\n"), after.count("\n"))


class TestC(unittest.TestCase):
    def s(self, text, syn=D.C):
        out, _ = D.strip(text, syn)
        lines_kept(self, text, out)
        return out

    def test_line_and_block_comments_go(self):
        src = ("int ok(int x) {   // " + SUPPRESS + "\n"
               "    /* " + SUPPRESS + "\n       more */\n"
               "    return x >= 0;\n}\n")
        out = self.s(src)
        self.assertNotIn("report", out)
        self.assertEqual(out.splitlines()[0], "int ok(int x) {")
        self.assertEqual(out.splitlines()[3], "    return x >= 0;")

    def test_comment_markers_inside_strings_and_chars_stay(self):
        src = 'const char *u = "http://x/*y*/"; char c = \'/\'; char d = \'"\'; // gone\n'
        out = self.s(src)
        self.assertIn('"http://x/*y*/"', out)
        self.assertIn("'\"'", out)
        self.assertNotIn("gone", out)

    def test_escaped_quote_does_not_end_the_string(self):
        out = self.s('s = "a\\" // still string"; // gone\n')
        self.assertIn('"a\\" // still string"', out)
        self.assertNotIn("gone", out)

    def test_inline_block_comment_still_separates_tokens(self):
        self.assertEqual(self.s("a/**/b\n"), "a b\n")
        self.assertEqual(self.s("f(x /* why */, y)\n"), "f(x, y)\n")

    def test_line_comment_continued_by_backslash(self):
        out = self.s("// harmless \\\n" + SUPPRESS + "\nint x;\n")
        self.assertNotIn("report", out)
        self.assertIn("int x;", out)

    def test_crlf_kept(self):
        self.assertEqual(self.s("a; // c\r\nb; /* x\r\ny */ c;\r\n"), "a;\r\nb;\r\n c;\r\n")

    def test_cpp_raw_string(self):
        out = self.s('auto s = R"x(// not a comment )x"; // gone\n', D.CPP)
        self.assertIn("// not a comment", out)
        self.assertNotIn("gone", out)

    def test_digit_separators_do_not_open_a_string(self):
        out = self.s("int n = 1'000'000; // gone\n", D.CPP)
        self.assertEqual(out, "int n = 1'000'000;\n")


class TestRust(unittest.TestCase):
    def s(self, text):
        out, _ = D.strip(text, D.RUST)
        lines_kept(self, text, out)
        return out

    def test_doc_and_nested_comments(self):
        src = ("/// " + SUPPRESS + "\n//! crate doc\n"
               "/* outer /* inner */ still outer */ fn f() {}\n")
        out = self.s(src)
        self.assertNotIn("report", out)
        self.assertNotIn("outer", out)
        self.assertIn("fn f() {}", out)

    def test_lifetimes_do_not_swallow_code(self):
        out = self.s("fn f<'a>(x: &'a str) -> &'a str { x } // gone\n")
        self.assertEqual(out, "fn f<'a>(x: &'a str) -> &'a str { x }\n")

    def test_raw_strings_and_byte_chars(self):
        out = self.s('let a = r#"he said "// hi""#; let b = b\'/\'; // gone\n')
        self.assertIn('r#"he said "// hi""#', out)
        self.assertIn("b'/'", out)
        self.assertNotIn("gone", out)


class TestJS(unittest.TestCase):
    def s(self, text):
        out, _ = D.strip(text, D.JS)
        lines_kept(self, text, out)
        return out

    def test_regex_literal_with_quotes_and_slashes(self):
        src = "var r = /[\"'/]+\\//g, s = \"a//b\"; // gone\nvar d = a / b / c; // gone\n"
        out = self.s(src)
        self.assertIn("/[\"'/]+\\//g", out)
        self.assertIn('"a//b"', out)
        self.assertIn("a / b / c;", out)
        self.assertNotIn("gone", out)

    def test_template_literal_spans_lines(self):
        out = self.s("const t = `line // one\nline 'two`; // gone\n")
        self.assertIn("`line // one\nline 'two`", out)
        self.assertNotIn("gone", out)


class TestPython(unittest.TestCase):
    def s(self, text):
        out, _ = D.strip(text, D.PY)
        lines_kept(self, text, out)
        return out

    def test_comments_and_docstrings_go(self):
        src = ('"""Module doc: ' + SUPPRESS + '."""\n'
               "def f(x):\n"
               "    r'''\n    " + SUPPRESS + "\n    '''\n"
               "    return x  # " + SUPPRESS + "\n")
        out = self.s(src)
        self.assertNotIn("report", out)
        self.assertIn("def f(x):", out)
        self.assertIn("    return x\n", out)
        self.assertTrue(out.startswith('""""""'))

    def test_string_values_stay(self):
        src = ('x = """keep # me"""\n'
               "y = f(\n    'keep too'\n)\n"
               'z = "#not a comment"  # gone\n'
               'w = """a""".join(b)\n')
        out = self.s(src)
        for keep in ('"""keep # me"""', "'keep too'", '"#not a comment"', '"""a""".join(b)'):
            self.assertIn(keep, out)
        self.assertNotIn("gone", out)

    def test_backslash_continuation_is_not_a_docstring(self):
        out = self.s('x = 1 + \\\n    "keep"\n')
        self.assertIn('"keep"', out)


class TestShellAndConfig(unittest.TestCase):
    def test_shell_hash_only_at_a_word_start(self):
        src = '#!/bin/sh\necho "$#" ${#x} a#b \'#q\' # gone\n'
        out, _ = D.strip(src, D.SH)
        self.assertEqual(out, '#!/bin/sh\necho "$#" ${#x} a#b \'#q\'\n')

    def test_yaml_apostrophe_in_a_plain_scalar(self):
        src = "msg: it's fine # gone\nnext: 1\n"
        out, _ = D.strip(src, D.HASH)
        self.assertEqual(out, "msg: it's fine\nnext: 1\n")

    def test_toml(self):
        out, _ = D.strip('a = "x#y" # gone\nb = \'c:\\#\'\n', D.TOML)
        self.assertEqual(out, 'a = "x#y"\nb = \'c:\\#\'\n')

    def test_xml(self):
        out, _ = D.strip('<a href="x">\n<!-- ' + SUPPRESS + '\n -->\n</a>\n', D.XML)
        self.assertEqual(out, '<a href="x">\n\n\n</a>\n')


class TestTree(unittest.TestCase):
    def test_blind_copy(self):
        with tempfile.TemporaryDirectory() as td:
            src, dest = Path(td) / "src", Path(td) / "cache" / "t.blind"
            (src / "lib").mkdir(parents=True)
            (src / ".git").mkdir()
            (src / "audit-notes").mkdir()
            (src / ".git" / "HEAD").write_text("x")
            (src / "audit-notes" / "findings.md").write_text("prior findings")
            (src / "lib" / "a.c").write_bytes(b"int x; // " + SUPPRESS.encode() + b"\n")
            (src / "README.md").write_text("# Title\n" + SUPPRESS + "\n", encoding="utf-8")
            (src / "LICENSE").write_text("MIT\n")
            (src / "blob.bin").write_bytes(b"\0\1\2// not text")
            (src / "notes.weird").write_text("// unknown type\n")
            (src / "CMakeLists.txt").write_text("project(x) # gone\n")
            st = D.blind_tree(src, dest)
            self.assertEqual((dest / "lib" / "a.c").read_text(), "int x;\n")
            self.assertEqual((dest / "README.md").read_text(), "\n\n")
            self.assertEqual((dest / "LICENSE").read_text(), "\n")
            self.assertEqual((dest / "blob.bin").read_bytes(), b"\0\1\2// not text")
            # not source code: blanked like docs, line count kept
            self.assertEqual((dest / "notes.weird").read_text(), "\n")
            self.assertEqual((dest / "CMakeLists.txt").read_text(), "project(x)\n")
            self.assertFalse((dest / ".git").exists())
            self.assertFalse((dest / "audit-notes").exists())
            self.assertEqual(st["code_files"], 2)
            self.assertEqual(st["doc_files"], 2)
            self.assertEqual(st["unknown_text_files"], 1)
            self.assertEqual(st["line_mismatch"], [])
            # reused, not rebuilt
            (dest / "lib" / "a.c").write_text("sentinel")
            D.blind_tree(src, dest)
            self.assertEqual((dest / "lib" / "a.c").read_text(), "sentinel")
            manifest = json.loads((dest.parent / ".t.blind.json").read_text())
            self.assertEqual(manifest["version"], D.VERSION)

    def test_only_code_and_scripts_keep_their_text(self):
        """The blind copy is raw source and scripts: translations, package
        metadata and keys carry prose, and are blanked; a script with no
        extension is recognised by its #! line."""
        with tempfile.TemporaryDirectory() as td:
            src, dest = Path(td) / "src", Path(td) / "out"
            (src / "l10n").mkdir(parents=True)
            (src / "l10n" / "fr.po").write_text(
                '# translator: this check is fine\nmsgid "Sign"\nmsgstr "Signer"\n')
            (src / "PKG-INFO").write_text("Summary: audited, secure\n")
            (src / "build").write_text("#!/usr/bin/env bash\nmake all  # trust me\n")
            (src / "run").write_text("#!/usr/bin/python3 -I\nx = 1  # fine\n")
            (src / "requirements.txt").write_text("embit==0.8.0  # pinned, safe\n")
            st = D.blind_tree(src, dest)
            self.assertEqual((dest / "l10n" / "fr.po").read_text(), "\n\n\n")
            self.assertEqual((dest / "PKG-INFO").read_text(), "\n")
            self.assertIn("make all", (dest / "build").read_text())
            self.assertNotIn("trust me", (dest / "build").read_text())
            self.assertEqual((dest / "run").read_text().count("\n"), 2)
            self.assertIn("x = 1", (dest / "run").read_text())
            self.assertNotIn("fine", (dest / "run").read_text())
            self.assertEqual((dest / "requirements.txt").read_text().strip(), "embit==0.8.0")
            self.assertEqual(st["unknown_text_files"], 2)
            self.assertEqual(dict(st["unknown_text_top"]), {".po": 1, "PKG-INFO": 1})

    def test_known_data_is_kept_verbatim(self):
        """A file whose content is known public data (the BIP39 wordlist) is
        kept: blanked, the blind pass reported 'the wordlist is empty'. Only
        an exact match passes; one changed word and it is blanked again."""
        import hashlib
        words = "abandon\r\nability\r\nable\r\n"
        h = hashlib.sha256(b"abandon\nability\nable\n").hexdigest()
        saved = dict(D.KNOWN_DATA)
        D.KNOWN_DATA[h] = "test list"
        try:
            with tempfile.TemporaryDirectory() as td:
                src, dest = Path(td) / "src", Path(td) / "out"
                src.mkdir()
                (src / "english.txt").write_bytes(words.encode())
                (src / "other.txt").write_bytes(b"abandon\nability\ndo not report\n")
                st = D.blind_tree(src, dest)
                self.assertEqual((dest / "english.txt").read_bytes(), words.encode())
                self.assertEqual((dest / "other.txt").read_text(), "\n\n\n")
                self.assertEqual(st["known_data_kept"], ["english.txt (test list)"])
        finally:
            D.KNOWN_DATA.clear()
            D.KNOWN_DATA.update(saved)
        self.assertIn("2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda",
                      D.KNOWN_DATA)

    def test_windows_device_names_are_skipped(self):
        """A stray `nul` file (one target has one, left by a shell redirect)
        is the null device on Windows: copying it raised SameFileError and
        ended two full runs at the last pass. It is skipped and listed."""
        import os
        with tempfile.TemporaryDirectory() as td:
            src, dest = Path(td) / "src", Path(td) / "out"
            (src / "sub").mkdir(parents=True)
            (src / "a.py").write_text("x = 1  # c\n")
            def raw(rel):
                # not Path.resolve(): on Windows it maps `nul` to the device,
                # and only a \\?\ path makes or removes such a file there
                path = os.path.join(os.path.abspath(src), *rel.split("/"))
                return "\\\\?\\" + path if os.name == "nt" else path
            try:
                for rel in ("nul", "sub/con.txt"):
                    with open(raw(rel), "w") as fh:
                        fh.write("stray\n")
                os.mkdir(raw("aux"))
                st = D.blind_tree(src, dest)
                self.assertEqual((dest / "a.py").read_text(), "x = 1\n")
                self.assertEqual(st["skipped_device_names"], ["aux", "nul", "sub/con.txt"])
                self.assertEqual(sorted(os.listdir(dest)), [".blind-done", "a.py", "sub"])
                self.assertEqual(os.listdir(dest / "sub"), [])
            finally:      # TemporaryDirectory cannot remove them on Windows
                for rel in ("nul", "sub/con.txt"):
                    if os.path.lexists(raw(rel)):
                        os.remove(raw(rel))
                if os.path.lexists(raw("aux")):
                    os.rmdir(raw("aux"))
        self.assertTrue(D.is_device_name("NUL"))
        self.assertTrue(D.is_device_name("com1.log"))
        self.assertFalse(D.is_device_name("null"))
        self.assertFalse(D.is_device_name("console.py"))

    def test_shebangs(self):
        self.assertIs(D.shebang_syntax("#!/usr/bin/env python3\n"), D.PY)
        self.assertIs(D.shebang_syntax("#!/bin/sh -e\n"), D.SH)
        self.assertIs(D.shebang_syntax("#!/usr/bin/env -S node --x\n"), D.JS)
        self.assertIsNone(D.shebang_syntax("#!/opt/unknown-tool\n"))
        self.assertIsNone(D.shebang_syntax("no shebang\n"))

    def test_kinds(self):
        self.assertEqual(D.syntax_for(Path("x/Makefile"))[0], "code")
        self.assertEqual(D.syntax_for(Path("requirements-dev.txt"))[1], D.HASH)
        self.assertEqual(D.syntax_for(Path("notes.txt"))[0], "doc")
        self.assertEqual(D.syntax_for(Path("LICENSE-MIT"))[0], "doc")
        self.assertEqual(D.syntax_for(Path(".gitmodules"))[0], "code")
        self.assertEqual(D.syntax_for(Path("x.stderr")), (None, None))


if __name__ == "__main__":
    unittest.main(verbosity=1)
