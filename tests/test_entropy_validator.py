#!/usr/bin/env python3
"""test_entropy_validator.py — offline unit + acceptance tests for
harness/entropy_validator. stdlib unittest only; no network, no model.

Run from anywhere:  python tests/test_entropy_validator.py
"""

import ast
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator import (Provenance, ProvenanceError, mdfence, mdtable,
                               resolve_provenance, taxonomy, validate_entropy)
from entropy_validator import citations, widths

FIXTURES = ROOT / "tests" / "fixtures"
TREZOR_REPO = FIXTURES / "repos" / "trezor_mini"
COLDCARD_REPO = FIXTURES / "repos" / "coldcard_mini"
GOOD = FIXTURES / "notes" / "trezor_good" / "entropy.md"
BAD = FIXTURES / "notes" / "trezor_bad" / "entropy.md"
COLDCARD = FIXTURES / "notes" / "coldcard_width" / "entropy.md"
MALFORMED = FIXTURES / "notes" / "malformed" / "entropy.md"

TEST_PROV = Provenance(sha="d" * 40, date="2026-02-01",
                       origin="https://example.test/fixture.git")
SPEC = (ROOT / "reference" / "ENTROPY_TAXONOMY.md").read_text(encoding="utf-8")


def run(path, repo):
    return validate_entropy(path, repo, ROOT, TEST_PROV, {})


def run_text(text, repo):
    """Same, for a fixture edited in memory."""
    return validate_entropy(text, repo, ROOT, TEST_PROV, {})


# ------------------------------------------------------------- import hygiene

class TestImportHygiene(unittest.TestCase):
    """The package must stay stdlib-only and never touch the network."""

    STDLIB_OK = {"re", "json", "sys", "os", "time", "pathlib", "subprocess",
                 "hashlib", "unicodedata", "dataclasses", "difflib",
                 "argparse", "keyword", "configparser", "__future__", "stat"}
    BANNED = {"socket", "urllib", "http", "requests", "ssl", "ftplib"}

    def test_no_third_party_or_network_imports(self):
        pkg = ROOT / "harness" / "entropy_validator"
        seen = set()
        for py in pkg.glob("*.py"):
            tree = ast.parse(py.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    seen.update(a.name.split(".")[0] for a in node.names)
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    seen.add((node.module or "").split(".")[0])
        bad = seen - self.STDLIB_OK
        self.assertEqual(bad, set(), f"non-stdlib imports: {bad}")
        self.assertFalse(seen & self.BANNED, "network import present")


# -------------------------------------------------------------------- parsers

class TestFences(unittest.TestCase):
    def test_nested_markdown_wrapping_json(self):
        doc = mdfence.split_fences(MALFORMED.read_text(encoding="utf-8"))
        self.assertFalse(doc.unclosed)
        outer = [r for r in doc.fences if r.length >= 4]
        self.assertEqual(len(outer), 1)
        body = "\n".join(l for _, l in doc.fence_body(outer[0]))
        self.assertIn('{"inner": true}', body)
        self.assertIn("| not | a | real | table |", body)

    def test_unclosed_fence_detected(self):
        doc = mdfence.split_fences("text\n```c\nint x;\n")
        self.assertEqual(len(doc.unclosed), 1)
        self.assertEqual(doc.unclosed[0].start, 2)

    def test_closing_must_be_at_least_opening_length(self):
        doc = mdfence.split_fences("````md\n```\nstill inside\n````\n")
        fences = doc.fences
        self.assertEqual(len(fences), 1)
        self.assertTrue(fences[0].closed)
        self.assertEqual(fences[0].end, 4)


class TestTables(unittest.TestCase):
    def test_pipes_in_backticks_are_literal(self):
        cells = mdtable.split_cells(r"| S-01 | `a|b` is one cell |")
        self.assertEqual(cells, ["S-01", "`a|b` is one cell"])

    def test_escaped_pipe(self):
        cells = mdtable.split_cells(r"| a \| b | c |")
        self.assertEqual(cells, ["a | b", "c"])

    def test_missing_trailing_pipe_tolerated(self):
        cells = mdtable.split_cells("| a | b")
        self.assertEqual(cells, ["a", "b"])

    def test_malformed_fixture_parse(self):
        doc = mdfence.split_fences(MALFORMED.read_text(encoding="utf-8"))
        tables, issues = mdtable.parse_tables(doc)
        # the fenced pseudo-table must not be parsed
        self.assertEqual(len(tables), 2)
        nodelim = [i for i in issues if i.id == "TBL-NODELIM"]
        self.assertEqual(len(nodelim), 1)
        self.assertEqual(nodelim[0].section, "Missing delimiter row")
        # pipes-in-backticks table parses with correct arity
        t0 = tables[0]
        self.assertEqual(len(t0.header), 2)
        self.assertEqual(len(t0.rows[0][1]), 2)

    def test_kv_blocks(self):
        doc = mdfence.split_fences(GOOD.read_text(encoding="utf-8"))
        blocks = mdtable.parse_kv_blocks(doc)
        self.assertEqual(len(blocks), 1)
        blk = blocks[0]
        self.assertEqual(blk.site, "core/src/rng.c:21")
        self.assertEqual(blk.kv["combiner"], "XOR")
        self.assertEqual(blk.kv["ordering_binding"], "n/a-commutative")


class TestWidths(unittest.TestCase):
    def test_grammar(self):
        self.assertEqual(widths.parse_width("256").bits, 256)
        self.assertEqual(widths.parse_width("32 bytes").bits, 256)
        self.assertEqual(widths.parse_width("32B").bits, 256)
        self.assertEqual(widths.parse_width("256 + 32").bits, 288)
        self.assertEqual(widths.parse_width("n/a (source)").kind, "na")
        self.assertEqual(widths.parse_width("UNKNOWN").kind, "unknown")
        self.assertEqual(widths.parse_width("wide").kind, "bad")


# ----------------------------------------------------------- FM normalisation

class TestFmCatalogueGolden(unittest.TestCase):
    """Every §9 entry: formatting-only mutations must still match; one
    substantive word change must not."""

    @classmethod
    def setUpClass(cls):
        cls.catalogue = taxonomy.parse_catalogue(SPEC)

    def test_catalogue_self_validates(self):
        self.assertEqual(len(self.catalogue), 49)

    def test_golden(self):
        for fid, entry in self.catalogue.items():
            text = entry.text
            words = text.split()
            first = next(w for w in words if len(w) > 3)
            m1 = text.replace(first, f"`{first}`", 1)              # backticks
            m2 = "**" + text.replace("⇒", "→") + "**"               # bold + arrow
            m3 = text.replace(" ", " ", 1) + "."            # NBSP + period
            m4 = text.upper()                                       # case
            for label, mut in (("backticks", m1), ("bold/arrow", m2),
                               ("nbsp/period", m3), ("case", m4)):
                self.assertEqual(taxonomy.norm_fm(mut), entry.norm,
                                 f"{fid} {label} mutation must still match")
            bad = text.replace(first, "xyzzy", 1)
            self.assertNotEqual(taxonomy.norm_fm(bad), entry.norm,
                                f"{fid} substantive change must not match")


# ----------------------------------------------------------------- acceptance

class TestAcceptance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.good = run(GOOD, TREZOR_REPO)
        cls.bad = run(BAD, TREZOR_REPO)
        cls.coldcard = run(COLDCARD, COLDCARD_REPO)

    def test_good_is_clean(self):
        errors = [f for f in self.good.failures if f.severity == "error"]
        self.assertEqual(errors, [],
                         "trezor_good must yield zero errors:\n"
                         + "\n".join(f"{f.id}: {f.message}" for f in errors))
        warns = [f for f in self.good.failures if f.severity == "warn"]
        self.assertEqual(warns, [],
                         "trezor_good must yield zero warnings:\n"
                         + "\n".join(f"{f.id}: {f.message}" for f in warns))

    def test_decorated_source_id_is_named_not_reported_absent(self):
        """A degradation row whose Source ID carries a parenthetical.

        The check matches that column exactly, so `S-01 (CPU serial)` used to
        read as no row at all — and "degradation matrix has no returns error row
        for S-01" was true in letter, false in substance. A run spent a whole
        phase rewriting the failure-mode column, which was already correct, then
        gave up; the next phase inherited the unwritten matrix and burned 27M
        prompt tokens on it.
        """
        text = GOOD.read_text(encoding="utf-8")
        i = text.index("## Degradation matrix")
        head, deg = text[:i], text[i:]
        sid = next(s for s in ("S-01", "S-02") if f"| {s} |" in deg)
        deg = deg.replace(f"| {sid} |", f"| {sid} (some detail) |")
        res = run_text(head + deg, TREZOR_REPO)
        ids = [f.id for f in res.failures if f.severity == "error"]

        self.assertIn("DEG-SOURCE-DECORATED", ids,
                      f"decorated Source ID still reported as absent: {ids}")
        self.assertNotIn("DEG-ROW-MISSING", ids,
                         "both fired — the model gets contradictory advice")
        f = next(x for x in res.failures if x.id == "DEG-SOURCE-DECORATED")
        self.assertIn(f"exactly '{sid}'", f.remedy)
        self.assertIn(f"{sid} (some detail)", f.message)
        self.assertTrue(f.anchor, "no anchor, so nothing to paste into edit_note")

    def test_closed_vocab_value_may_carry_its_explanation(self):
        """`none — <reason>` is the right answer plus a useful reason.

        A literal comparison rejected it, EXT-COMMIT-MISSING then fired because
        the role had not parsed as 'none', and the six resulting errors survived
        four repair attempts in a phase that cost 20.8M prompt tokens. The model
        never touched the actual problem, because the message named the
        vocabulary and the vocabulary was already correct.
        """
        text = GOOD.read_text(encoding="utf-8")
        self.assertIn("- external_entropy_role: none", text)
        explained = text.replace(
            "- external_entropy_role: none",
            "- external_entropy_role: none — all inputs are device-local or "
            "user-supplied at setup time. No host/device protocol involved.")
        res = run_text(explained, TREZOR_REPO)
        ids = [f.id for f in res.failures if f.severity == "error"]
        self.assertNotIn("EXT-VOCAB", ids, f"explained value rejected: {ids}")
        self.assertNotIn("EXT-COMMIT-MISSING", ids,
                         "role did not parse as 'none', so the downstream "
                         f"commitment check fired too: {ids}")
        self.assertEqual(ids, [], ids)

    def test_a_genuinely_wrong_role_still_fires_and_names_the_convention(self):
        text = GOOD.read_text(encoding="utf-8").replace(
            "- external_entropy_role: none",
            "- external_entropy_role: mostly harmless")
        res = run_text(text, TREZOR_REPO)
        f = next((x for x in res.failures if x.id == "EXT-VOCAB"), None)
        self.assertIsNotNone(f, "an invalid role no longer fires")
        self.assertIn("start the value with", f.remedy)
        self.assertIn("kept", f.remedy)     # says the explanation may stay

    def test_bad_fires_each_defect(self):
        """Acceptance 1: every defect class present, distinct fingerprints."""
        errors = [f for f in self.bad.failures if f.severity == "error"]
        ids = [f.id for f in errors]
        required = [
            "CIT-BLOCK-MISMATCH", "CIT-LINE-OFFSET", "CIT-BUILDGUARD-WEAK",
            "COH-SE-LAYER", "TBL-SHAPE", "FM-CAT-MISMATCH",
            "FM-CLOSURE-UNKNOWN", "ACC-WIDTH-AS-ENTROPY",
        ]
        for rid in required:
            self.assertIn(rid, ids, f"{rid} did not fire")
        picked = []
        for rid in required:
            picked.append(next(f for f in errors if f.id == rid))
        fps = [f.fingerprint for f in picked]
        self.assertEqual(len(fps), len(set(fps)),
                         "acceptance-1 failures must have distinct fingerprints")
        self.assertFalse(self.bad.ok)

    def test_bad_has_no_unexpected_error_ids(self):
        """The error profile must stay explainable — no new check may fire
        on trezor_bad without this test being updated on purpose."""
        allowed = {
            "PROV-PLACEHOLDER", "TBL-SHAPE", "FM-CAT-MISMATCH",
            "FM-CAT-SWAP", "FM-CLOSURE-LAYER", "FM-CLOSURE-UNKNOWN",
            "COH-SE-LAYER", "CIT-PATH-MISSING", "CIT-BLOCK-MISMATCH",
            "CIT-BUILDGUARD-WEAK", "CIT-LINE-OFFSET",
            "CIT-SYMBOL-ALL-ABSENT", "ACC-WIDTH-AS-ENTROPY",
            "MIX-SOURCE-ORPHAN", "DEG-ROW-MISSING",
        }
        got = {f.id for f in self.bad.failures if f.severity == "error"}
        self.assertEqual(got - allowed, set())

    def test_coldcard_bottleneck(self):
        """Acceptance 2: exactly one WID-BOTTLENECK, narrowest == 32."""
        errors = [f for f in self.coldcard.failures
                  if f.severity == "error"]
        self.assertEqual([f.id for f in errors], ["WID-BOTTLENECK"],
                         "coldcard must yield exactly one WID-BOTTLENECK "
                         "and no other errors:\n" + "\n".join(
                             f"{f.id}: {f.message}" for f in errors))
        self.assertEqual(self.coldcard.derived["narrowest_hop"]["bits"], 32)


# ----------------------------------------------------------------- provenance

class TestProvenance(unittest.TestCase):
    def test_resolve_against_skill_repo(self):
        # the skill repo itself is a real git repo; offline
        prov = resolve_provenance(ROOT, allow_dirty=True, allow_no_remote=True)
        self.assertRegex(prov.sha, r"^[0-9a-f]{40}$")
        self.assertRegex(prov.date, r"^\d{4}-\d{2}-\d{2}$")

    def test_plain_directory_raises(self):
        """A directory with no git repository above it has no provenance.

        This must use a tempdir, not a fixture. tests/fixtures/repos/* sit
        INSIDE this repo, so `git -C` walks up and resolves the skill repo
        itself — the call succeeds. The test still passed for years because the
        working tree was dirty during development and resolve_provenance raised
        on the uncommitted changes instead. Committing everything made the tree
        clean and the false pass surfaced. It was asserting that an exception
        was raised, never which one.
        """
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ProvenanceError):
                resolve_provenance(Path(d))

    def test_dirty_tree_raises_for_the_dirty_reason(self):
        """The exception the previous test was actually catching."""
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            for args in (["init", "-q"], ["config", "user.email", "t@e.st"],
                         ["config", "user.name", "t"],
                         ["remote", "add", "origin", "https://example.invalid/r"]):
                subprocess.run(["git", "-C", str(repo)] + args, check=True,
                               capture_output=True)
            (repo / "f.txt").write_text("one\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True,
                           capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "i"],
                           check=True, capture_output=True)
            resolve_provenance(repo)                    # clean: resolves
            (repo / "f.txt").write_text("two\n", encoding="utf-8")
            with self.assertRaises(ProvenanceError) as ctx:
                resolve_provenance(repo)
            self.assertIn("uncommitted", str(ctx.exception))

    def test_injected_provenance_used_verbatim(self):
        res = run(GOOD, TREZOR_REPO)
        self.assertEqual(res.run["commit"], "d" * 40)
        self.assertEqual(res.run["commit_date"], "2026-02-01")


# ------------------------------------------------------------------ citations

class TestCitationMechanics(unittest.TestCase):
    def test_nn_prefix_stripped(self):
        norm = citations._norm_block(["15 |     int status = atcab_random(buf + off);"])
        self.assertEqual(norm, ["int status = atcab_random(buf + off);"])

    def test_elision_segments_match(self):
        segs = citations._segments(["int a;", citations.ELISION, "int c;"])
        self.assertEqual(segs, [["int a;"], ["int c;"]])
        self.assertIsNotNone(citations._match_from(
            segs, ["int a;", "int b;", "int c;"]))
        self.assertIsNone(citations._match_from(
            segs, ["int c;", "int b;", "int a;"]))

    def test_path_rejected_in_url_and_placeholder(self):
        self.assertIsNone(citations.PATH_RE.search(
            "see https://github.com/foo/bar.c:12"))
        self.assertIsNone(citations.PATH_RE.search("<core/src/se.c:15>"))

    def test_sconscript_dotted_suffix_matches(self):
        m = citations.PATH_RE.search("`core/SConscript.firmware:33-34`")
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "core/SConscript.firmware")
        self.assertEqual(m.group(2), "33")
        self.assertEqual(m.group(3), "34")



class TestWidthGrammarRegressions(unittest.TestCase):
    """Cells a real run produced that the first grammar wrongly rejected.

    15 of 16 WID-PARSE errors on that run were this parser being narrow, not
    the model being wrong. Form is now permissive; meaning stays strict.
    """

    def test_accepts_forms_seen_in_the_wild(self):
        from entropy_validator.widths import parse_width as pw
        for cell, kind, bits in [
            ("256 (SHA-256 digest)", "bits", 256),   # trailing explanation
            ("256-bit signature", "bits", 256),      # unit spelled out
            ("128 or 256", "bits", 128),             # 12-word vs 24-word build
            ("256 + variable", "atleast", 256),      # sum with a variable term
            ("variable (string)", "variable", None),  # user-entered dice string
            ("n/a (source)", "na", None),            # must not split on the "/"
            ("~128", "bits", 128),                   # honest estimate marker
        ]:
            w = pw(cell)
            self.assertEqual((w.kind, w.bits), (kind, bits), cell)

    def test_still_rejects_a_word_count(self):
        """A mnemonic length is not bits of entropy — that distinction is the
        whole point of the column, so it stays an error."""
        from entropy_validator.widths import parse_width as pw
        self.assertEqual(pw("12 or 24 words").kind, "words")

    def test_still_rejects_nonsense(self):
        from entropy_validator.widths import parse_width as pw
        for cell in ("banana", "", "  "):
            self.assertEqual(pw(cell).kind, "bad", repr(cell))


class TestBottleneckFloor(unittest.TestCase):
    """The bottleneck check measures against an absolute floor, not a claim.

    A 12-word wallet declares seed_chain.bits = 128 and genuinely delivers it;
    measuring against a hardcoded 256 called its own design a defect. But
    measuring against the declared value is vacuous, because the Coldcard shape
    declares 32 — the width it actually delivers. BIP39 seeds are 128-256 bits,
    so 128 is sound and 32 is not, whatever the artifact claims.
    """

    def test_floor_is_the_bip39_minimum(self):
        from entropy_validator.taxonomy import SEED_FLOOR_BITS
        self.assertEqual(SEED_FLOOR_BITS, 128)

    def test_128_bit_seed_is_not_a_bottleneck(self):
        from entropy_validator.taxonomy import SEED_FLOOR_BITS
        self.assertFalse(128 < SEED_FLOOR_BITS)

    def test_32_bit_reseed_is_a_bottleneck(self):
        from entropy_validator.taxonomy import SEED_FLOOR_BITS
        self.assertTrue(32 < SEED_FLOOR_BITS)


class TestSiteRefDecoration(unittest.TestCase):
    """A '### Site' heading may explain itself, as vocabulary cells may.

    SITE_REF_RE is anchored, so a heading like
        ### Site main/random.c:71-136 (`get_random_internal` - core combiner)
    fell through to line 0, which matches no hop — and MIX-HOP-UNDOCUMENTED then
    reported "no mixing site documents it" about a site documented twice over.
    One run spent five gate attempts and ~110M prompt tokens re-adding sites
    that were already there.
    """

    def test_a_decorated_site_heading_still_resolves(self):
        from entropy_validator.mixing import _site_ref
        plain = _site_ref("main/random.c:71-136")
        self.assertEqual(plain, ("main/random.c", 71))
        for decorated in (
                "main/random.c:71-136 (`get_random_internal` - core combiner)",
                "main/random.c:71-136 [the core combiner]",
                "main/random.c:71-136 — core combiner"):
            self.assertEqual(_site_ref(decorated), plain, decorated)

    def test_an_undecorated_ref_is_unchanged(self):
        from entropy_validator.mixing import _site_ref
        self.assertEqual(_site_ref("core/embed/rng.c:21"),
                         ("core/embed/rng.c", 21))
        self.assertEqual(_site_ref("`core/embed/rng.c:21`"),
                         ("core/embed/rng.c", 21))



if __name__ == "__main__":
    unittest.main(verbosity=2)
