#!/usr/bin/env python3
"""A build-guard claim that names its build file must be accepted.

BUILD_FILE_RE is `$`-anchored because it classifies a path. Reused to search
prose it can never match, because in a sentence the build file is always
decorated with a line range or punctuation. On a real trezor-firmware run that
told the model its citation named no build file when it named one in the same
clause, and the repair loop -- whose remedy was "cite the build file" -- burned
38.4M tokens re-citing the file it had already cited.

Same shape as the six comparisons swept in 34f71c6: a checker comparing a
self-explaining value exactly, then reporting absence.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator.citations import (  # noqa: E402
    BUILD_FILE_IN_TEXT_RE, BUILD_FILE_RE, PROPOSAL_FIELD_RE)


class TestBuildFileInProse(unittest.TestCase):
    def test_the_decorated_forms_a_report_actually_writes(self):
        for ctx in (
            "blocked by build.rs gate at core/embed/crypto/build.rs:198-204.",
            "selected in `SConscript.firmware`, line 42",
            "guarded by BR2_PACKAGE_X in configs/foo_defconfig",
            "the linker script in Makefile.include drops it",
            "see package/libsecp256k1/libsecp256k1.mk for the flags",
            "CMakeLists.txt:12 adds the define",
            "prj.conf enables it",
            "Cargo.toml feature `emulator` pulls it in",
        ):
            with self.subTest(ctx=ctx):
                self.assertTrue(BUILD_FILE_IN_TEXT_RE.search(ctx), ctx)

    def test_it_still_refuses_prose_naming_no_build_file(self):
        for ctx in (
            "guarded by an #ifdef in the C source only",
            "the fallback is unreachable at link time",
            "randomness.c selects the source",
            "see the build documentation",
        ):
            with self.subTest(ctx=ctx):
                self.assertFalse(BUILD_FILE_IN_TEXT_RE.search(ctx), ctx)

    def test_the_path_classifier_is_unchanged(self):
        """The `$`-anchored form is still correct for its own job."""
        self.assertTrue(BUILD_FILE_RE.search("core/embed/crypto/build.rs"))
        self.assertFalse(BUILD_FILE_RE.search("crypto/rand_insecure.c"))


class TestProposalField(unittest.TestCase):
    def test_the_template_field_names_are_recognised(self):
        for line in ("**Remediation:** Add a compile-time guard in rand.h:",
                     "**Suggested fix:**",
                     "**Proposed patch:** replace the memset",
                     "- **Recommended change:** use secequal32"):
            with self.subTest(line=line):
                self.assertTrue(PROPOSAL_FIELD_RE.match(line), line)

    def test_ordinary_prose_and_other_fields_are_not(self):
        for line in ("**Root cause:** the guard is build-only",
                     "**Exploit scenario:** an attacker compiles with -D...",
                     "The remediation is to add a guard.",
                     "**Trace / execution path:** rng.c:85 calls ..."):
            with self.subTest(line=line):
                self.assertFalse(PROPOSAL_FIELD_RE.match(line), line)

class TestBuildVocabIsWordAnchored(unittest.TestCase):
    """`link` unanchored matched inside DEBUG_LINK."""

    def test_a_macro_name_containing_link_is_not_a_build_claim(self):
        from entropy_validator.citations import BUILD_VOCAB_RE
        self.assertFalse(BUILD_VOCAB_RE.search(
            "the original int_entropy is revealed via reset_get_int_entropy "
            "(debug path, guarded by `#if DEBUG_LINK`)"))

    def test_real_build_prose_still_fires(self):
        from entropy_validator.citations import BUILD_VOCAB_RE
        for ctx in ("the fallback is excluded at link time",
                    "guard applied by the build system",
                    "unsupported on this toolchain, guarded",
                    "substituted by the linker"):
            with self.subTest(ctx=ctx):
                self.assertTrue(BUILD_VOCAB_RE.search(ctx), ctx)

    def test_application_fallbacks_are_still_exempt(self):
        """The cluster the soft-word pairing was narrowed for originally."""
        from entropy_validator.citations import BUILD_VOCAB_RE
        for ctx in ("missing-fingerprint fallback",
                    "bounds guard on the input length"):
            with self.subTest(ctx=ctx):
                self.assertFalse(BUILD_VOCAB_RE.search(ctx), ctx)


class TestClaimGrouping(unittest.TestCase):
    """The rule judges a claim, not each citation in it separately."""

    def setUp(self):
        from entropy_validator import citations as C
        self.C = C

    def _cit(self, path, guard=False, context="guarded at build time",
            lines_text=""):
        c = self.C.Citation(path, 1, 9, 42, source="backtick", context=context)
        return (c, path, 1, 9, guard, lines_text)

    def test_the_code_side_citation_does_not_fail_the_claim(self):
        ctx = ("Insecure PRNG at `crypto/rand_insecure.c:26-51` blocked by "
               "build.rs gate at `core/embed/crypto/build.rs:198-204`")
        claims = {ctx: [self._cit("crypto/rand_insecure.c", context=ctx),
                        self._cit("core/embed/crypto/build.rs", guard=True,
                                  context=ctx)]}
        self.assertEqual(self.C._check_build_guards(claims, "report.md"), [])

    def test_a_claim_with_no_build_file_anywhere_still_errors(self):
        ctx = "the insecure path is excluded at build time"
        claims = {ctx: [self._cit("crypto/rand_insecure.c", context=ctx)]}
        fs = self.C._check_build_guards(claims, "report.md")
        self.assertEqual([f.id for f in fs], ["CIT-BUILDGUARD-WEAK"])
        self.assertEqual(fs[0].severity, "error")

    def test_one_failure_per_claim_not_per_citation(self):
        ctx = "guarded at build time"
        claims = {ctx: [self._cit("a.c", context=ctx), self._cit("b.c", context=ctx),
                        self._cit("c.c", context=ctx)]}
        self.assertEqual(len(self.C._check_build_guards(claims, "report.md")), 1)

    def test_a_build_file_with_no_guard_construct_errors(self):
        ctx = "selected at build time"
        claims = {ctx: [self._cit("core/embed/crypto/build.rs", guard=False,
                                  context=ctx)]}
        fs = self.C._check_build_guards(claims, "report.md")
        self.assertIn("no guard construct", fs[0].message)

    def test_a_build_file_named_only_in_prose_warns_rather_than_errors(self):
        """Unverifiable, but not the same mistake as naming none at all."""
        ctx = "excluded at build time; see core/embed/crypto/build.rs"
        claims = {ctx: [self._cit("crypto/rand_insecure.c", context=ctx)]}
        fs = self.C._check_build_guards(claims, "report.md")
        self.assertEqual(fs[0].severity, "warn")

    def test_compiler_optimization_prose_is_not_a_build_claim(self):
        ctx = ("volatile-pointer fallback prevents compiler dead-store "
               "elimination")
        claims = {ctx: [self._cit("crypto/memzero.c", context=ctx)]}
        self.assertEqual(self.C._check_build_guards(claims, "report.md"), [])


class TestMacroPairExemption(unittest.TestCase):
    """The third guard shape: a feature-flag #if in source, paired with the
    #define that sets it. Neither line is a build file (BUILD_FILE_RE) or a
    hard-abort token (GUARD_TOKEN_RE), so specter-diy's entropy chain -- which
    cited exactly this pair correctly, for a real MicroPython board config --
    oscillated for three attempts between "only non-build files" and "build
    file, no guard construct" and still failed with a claim that was true.
    """

    def setUp(self):
        from entropy_validator import citations as C
        self.C = C

    def _cit(self, path, context, lines_text, guard=False):
        c = self.C.Citation(path, 29, 29, 42, source="backtick", context=context)
        return (c, path, 29, 29, guard, lines_text)

    def test_the_specter_diy_shape_is_satisfied(self):
        """#if MICROPY_HW_ENABLE_RNG at rng.c:29, defined (1) at
        mpconfigboard.h:14 -- neither is a build file, neither has a hard
        guard token, and the claim is a selection claim, not an exclusion."""
        ctx = ("hardware path selected by `#if MICROPY_HW_ENABLE_RNG` at "
               "rng.c:29 with value (1) from mpconfigboard.h:14, rng.c "
               "always compiled per stm32/Makefile:307")
        claims = {ctx: [
            self._cit("f469-disco/.../rng.c", ctx,
                      "#if MICROPY_HW_ENABLE_RNG\nuint32_t rng_get(void) {"),
            self._cit("f469-disco/.../mpconfigboard.h", ctx,
                      "#define MICROPY_HW_ENABLE_RNG       (1)"),
            self._cit("f469-disco/.../Makefile", ctx, "\trng.c \\"),
        ]}
        self.assertEqual(self.C._check_build_guards(claims, "report.md"), [])

    def test_it_requires_the_same_macro_name_on_both_sides(self):
        """A #if for one macro and a #define for an unrelated one proves
        nothing about either -- must not be silently accepted."""
        ctx = "selected at build time"
        claims = {ctx: [
            self._cit("a.c", ctx, "#if FEATURE_A"),
            self._cit("b.h", ctx, "#define FEATURE_B (1)"),
        ]}
        fs = self.C._check_build_guards(claims, "report.md")
        self.assertEqual(len(fs), 1)

    def test_it_does_not_excuse_a_genuine_exclusion_claim(self):
        """The regression this must never cause: trezor's insecure-PRNG case
        needs proof the flag CANNOT be set in production (a hard guard), and
        showing that the flag CAN be set (a bare #if/#define pair) must not
        substitute for that -- even if a #define happens to be cited nearby.
        """
        ctx = ("Insecure PRNG guarded by USE_INSECURE_PRNG; NOT SUITABLE FOR "
               "PRODUCTION USE, requires EMULATOR_BUILD or TESTING_BUILD")
        claims = {ctx: [
            self._cit("crypto/rand_insecure.c", ctx, "#ifdef USE_INSECURE_PRNG"),
            self._cit("crypto/config.h", ctx, "#define USE_INSECURE_PRNG 1"),
        ]}
        fs = self.C._check_build_guards(claims, "report.md")
        self.assertEqual(len(fs), 1, "an exclusion claim must still need a "
                         "hard guard token, not just a flag/value pair")

    def test_a_bare_if_with_no_matching_define_still_errors(self):
        ctx = "selected by a flag at build time"
        claims = {ctx: [self._cit("rng.c", ctx, "#if MICROPY_HW_ENABLE_RNG")]}
        fs = self.C._check_build_guards(claims, "report.md")
        self.assertEqual(len(fs), 1)


if __name__ == "__main__":
    unittest.main(verbosity=1)
