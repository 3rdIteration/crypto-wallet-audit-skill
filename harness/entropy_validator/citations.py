"""Citation extraction + verification against the pinned tree (D1).

Extraction is precision-ordered: fence info strings (```c path:5-14), then
backticked spans in cells/prose, then bare text with strict filters.

Verification reads the WORKTREE, not git show (provenance has already proven
worktree == pinned commit; direct reads are faster and work for submodule
content). git show <sha>:<path> is the fallback when a path is absent.

Steps per citation: path resolve -> range sanity -> quoted-block comparison
(exact / LINE-OFFSET / BLOCK-MISMATCH) -> symbol proximity -> build-guard rule.
"""

from __future__ import annotations

import difflib
import keyword
import re

from . import gitsafe
from .textsafety import neutralize
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .mdfence import FencedDoc
from .mdtable import Table
from .records import Failure, Provenance

_EXT = (r"c|h|cc|cpp|cxx|hpp|rs|py|java|js|jsx|ts|tsx|go|kt|kts|rb|sh|ps1|"
        r"mk|cmake|conf|cfg|ini|toml|ya?ml|json|xml|ld|s|asm|md|txt|cs|"
        r"swift|m|mm|scala|php")
_BASE = (r"SConscript[\w.-]*|SConstruct|CMakeLists\.txt|Makefile[\w.-]*|"
         r"Kconfig[\w.-]*|meson\.build|BUILD(?:\.bazel)?|WORKSPACE|"
         r"mpconfig[\w.-]*\.h")
PATH_RE = re.compile(
    r"(?<![\w:/.<>-])((?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(?:" + _EXT + r")"
    r"|(?:[A-Za-z0-9_.-]+/)*(?:" + _BASE + r")):(\d+)(?:\s*[-–]\s*(\d+))?")
BACKTICK_RE = re.compile(r"`([^`\n]+)`")

#: A THIRD caption convention, alongside fence-info (` ```c path:5-14 `) and
#: comment-prefixed (`// path:5-14 - note`): the bare path:line as the
#: fence's own first content line, with no comment marker at all --
#:
#:     ```c
#:     f469-disco/micropython/ports/stm32/rng.c:54
#:     return RNG->DR;
#:     ```
#:
#: Neither existing form recognises this: ANNOTATION_LINE_RE requires a
#: `//|#|--|;` prefix, and it isn't a fence-info tag. So the fence fell
#: through to the walk-back, which found the nearest PRIOR citation within 6
#: non-blank lines instead -- the preceding entropy-inventory table row for
#: an unrelated source, four lines above. The block was bound to that row's
#: citation, diffed against it, and failed: the quote was correct for the
#: caption the model wrote, just not for what the walk-back guessed.
#: Deliberately whole-line anchored, no comment marker required or permitted:
#: a real first line of quoted code that happens to contain a colon (a type
#: annotation, a dict literal) essentially never IS just `path.ext:NN` and
#: nothing else on the line.
BARE_FENCE_CAPTION_RE = re.compile(
    r"^\s*((?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(?:" + _EXT + r")"
    r"|(?:[A-Za-z0-9_.-]+/)*(?:" + _BASE + r")):(\d+)(?:\s*[-–]\s*(\d+))?\s*$")

MAX_FILE_BYTES = 2_000_000

#: Paths that name a copy of a library installed on the audit host rather than
#: code this run can tie to the target: an absolute path, a Windows drive
#: letter, a home directory, or any of the usual install roots. Vendor source
#: supplied via --libs is addressed as `vendor/<pkg>-<version>/…` and is pinned;
#: these are not.
UNPINNED_RE = re.compile(
    r"(^/|^[A-Za-z]:[\\/]|^~|(^|[\\/])(site-packages|dist-packages|node_modules"
    r"|\.venv|venv|virtualenv|Python\d+|lib/python[\d.]+)([\\/]|$))")

#: The same idea applied to the raw line a citation was lifted from. The path
#: itself arrives trimmed — the extractor turns `C:\...\embit\ec.py:217` into
#: `embit/ec.py` — so the evidence that it was an installed copy survives only
#: in the surrounding text, where it is not anchored at the start. The drive
#: letter must stand alone: `https://` ends in `s:/`, and a Jade finding that
#: quoted a `wget https://…` line was rejected as "an installed copy".
UNPINNED_CONTEXT_RE = re.compile(
    r"((?<![A-Za-z0-9])[A-Za-z]:[\\/]|(^|[\s(`\"'])~?[\\/]?(site-packages|dist-packages"
    r"|node_modules|\.venv|virtualenv)[\\/])")
QUOTE_WALKBACK_LINES = 6
SYMBOL_WINDOW = 3
#: Symbols are also accepted if they appear this far ABOVE the cited range —
#: citing a branch inside a function is legitimate, and the function's own name
#: sits at its header, which a +/-3 window misses. Asymmetric on purpose: a
#: symbol far BELOW the citation is still a miss.
SYMBOL_WINDOW_ABOVE = 40

CODE_LANGS = {"c", "h", "cpp", "cc", "cxx", "rust", "rs", "py", "python",
              "java", "js", "ts", "go", "sh", "bash", "toml", "yaml", "yml",
              "ini", "conf", "cmake", "make", "mk", "scons", "python3", ""}
SKIP_LANGS = {"json", "markdown", "md", "tool", "tool_output", "text"}

SYMBOL_RE = re.compile(r"`([A-Za-z_][A-Za-z0-9_:]{2,})(?:\(\))?`")
SYMBOL_STOPLIST = {c.lower() for c in (
    "M O A T D-NONE D-SEEDED D-DERIVED D-PUBLIC XOR HASH DRBG-RESEED "
    "CONCAT-TRUNCATE ARITHMETIC REPLACE SELECT SETUP PER-TX PER-SESSION "
    "BOOT PROVISION read expand transport consume file line none found "
    "true false yes no n/a UNKNOWN UNRESOLVED width_in width_out").split()}
# Language keywords are not symbols. A run demanded that 'finally' appear near a
# cited line and, finding it 49 lines away, told the model to move the citation
# there — away from the code the row was actually about.
SYMBOL_STOPLIST |= set(keyword.kwlist) | {
    "if", "else", "for", "while", "try", "except", "finally", "with", "return",
    "class", "def", "self", "null", "void", "static", "const", "public"}


def _only_on_import_lines(lines: list[str], sym: str) -> bool:
    """True when a symbol's every occurrence is an import statement.

    A module name like `embit` occurs at line 1 and nowhere else, so the symbol
    check reported it 'absent' from the cited signing call and the remedy
    proposed citing the import instead — strictly worse than the citation the
    model already had.
    """
    pat = re.compile(r"(?<![\w])" + re.escape(sym) + r"(?![\w])")
    seen = False
    for l in lines:
        if pat.search(l):
            seen = True
            if not re.match(r"\s*(?:from\s+\S+\s+)?import\b|\s*#include\b", l):
                return False
    return seen

# Fires the build-guard rule only for claims about what the BUILD selects or
# links. Bare "fallback"/"guard" are deliberately NOT here: application code
# legitimately describes a "missing-fingerprint fallback" or a "bounds guard",
# and treating those as build-system claims produced a false-positive cluster
# on a real run. Either an unambiguous build token, or a soft word paired with
# build/link context.
_BUILD_HARD = (r"#error|cfg!|kconfig|sconscript|sconstruct|cmakelists|makefile|"
               r"prj\.conf|meson\.build|build\.rs|defconfig|compile_error|"
               r"static_assert|compile[- ]time(?![- ]?(?:constant|value|literal|zero))|"
               r"linker|\.mk\b|sdkconfig")
_BUILD_SOFT = r"fallback|guard|bail|unsupported|substitut"
#: Word-anchored. Unanchored `link` matched inside the macro name DEBUG_LINK,
#: so "revealed via reset_get_int_entropy (debug path, guarded by
#: `#if DEBUG_LINK`)" was read as a build-system claim and demanded a build file
#: -- on a line documenting an entropy reveal, not a build. The English words
#: are what this is meant to catch, not substrings of identifiers.
_BUILD_CTX = (r"\bbuild|\blink|\bcompil|\btoolchain|\btarget|\bmakefile|"
              r"\bcmake|\bkconfig|\bobjcopy|\bnm\b|symbol resolution")
BUILD_VOCAB_RE = re.compile(
    rf"(?:{_BUILD_HARD})|(?:(?:{_BUILD_SOFT})[^.\n]{{0,80}}(?:{_BUILD_CTX}))"
    rf"|(?:(?:{_BUILD_CTX})[^.\n]{{0,80}}(?:{_BUILD_SOFT}))", re.I)
BUILD_FILE_RE = re.compile(
    r"(?i)(?:^|/)(?:sconscript[\w.-]*|sconstruct|cmakelists\.txt|"
    r"makefile[\w.-]*|[^/]*\.mk|kconfig[\w.-]*|prj\.conf|build\.rs|"
    r"meson\.build|mpconfig[\w.-]*\.h|sdkconfig[\w.-]*|[^/]*\.cmake|"
    r"cargo\.toml|[\w.-]*_defconfig|defconfig|config\.in|"
    # An OS image build profile governs security symbols as directly as a
    # board header does: a defconfig decides which packages exist in the
    # image, kernel.config which drivers, busybox.config whether a shell
    # exists at all, boot_cmdline.txt what console the kernel opens.
    r"[^/]*\.config|external\.desc|boot_cmdline\.txt|boot_config\.txt|"
    r"genimage[\w.-]*\.cfg|post-build\.sh|post-image[\w.-]*\.sh|"
    r"dockerfile[\w.-]*|os-build\.sh|build\.sh|"
    # luckfox drives its build from shell rather than a defconfig, and the
    # real driver is the container ENTRYPOINT (os-build.sh), not the
    # build.sh a reader finds first. An assert-*.sh is a build file in the
    # sense that matters here: it is what performs the exclusion.
    r"build-local\.sh|assert-[\w.-]*\.sh)$")
#: BUILD_FILE_RE is anchored with `$` because it classifies a *path*. Reusing it
#: to search prose silently never matches: in a sentence the build file is always
#: decorated — "build.rs gate at core/embed/crypto/build.rs:198-204" — so the
#: anchor lands on ":198-204." and the citation that DID name its build file was
#: told it named none. Seventh instance of that pattern; see the sweep in
#: tests/test_buildguard.py. This variant ends the match at the filename.
#: Compiler-optimization prose trips the soft pairing (fallback + compil) while
#: making no claim about what the build selects. A Strengths row reading
#: "volatile-pointer fallback prevents compiler dead-store elimination" was
#: asked to name the build file that guards it; there is none, and none is
#: needed. Excluded unless the context also uses hard build vocabulary.
OPTIMIZATION_CTX_RE = re.compile(
    r"(?i)dead[- ]store|optimi[sz]|inlin|constant[- ]fold|elimination|"
    r"-O[0-3sgz]\b|volatile")

BUILD_FILE_IN_TEXT_RE = re.compile(
    r"(?i)(?:^|[\s`'\"(/])(?:sconscript[\w.-]*|sconstruct|cmakelists\.txt|"
    r"makefile[\w.-]*|[\w.-]+\.mk|kconfig[\w.-]*|prj\.conf|build\.rs|"
    r"meson\.build|mpconfig[\w.-]*\.h|sdkconfig[\w.-]*|[\w.-]+\.cmake|"
    r"cargo\.toml|defconfig[\w.-]*|[\w.-]*_defconfig|config\.in|"
    r"[\w.-]+\.config|external\.desc|boot_cmdline\.txt|boot_config\.txt|"
    r"genimage[\w.-]*\.cfg)(?![\w.-])")

#: A fenced block under a **Remediation:** field is code the report is PROPOSING,
#: not code it is quoting. Binding it to the nearest citation and diffing it
#: against the tree makes a correctly-written remediation structurally unable to
#: pass: it differs from the source on purpose. Anchored on the template's own
#: field names so a quote cannot dodge verification by mislabelling itself.
PROPOSAL_FIELD_RE = re.compile(
    r"(?i)^\s*(?:[-*]\s*)?\*\*(?:Remediation|Suggested fix|Proposed "
    r"(?:fix|change|patch)|Recommended change)\s*:?\*\*")

GUARD_TOKEN_RE = re.compile(
    r"#error|static_assert|compile_error!|panic!|bail|cfg!|unsupported|"
    r"message\s*\(\s*(?:FATAL_ERROR|SEND_ERROR)|#warning|error\s*\(|"
    # A script-orchestrated build asserts in shell. luckfox gates its image
    # on assert-readonly-rootfs.sh and friends, which abort with `exit 1`;
    # none of the compiled-language forms above appear anywhere in them.
    # `set -e` is deliberately NOT here: it is ambient, present in almost
    # every script, and would make this match on nothing in particular.
    r"exit\s+[1-9][0-9]*|\bdie\b|\bfatal\b", re.I)

#: A THIRD guard shape, alongside a build file and a hard #error token:
#: ordinary embedded-C feature-flag conditional compilation, gating whether a
#: source file's code exists in the binary at all -- `#if MICROPY_HW_ENABLE_RNG`
#: in rng.c, the macro pinned by `#define MICROPY_HW_ENABLE_RNG (1)` in a board
#: config header. Neither line is a build file (rng.c fails BUILD_FILE_RE) nor
#: a hard-abort token (#if is not #error), so specter-diy's entropy chain --
#: which cites exactly this pair correctly -- had no way to satisfy the rule at
#: all: it oscillated between "only non-build files" and "build file, no guard
#: construct" for three attempts and still failed with a claim that was true.
PREPROC_IF_RE = re.compile(r"#\s*if(?:n?def)?\s+([A-Za-z_]\w*)")
PREPROC_DEFINE_RE = re.compile(r"#\s*define\s+([A-Za-z_]\w*)")

#: Deliberately narrow, modelled on the actual vocabulary of a genuine
#: EXCLUSION claim (trezor's rand_insecure.c: "NOT SUITABLE FOR PRODUCTION
#: USE", "requires EMULATOR_BUILD or TESTING_BUILD"). The macro-pair exemption
#: below must never apply to that shape: showing that a flag CAN be set (the
#: #if/#define pair) is not evidence that it CANNOT be set in production,
#: which is exactly what an exclusion claim asserts and only a hard guard
#: token proves. This vocabulary is checked so the exemption stays scoped to
#: plain feature selection ("this is the path that gets compiled in") and
#: never substitutes for the proof an exclusion claim actually requires.
EXCLUSION_CLAIM_RE = re.compile(
    r"(?i)\bmust not\b|\bnever (?:link|compile|include|ship)|\bprevent|"
    r"\bforbid|\binsecure\b|not suitable for production|"
    r"\brequires?\s+(?:EMULATOR|TESTING|DEBUG)_BUILD\b|\bblocked?\b")


#: The construct by which a build file SELECTS what gets compiled, as opposed
#: to the hard token by which it REFUSES to compile something. A claim that
#: names the path the build takes is proved by the line that takes it --
#: `add_definitions(-DEMULATOR)` under `if(${KK_EMULATOR})`, a Cargo
#: `[target.'cfg(not(target_arch = "arm"))']` gate, `#define
#: MICROPY_HW_ENABLE_RNG (1)`. All three were cited exactly right and all
#: three were told they contained no guard construct, because the only bar on
#: offer was the one an EXCLUSION claim has to clear.
BUILD_SELECT_RE = re.compile(
    r"(?i)add_definitions|target_compile_definitions|add_compile_definitions|-D[A-Z_][A-Z0-9_]*|\bif\s*\(|\belse?if\s*\(|\boption\s*\(|\bset\s*\(|#\s*(?:define|if|ifdef|ifndef|elif)|\bcfg\s*\(|features\s*=|default-features|\[target\.|\bifn?eq\s*\(|\bifn?def\b|CPPDEFINES|env\.Append|CFLAGS\s*\+?=|\bCONFIG_[A-Z0-9_]+|\bBR2_[A-Z0-9_]+")

#: A claim reporting that a guard is MISSING is evidenced by the source that
#: lacks it. passport2 wrote "This is called unconditionally — no `#ifdef
#: PRODUCTION_BUILD` or `#ifdef LOCKED` guard" and was asked to cite the build
#: file performing the exclusion whose absence is the finding. Same shape as
#: reading "no health tests present" as evidence of health tests.
ABSENT_GUARD_RE = re.compile(
    r"(?i)\b(?:no|without|lacks?|missing|absent|not)\s+(?:\S+\s+){0,6}?"
    r"(?:guard|#\s*ifn?def|#\s*if\b|gated?|conditional)|"
    r"\bunconditional(?:ly)?\b|\bungated\b|"
    # ...and one that says the guard is BROKEN. keystone3: "guard TEST_MODE
    # against PRODUCTION_BUILD ... the macro is never defined ... the guard is
    # non-functional". The evidence is the source and a grep, exactly as for a
    # missing guard; demanding the build file that selects the code asked for
    # proof of the opposite of the finding, for eight rounds.
    r"\bnever\s+(?:defined|set)\b|\balways\s+undefined\b|"
    r"\bnon-?functional\b|\bineffective\b|\bhas\s+no\s+effect\b|"
    r"\bdead\s+guard\b|\bguard\s+is\s+dead\b")


def _enclosing_call(lines: list[str], a: int, lookback: int = 40) -> str:
    """The line that opens the multi-line call containing line `a` (1-based),
    or "" if `a` is not inside one.

    x1 cited `firmware.cmake:163`, the `USE_SIMULATOR=0` line of an
    `add_compile_definitions(` call that opens on 162. The cited line is the
    right one -- it is the value -- but it carries no selecting construct of its
    own, so a correct selection claim read as "no guard construct".
    """
    depth = 0
    for i in range(a - 2, max(-1, a - 2 - lookback), -1):
        line = lines[i]
        depth += line.count(")") - line.count("(")
        if depth < 0:
            return line
    return ""


def _macro_pair_satisfies(group, context: str) -> bool:
    """True when the group shows a feature-flag conditional AND its value,
    for the same macro, and the claim is not phrased as an exclusion."""
    if EXCLUSION_CLAIM_RE.search(context):
        return False
    if_macros = set()
    define_macros = set()
    for _cit, _rel, _a, _b, _has_guard, lines_text in group:
        if_macros.update(m.group(1) for m in PREPROC_IF_RE.finditer(lines_text))
        define_macros.update(
            m.group(1) for m in PREPROC_DEFINE_RE.finditer(lines_text))
    return bool(if_macros & define_macros)

#: A quote may open with an annotation line the agent wrote to label it, e.g.
#: `# psbt_parser.py:190-224 - output classification`. That is a caption, not a
#: claim about file contents, and on a real run it produced 15 of 17 spurious
#: CIT-BLOCK-MISMATCH hits — burying the 2 genuine ones and wasting the repair
#: budget. A comment line naming the cited path is dropped before comparison.
#: Deliberately narrow: it must be a comment AND mention a path-like token, so
#: a real source comment is never silently discarded.
ANNOTATION_LINE_RE = re.compile(
    r"^\s*(?://|#|--|;)\s*[\w./+-]+\.[A-Za-z0-9_+-]{1,12}\s*:\s*\d+"
    # A caption may name several discrete lines -- `config.h:23,26,29,38`
    # is how a report quotes four #undef lines out of one header. Without
    # this the caption was not recognised at all, so the quote fell
    # through to the walk-back and bound to a DIFFERENT file's citation.
    r"(?:\s*,\s*\d+)*"
    r"(?:\s*[-–]\s*\d+)?\s*(?:[-—:–].*)?$")

#: An audit's most common claim is that something is MISSING. "no gap_limit
#: check at psbt_views.py:345" cites the place a control should be and names the
#: symbol precisely because it is absent — so requiring that symbol to be
#: present is exactly backwards. On a real run this check drove the model to
#: spend four rewrites DELETING symbol names from its own cells to appease it,
#: degrading the artifact. When the surrounding text asserts absence, symbol
#: proximity is not evidence of anything and is skipped.
ABSENCE_CLAIM_RE = re.compile(
    r"\b(?:no|not|non|none|never|without|absent|missing|lacks?|lacking|"
    r"unconstrained|unbounded|unchecked|unverified|0 hits|does not|isn't|"
    r"is not|nowhere)\b", re.I)

ELISION = object()   # marker inside normalised quote streams


@dataclass
class Citation:
    path: str
    a: int
    b: int
    line_no: int                 # line of the notes where the citation appears
    source: str = "bare"         # fence-info|backtick|bare|verdict|table-cell
    quote: list = field(default_factory=list)   # [(notes_line_no, text)]
    context: str = ""            # row/sentence text for symbol + vocab analysis

    @property
    def ref(self) -> str:
        return f"{self.path}:{self.a}" + (f"-{self.b}" if self.b and self.b != self.a else "")


#: A path built by prefixing onto itself, e.g.
#:
#:     bootloader/platforms/stm32f469disco/bootloader
#:     bootloader/platforms/stm32f469disco/bootloader
#:     bootloader/platforms/stm32f469disco/bootloader/bl_syscalls.c
#:
#: Reporting that as "ambiguous" sends the model to choose between candidate
#: files, when what it has to do is delete a prefix -- and a run spent three
#: repair rounds making the string longer. Detected as the longest leading
#: directory run that repeats immediately.
def self_concatenated_prefix(path: str):
    segs = [x for x in (path or "").replace("\\", "/").split("/") if x]
    # look for segs[0:k] == segs[k:2k], longest k first so the message names
    # the whole duplicated run rather than a one-segment coincidence
    for k in range(len(segs) // 2, 0, -1):
        if segs[:k] == segs[k:2 * k]:
            return "/".join(segs[:k])
    return None


def norm_rel(p: str) -> str:
    p = p.strip().replace("\\", "/")
    p = re.sub(r"^\./+", "", p)
    return p


class RepoIndex:
    """One-time file index over the worktree (fixtures are plain dirs, so this
    is os.walk, not git ls-files). Content reads are cached; >2 MB skipped."""

    def __init__(self, repo, skip_dirs=("audit-notes",), vendor=None):
        self.repo = Path(repo)
        self.vendor = Path(vendor) if vendor else None
        self.paths: dict[str, Path] = {}
        self.lower: dict[str, str | None] = {}
        self.basename: dict[str, list[str]] = {}
        self._cache: dict[str, list[str] | None] = {}
        skip = {".git", "node_modules", "__pycache__", *skip_dirs}
        for dirpath, dirnames, filenames in __import__("os").walk(self.repo):
            # Also skip any audit-notes* sibling: a renamed previous run left
            # audit-notes_20260811-1827/ inside the tree, and the capability probe
            # read its harness logs as evidence the TARGET handles sighash — the
            # audit citing its own transcript back at itself.
            dirnames[:] = [d for d in dirnames
                           if d not in skip and not d.startswith("audit-notes")]
            for fn in filenames:
                full = Path(dirpath) / fn
                rel = full.relative_to(self.repo).as_posix()
                self.paths[rel] = full
                lk = rel.lower()
                self.lower[lk] = rel if lk not in self.lower else None
                self.basename.setdefault(fn.lower(), []).append(rel)

        # Dependency source, addressed as `vendor/<pkg>-<ver>/...`. A finding may
        # need to cite the library that performs a check on the target's behalf,
        # and without this every such citation is CIT-PATH-MISSING — which would
        # push the model away from the one habit we are trying to instil.
        #
        # Vendor files are deliberately kept OUT of `lower` and `basename`: those
        # power the relocation fallback, and a bare `psbt.py` silently resolving
        # into a library would let library code be cited as target evidence.
        if self.vendor and self.vendor.is_dir():
            for dirpath, dirnames, filenames in __import__("os").walk(self.vendor):
                dirnames[:] = [d for d in dirnames
                               if d not in {".git", "__pycache__", "node_modules"}]
                for fn in filenames:
                    full = Path(dirpath) / fn
                    self.paths["vendor/" + full.relative_to(self.vendor).as_posix()] = full

    def resolve(self, path: str) -> tuple[str | None, str]:
        """-> (rel_path, 'ok'|'relocated'|'missing')"""
        p = norm_rel(path)
        if p in self.paths:
            return p, "ok"
        # A vendor citation abbreviated past its package root. One run read
        # `vendor/python-embit-0.8.0/src/embit/util/key.py` correctly and then
        # wrote `vendor/embit/util/key.py` in the report. Resolve on a unique
        # suffix — safe here only because the `vendor/` prefix confines the
        # search to dependency source; a bare `psbt.py` still must never reach a
        # library, which is why vendor files stay out of the basename map.
        if p.startswith("vendor/"):
            tail = p[len("vendor/"):]
            hits = [k for k in self.paths
                    if k.startswith("vendor/") and k[len("vendor/"):].endswith(tail)]
            if len(hits) == 1:
                return hits[0], "relocated"
        lk = p.lower()
        if self.lower.get(lk):
            return self.lower[lk], "relocated"
        # A multi-segment suffix carries its directory context, so it is far
        # safer than a bare basename: `reset_device/__init__.py` names one file
        # in the target tree while `__init__.py` names hundreds. Vendor paths
        # stay excluded for the reason given above.
        if "/" in p:
            hits = [k for k in self.paths
                    if not k.startswith("vendor/")
                    and k.lower().endswith("/" + p.lower())]
            if len(hits) == 1:
                return hits[0], "relocated"
        base = p.rsplit("/", 1)[-1].lower()
        near = self.basename.get(base, [])
        if len(near) == 1:
            return near[0], "relocated"
        return None, "ambiguous" if near else "missing"

    def candidates(self, path: str, limit: int = 6) -> list[str]:
        """Files an unresolvable citation could plausibly have meant.

        `CIT-PATH-MISSING` said "does not exist in the pinned tree: rng.c" for a
        file that exists THIRTEEN times in trezor-firmware (`common.py`, 17).
        The resolver is right to refuse to guess, but reporting ambiguity as
        absence reads as a typo and the remedy -- "cite a path from the pinned
        tree" -- describes what the model already did.
        """
        p = norm_rel(path)
        base = p.rsplit("/", 1)[-1].lower()
        near = [k for k in self.basename.get(base, [])
                if not k.startswith("vendor/")]
        if "/" in p:
            better = [k for k in near if k.lower().endswith("/" + p.lower())]
            near = better or near
        return sorted(near)[:limit]

    def lines(self, rel: str) -> list[str] | None:
        if rel in self._cache:
            return self._cache[rel]
        full = self.paths.get(rel)
        out = None
        try:
            if full and full.stat().st_size <= MAX_FILE_BYTES:
                # neutralized exactly as the harness shows it to the model, so a
                # quote of a line with a smuggling character still verifies
                out = neutralize(full.read_text(encoding="utf-8",
                                                errors="replace")).splitlines()
        except OSError:
            out = None
        self._cache[rel] = out
        return out

    def git_show(self, sha: str, rel: str) -> list[str] | None:
        """Fallback when a path is absent from the worktree (never needed in
        fixtures: they are not git repos and every path resolves or is
        reported CIT-PATH-MISSING first)."""
        try:
            r = subprocess.run(gitsafe.cmd(self.repo, "show", f"{sha}:{rel}"),
                               env=gitsafe.env(), capture_output=True, text=True,
                               timeout=20)
            if r.returncode == 0:
                return r.stdout.splitlines()
        except (OSError, subprocess.TimeoutExpired):
            pass
        return None


# ------------------------------------------------------------------ extraction

def _citations_in_text(text: str, line_no: int, source: str,
                       context: str) -> list[Citation]:
    out = []
    for m in PATH_RE.finditer(text):
        out.append(Citation(norm_rel(m.group(1)), int(m.group(2)),
                            int(m.group(3) or m.group(2)), line_no,
                            source=source, context=context))
    return out


def extract_citations(doc: FencedDoc) -> list[Citation]:
    """Precision-ordered: fence info strings, backticked spans, bare text."""
    cits: list[Citation] = []

    # 1. fence info strings: ```c path:5-14 — quote binds intrinsically
    for r in doc.fences:
        m = PATH_RE.search(r.info)
        if m:
            body = doc.fence_body(r)
            segs = split_captioned_segments(body)
            if len(segs) > 1:
                # composite trace block: verify each captioned file separately
                for path, a, b, seg in segs:
                    cits.append(Citation(path, a, b, r.start,
                                         source="fence-info", quote=seg,
                                         context=r.info))
            else:
                cits.append(Citation(norm_rel(m.group(1)), int(m.group(2)),
                                     int(m.group(3) or m.group(2)), r.start,
                                     source="fence-info", quote=body,
                                     context=r.info))

    # 2+3. text lines: backticked spans first, then bare text outside them.
    # A line that is essentially just a citation (a wrapped sentence) borrows
    # the previous non-blank prose line as its context, so symbol proximity
    # and build-guard vocabulary still see the whole sentence. Table rows
    # stay self-contained.
    prev_nonblank = ""
    for ln, line in doc.text_lines():
        stripped = PATH_RE.sub("", BACKTICK_RE.sub("", line))
        if (not line.lstrip().startswith("|") and prev_nonblank
                and len(stripped.split()) < 4):
            context = prev_nonblank + " " + line
        else:
            context = line
        spans = []
        for bt in BACKTICK_RE.finditer(line):
            spans.append((bt.start(), bt.end()))
            pm = PATH_RE.search(bt.group(1))
            if pm and not bt.group(1).startswith(("<", "http")):
                cits.append(Citation(norm_rel(pm.group(1)), int(pm.group(2)),
                                     int(pm.group(3) or pm.group(2)), ln,
                                     source="backtick", context=context))
        masked = list(line)
        for a, b in spans:
            masked[a:b] = " " * (b - a)
        cits.extend(_citations_in_text("".join(masked), ln, "bare", context))
        if line.strip():
            prev_nonblank = line

    # 4. quote blocks without a path in their info string: walk back <=6
    #    non-blank lines to a citation (or the preceding table row's
    #    file:line cell — both are just citations on earlier lines here).
    by_line: dict[int, list[Citation]] = {}
    for c in cits:
        by_line.setdefault(c.line_no, []).append(c)
    for r in doc.fences:
        if PATH_RE.search(r.info):
            continue
        lang = r.info.split(None, 1)[0].lower() if r.info else ""
        if lang in SKIP_LANGS:
            continue
        if lang not in CODE_LANGS:
            continue
        # A bare path:line as the fence's OWN first content line names its
        # subject unambiguously and must not be handed to the walk-back at
        # all -- reaching past it to a nearby citation is exactly the
        # mis-binding this convention exists to prevent. See
        # BARE_FENCE_CAPTION_RE.
        body0 = doc.fence_body(r)
        if body0:
            bm = BARE_FENCE_CAPTION_RE.match(body0[0][1])
            if bm:
                cits.append(Citation(
                    norm_rel(bm.group(1)), int(bm.group(2)),
                    int(bm.group(3) or bm.group(2)), r.start,
                    source="fence-info", quote=body0[1:], context=r.info))
                continue
        target = None
        seen = 0
        proposal = False
        ln = r.start - 1
        while ln >= 1 and seen < QUOTE_WALKBACK_LINES:
            text = doc.lines[ln - 1]
            if text.strip():
                # Proposed code, not a quote: stop before reaching a citation
                # that this block was never claiming to reproduce.
                if PROPOSAL_FIELD_RE.match(text):
                    proposal = True
                    break
                seen += 1
                if by_line.get(ln):
                    target = by_line[ln][-1]
                    break
            ln -= 1
        if proposal:
            continue
        if target is not None and not target.quote:
            body = doc.fence_body(r)
            segs = split_captioned_segments(body)
            # An explicit in-fence caption beats proximity. This used to rebind
            # only when the fence held SEVERAL captioned segments; with one, the
            # whole body was pinned to whatever citation the walk-back reached.
            # A Jade finding whose Location line named both config.h and
            # internal.c:151-157 had its config.h evidence block compared
            # against internal.c, and no edit to the quote could fix it because
            # the quote was right -- three repair attempts on an unfixable
            # error.
            if segs:
                for path, a, b, seg in segs:
                    cits.append(Citation(path, a, b, r.start,
                                         source="fence-info", quote=seg,
                                         context=target.context))
                target.quote = []
            else:
                target.quote = body
        elif target is None:
            cits.append(Citation("", 0, 0, r.start, source="unanchored",
                                 quote=doc.fence_body(r), context=r.info))
    return cits


# ------------------------------------------------------------------ normalised compare

def _strip_leading_annotation(lines):
    """Drop a caption line at the top of a quote (see ANNOTATION_LINE_RE)."""
    i = 0
    while i < len(lines) and not str(lines[i]).strip():
        i += 1
    if i < len(lines) and ANNOTATION_LINE_RE.match(str(lines[i])):
        return lines[i + 1:]
    return lines


#: PATH_RE captures a range, so `config.h:23,26,29,38` arrives as `config.h:23`
#: and the four quoted lines are compared against lines 23-26 -- which include
#: the comment lines between them. Quoting four discrete flags out of a header
#: is a precise, honest citation the tooling simply could not express, and no
#: edit to the quote could satisfy it: the quote was right.
DISCRETE_LINES_RE = re.compile(
    r"([\w./+-]+\.[A-Za-z0-9_+-]{1,12})\s*:\s*(\d+(?:\s*,\s*\d+)+)")


def _emit(seg, discrete):
    """One segment per cited line when the caption named discrete lines.

    Only when the counts agree: four numbers and four quoted lines is an
    unambiguous pairing, anything else is left as the single range it already
    was rather than guessed at.
    """
    path, a, b, lines = seg
    if not lines:
        return []
    content = [(ln, t) for ln, t in lines if str(t).strip()]
    if discrete and len(discrete) > 1 and len(content) == len(discrete):
        return [[path, n, n, [pair]] for n, pair in zip(discrete, content)]
    return [seg]


def split_captioned_segments(body):
    """Split a fenced quote into (path, a, b, segment_lines) at caption lines.

    A trace is often presented as ONE fence quoting SEVERAL files, each under
    its own caption:

        # psbt_parser.py:159-160 - parser reads the request-supplied path
        der = list(out.bip32_derivations.values())[0].derivation
        # psbt_views.py:387-388 - the same path is split into wallet/change
        change_path = '/'.join(...)

    Comparing that whole block against whichever single citation the fence was
    bound to fails on the *other* file's lines. On a real run this produced 11
    spurious CIT-BLOCK-MISMATCH hits over quotes that were byte-accurate for
    every file they cited. Segmenting lets each caption be verified against its
    own file. Returns [] when the body carries no captions.
    """
    segs, cur, discrete = [], None, None
    for ln, line in body:
        m = ANNOTATION_LINE_RE.match(line)
        cm = PATH_RE.search(line) if m else None
        if m and cm:
            if cur:
                segs.extend(_emit(cur, discrete))
            dm = DISCRETE_LINES_RE.search(line)
            discrete = ([int(x) for x in re.split(r"\s*,\s*", dm.group(2))]
                        if dm else None)
            cur = [norm_rel(cm.group(1)), int(cm.group(2)),
                   int(cm.group(3) or cm.group(2)), []]
            continue
        if cur is not None:
            cur[3].append((ln, line))
    if cur:
        segs.extend(_emit(cur, discrete))
    return [s for s in segs if s[3]]


#: ANNOTATION_LINE_RE only recognises the `# path.py:190-224 - note` caption.
#: Real reports write the caption a dozen other ways -- "// Line 276 - PIN
#: confirmation during change-PIN:", "// Line 187-199:", "// rng.c, lines
#: 30-85 (trimmed):" -- and each one turned a quote that otherwise matched the
#: source exactly into a CIT-BLOCK-MISMATCH. Rather than chase the forms with a
#: broader regex (which risks discarding a real first line of source), the
#: comparison retries once with the leading comment dropped and keeps whichever
#: variant matches.
#:
#: "A dropped line can never cost a match" turned out to be false for `#`
#: specifically: `#ifndef USE_BIP39_CACHE` is real C, not a caption, and
#: LEADING_COMMENT_RE could not tell the two apart. Dropping it did not just
#: fail to fix anything -- it shortened the quote enough to spuriously match
#: a DIFFERENT subset of the window, silently accepting a quote with a whole
#: cited line missing. Unlike a same-line trailing strip (which preserves
#: line count and can only make a real line MORE likely to align), dropping
#: a whole line changes the quote's shape, so a false accept is possible, not
#: merely a missed fix. `#` is therefore excluded whenever it opens a
#: recognisable preprocessor directive.
LEADING_COMMENT_RE = re.compile(r"^\s*(?://|#|--|;|/\*)")
_CPP_DIRECTIVE_RE = re.compile(
    r"^\s*#\s*(?:ifn?def|if\b|elif|else\b|endif|include|define|undef|"
    r"pragma|error|warning)\b")


def _drop_leading_comment(raw_lines: list[str]) -> list[str] | None:
    """The quote minus one leading comment line, or None if there is none."""
    i = 0
    while i < len(raw_lines) and not str(raw_lines[i]).strip():
        i += 1
    if i >= len(raw_lines):
        return None
    line = str(raw_lines[i])
    if LEADING_COMMENT_RE.match(line) and not _CPP_DIRECTIVE_RE.match(line):
        rest = raw_lines[i + 1:]
        return rest if any(str(l).strip() for l in rest) else None
    return None


#: An explanatory comment APPENDED to an otherwise-verbatim line --
#: `return RNG->DR; // <- hardware TRNG output register` where the source
#: reads only `return RNG->DR;`. Same shape as the leading-comment case, at
#: the other end of the line. Requires a space before the marker so it does
#: not fire mid-expression (Python's `//` floor-division has no such space in
#: the wild, and this only strips text that the eventual byte-exact match
#: against the UNTOUCHED source line would reject anyway if the strip was
#: wrong -- see _drop_leading_comment's note on why over-eager stripping
#: cannot manufacture a false match, only fail to fix a real one).
TRAILING_COMMENT_RE = re.compile(r"\s+(?://|#)\s?.*$")


def _drop_trailing_comments(raw_lines: list[str]) -> list[str] | None:
    """The quote with a trailing `  // note` / `  # note` stripped from every
    line that has one, or None if no line changed."""
    out, changed = [], False
    for l in raw_lines:
        s = str(l)
        stripped = TRAILING_COMMENT_RE.sub("", s)
        if stripped != s and stripped.strip():
            out.append(stripped)
            changed = True
        else:
            out.append(s)
    return out if changed else None


def _norm_block(raw_lines: list[str]) -> list:
    raw_lines = _strip_leading_annotation(raw_lines)
    out = []
    for l in raw_lines:
        l = re.sub(r"^\s*\d+\s*\|\s?", "", l)   # harness read_file 'NN | ' prefix
        out.append(l.expandtabs())
    nonblank = [l for l in out if l.strip()]
    if nonblank:
        indent = min(len(l) - len(l.lstrip()) for l in nonblank)
        out = [l[indent:] if l.strip() else l for l in out]
    norm: list = []
    for l in out:
        l2 = re.sub(r"\s+", " ", l).strip()
        if not l2:
            continue
        if re.fullmatch(r"(?:(?://|#|--|/\*)\s*)?(?:\.\.\.|…)+\s*(?:\*/)?", l2):
            norm.append(ELISION)
        else:
            norm.append(l2)
    return norm


def _norm_block_tracked(raw_lines: list[str]) -> list:
    """_norm_block variant returning (orig_line_no, item) pairs."""
    if raw_lines:
        first = next((i for i, (_, l) in enumerate(raw_lines) if l.strip()), None)
        if first is not None and ANNOTATION_LINE_RE.match(raw_lines[first][1]):
            raw_lines = raw_lines[first + 1:]
    out = []
    for ln, l in raw_lines:
        l = re.sub(r"^\s*\d+\s*\|\s?", "", l)
        out.append((ln, l.expandtabs()))
    nonblank = [l for _, l in out if l.strip()]
    if nonblank:
        indent = min(len(l) - len(l.lstrip()) for l in nonblank)
        out = [(ln, l[indent:] if l.strip() else l) for ln, l in out]
    norm: list = []
    for ln, l in out:
        l2 = re.sub(r"\s+", " ", l).strip()
        if not l2:
            continue
        if re.fullmatch(r"(?:(?://|#|--|/\*)\s*)?(?:\.\.\.|…)+\s*(?:\*/)?", l2):
            norm.append((ln, ELISION))
        else:
            norm.append((ln, l2))
    return norm


def _segments(norm: list) -> list[list[str]]:
    segs, cur = [], []
    for item in norm:
        if item is ELISION:
            if cur:
                segs.append(cur)
                cur = []
        else:
            cur.append(item)
    if cur:
        segs.append(cur)
    return segs


def _match_from(segments: list[list[str]], window: list[str]) -> int | None:
    """All segments must match contiguously, in order, inside window.
    Returns the window index the first segment matched at, else None."""
    if not segments:
        return 0
    pos = 0
    first_at = None
    for seg in segments:
        found = None
        for i in range(pos, len(window) - len(seg) + 1):
            if window[i:i + len(seg)] == seg:
                found = i
                break
        if found is None:
            return None
        if first_at is None:
            first_at = found
        pos = found + len(seg)
    return first_at


# ------------------------------------------------------------------ verification

#: How far above a bare basename to look for the full path it abbreviates.
NEIGHBOUR_LINES = 15


def _anchors(cits: list[Citation], index: RepoIndex) -> dict[int, list[str]]:
    """notes line -> full paths cited on it that resolve exactly."""
    out: dict[int, list[str]] = {}
    for c in cits:
        if "/" in c.path and c.source != "unanchored":
            rel, status = index.resolve(c.path)
            if status == "ok" and not rel.startswith("vendor/"):
                out.setdefault(c.line_no, []).append(rel)
    return out


def _resolve_from_neighbours(cit: Citation, index: RepoIndex,
                             anchors: dict[int, list[str]]) -> str | None:
    """The one candidate an ambiguous citation's neighbours point at, or None.

    The model cites `core/src/apps/bitcoin/sign_tx/layout.py:95` and then, in
    the same sentence, `layout.py:117` -- which matches 19 files. Across the
    last batch 174 CIT-PATH-MISSING errors were this shape, and every one left
    in the final notes was named by a full path on its own line or within the
    15 above. Same line first, then the window: the exact file if it was cited
    in full, else the candidate sharing the deepest directory with what was
    cited, provided that is unique and at least two directories deep. A wrong
    pick is still caught by the symbol checks, which run on what this returns.
    """
    base = norm_rel(cit.path).rsplit("/", 1)[-1].lower()
    cands = [k for k in index.basename.get(base, [])
             if not k.startswith("vendor/")]
    if not cands:
        return None
    for window in ([cit.line_no],
                   range(cit.line_no - NEIGHBOUR_LINES, cit.line_no + 1)):
        near = [r for n in window for r in anchors.get(n, ())]
        if not near:
            continue
        exact = {r for r in near if r in cands}
        if len(exact) == 1:
            return exact.pop()

        def depth(k: str) -> int:
            kd = k.split("/")[:-1]
            best = 0
            for r in near:
                rd = r.split("/")[:-1]
                n = 0
                while n < min(len(kd), len(rd)) and kd[n] == rd[n]:
                    n += 1
                best = max(best, n)
            return best

        scored = sorted(((depth(k), k) for k in cands), reverse=True)
        top = scored[0][0]
        if top >= 2 and (len(scored) == 1 or scored[1][0] < top):
            return scored[0][1]
    return None


def verify_citations(cits: list[Citation], index: RepoIndex, prov: Provenance,
                     artifact: str, citation_max: int = 400
                     ) -> tuple[list[Failure], int]:
    failures: list[Failure] = []
    checked = 0
    submodule_noted = False
    claims: dict[str, list] = {}          # context -> build-guard citations
    basename_resolved: list[tuple] = []   # (ref, resolved) for unique basenames
    anchors = _anchors(cits, index)
    for cit in cits:
        if cit.source == "unanchored":
            failures.append(Failure(
                "CIT-BLOCK-UNANCHORED", "warn", "citation", artifact=artifact,
                artifact_line=cit.line_no,
                message="quoted code block has no citation within "
                        f"{QUOTE_WALKBACK_LINES} lines above it; use the "
                        "fence-info form ```c path:5-14",
                remedy="bind the quote with a fence-info citation",
                spec_ref="§11 Citations"))
            continue
        if checked >= citation_max:
            break
        checked += 1
        sub = [s for s in prov.empty_submodules
               if cit.path == s or cit.path.startswith(s + "/")]
        if sub:
            if not submodule_noted:
                submodule_noted = True
                failures.append(Failure(
                    "CIT-SUBMODULE-EMPTY", "warn", "citation", artifact=artifact,
                    subject=", ".join(prov.empty_submodules),
                    message="citations point into submodule directories that "
                            "are empty in this checkout; their content could "
                            "not be verified (scope gap)",
                    remedy="check out submodules fully and re-run",
                    spec_ref="§11 Citations"))
            continue

        # A citation into an installed copy rather than the pinned tree or the
        # operator-supplied library source. One run reported "~50% of signatures
        # are high-S — Confirmed" against `C:\...\site-packages\embit\ec.py:217`,
        # having probed whatever happened to be installed on the audit host. The
        # claim was false, but the deeper problem is that nothing tied those
        # bytes to what the device ships, so it could not have been checked
        # either way. CIT-PATH-MISSING said only "not in the pinned tree", which
        # reads as a path typo; say what is actually wrong.
        # The extractor keeps only the tail of a path, so an absolute citation
        # arrives here already trimmed: `C:\...\embit\ec.py:217` becomes
        # `embit/ec.py`. The raw line still carries the give-away, so check both.
        if UNPINNED_RE.search(cit.path) or UNPINNED_CONTEXT_RE.search(cit.context or ""):
            failures.append(Failure(
                "CIT-UNPINNED", "error", "citation", artifact=artifact,
                artifact_line=cit.line_no, subject=cit.ref,
                message=f"citation points at an installed copy, not at code "
                        f"this run can pin: {cit.path}",
                remedy="cite the same file under `vendor/<pkg>-<version>/…` so "
                       "it is bound to the version the target pins — or, if it "
                       "was not supplied via --libs, mark the claim UNVERIFIED. "
                       "A library that merely happens to be installed here is "
                       "not evidence about the device.",
                spec_ref="§11 Citations"))
            continue

        rel, status = index.resolve(cit.path)
        if status == "missing" and prov.sha and (index.repo / ".git").exists():
            alt = index.git_show(prov.sha, cit.path)
            if alt is not None:
                rel, status = cit.path, "ok"
                index._cache[rel] = alt
        neighbour = (_resolve_from_neighbours(cit, index, anchors)
                     if status == "ambiguous" else None)
        if neighbour:
            rel, status = neighbour, "relocated"
        if status == "missing" and cit.path.replace("\\", "/").startswith("vendor/"):
            # A citation into dependency source that does not resolve. The model
            # invented `vendor/embit-0.8.0/psbt.py:956-978` — plausible shape,
            # real-sounding line numbers, file never opened — and the generic
            # "does not exist in the pinned tree" read as a typo about the
            # target. Name the packages that ARE loaded, which is the one thing
            # that turns a guess back into a lookup.
            loaded = sorted({p.split("/")[1] for p in index.paths
                             if p.startswith("vendor/") and "/" in p[7:]})
            failures.append(Failure(
                "CIT-VENDOR-MISSING", "error", "citation", artifact=artifact,
                artifact_line=cit.line_no, subject=cit.ref,
                message=f"no such file in the supplied dependency source: "
                        f"{cit.path}",
                remedy=("list_dir the package root shown in "
                        "audit-notes/dependencies.md and cite a path that "
                        "exists — never reconstruct one from memory. "
                        + (f"Loaded: {', '.join(loaded[:8])}."
                           if loaded else
                           "No dependency source is loaded in this run, so any "
                           "claim about library behaviour is UNVERIFIED.")),
                spec_ref="§11 Citations"))
            continue
        if status in ("missing", "ambiguous"):
            # limit=2, not 6: a repo that vendors upstream source under many
            # board/platform variants (specter-diy mirrors micropython's whole
            # ports/ tree) has basenames matching 40-75 files at deeply nested
            # paths. Six full paths pushed a single message past 450 chars;
            # with GATE_TEXT_MAX_CHARS a fixed 6000-char budget, that alone cut
            # a round from ~12 fixable items to ~9, adding a whole extra
            # repair round for every ~3 such citations in the report. Two
            # examples establish the ambiguity is real without spending the
            # budget enumerating it.
            cands = index.candidates(cit.path, limit=2) if status == "ambiguous" else []
            n = len(index.basename.get(
                norm_rel(cit.path).rsplit("/", 1)[-1].lower(), []))
            # Checked before the message is chosen: a path that repeats its
            # own prefix needs a deletion, not a choice between candidates.
            _selfcat = None
            _probe = cit.path.replace('\\', '/')
            _dup0 = self_concatenated_prefix(_probe)
            # Looped, not once: the path that prompted this carried its prefix
            # three times over, so one strip left it still doubled and still
            # unresolvable, and the gate never fired on its own motivating case.
            for _ in range(6):
                _d = self_concatenated_prefix(_probe)
                if not _d:
                    break
                _probe = _probe[len(_d) + 1:]
                _r, _st = index.resolve(_probe)
                if _r and _st in ('ok', 'relocated'):
                    _selfcat = (_dup0, _r)
                    break
            failures.append(Failure(
                "CIT-PATH-MISSING", "error", "citation", artifact=artifact,
                artifact_line=cit.line_no, subject=cit.ref,
                message=(
                    # A path the model built by prefixing onto itself.
                    # Only claimed when deleting the duplicate actually
                    # resolves, so a genuine `pkg/pkg/mod.py` cannot
                    # trip it. Calling this "ambiguous" sent one run
                    # looking for the right file among candidates for
                    # three repair rounds while the string got longer.
                    f"cited path repeats its own prefix "
                    f"{_selfcat[0]!r}: {cit.path} — you have "
                    f"concatenated the path onto what you already "
                    f"wrote. The file is {_selfcat[1]}"
                    if _selfcat else
                    f"cited path is ambiguous: {cit.path} matches {n} "
                    f"files in the pinned tree, e.g. {', '.join(cands)}"
                    f"{f' (+{n - len(cands)} more)' if n > len(cands) else ''}"
                    if cands else
                    f"cited path does not exist in the pinned tree: "
                    f"{cit.path}"),
                # Library paths land here — `embit/ec.py` is in neither tree —
                # and the old remedy ("cite a path from the pinned tree") reads
                # as a typo report, which is why one run kept re-citing an
                # installed copy. Name the two legitimate destinations. The
                # ambiguous case also names the TOOL rather than repeating the
                # candidate list a second time (the message already has it) —
                # grep/list_dir is how the model finds which of the N is meant.
                remedy=("copy the full path out of grep or read_file output -- "
                        "both print it, and read_file leads with the exact "
                        "`path:a-b` to cite. The basename alone does not "
                        "identify a file here. Do NOT build the path by adding "
                        "directories to what you already wrote: the previous "
                        "wording said to repeat enough of the path and a run "
                        "concatenated it onto itself three times over, getting "
                        "longer each round"
                        if cands else
                        "cite a path from the pinned tree (git ls-files); for a "
                        "dependency, cite it under `vendor/<pkg>-<version>/…` "
                        "instead, and if it was not supplied via --libs the "
                        "claim is UNVERIFIED. Never cite from prior knowledge "
                        "or from a copy installed on this machine."),
                spec_ref="§11 Citations"))
            continue
        if status == "relocated":
            # A bare basename (no directory parts) that resolves to exactly one
            # file in the tree is a confident resolution, not a risky one, and
            # the block/symbol checks below still verify the content against
            # that file -- so a misaimed basename cannot pass silently. Warning
            # on each was 97% of all citation warnings fleet-wide (2842 of
            # 2917), burying the ~75 cases where a path WITH directories moved,
            # which are the ones a human should actually look at. Count the
            # basename ones for the summary; warn only on a moved path.
            bare = "/" not in cit.path.replace("\\", "/").strip("/")
            if bare and not neighbour:
                basename_resolved.append((cit.ref, rel))
            else:
                failures.append(Failure(
                    "CIT-PATH-RELOCATED", "warn", "citation", artifact=artifact,
                    artifact_line=cit.line_no, subject=cit.ref,
                    message=(f"cited path {cit.path} is ambiguous; the full path "
                             f"cited nearby names {rel} — verifying against that"
                             if neighbour else
                             f"cited path {cit.path} not found; nearest match is "
                             f"{rel} — verifying against that"),
                    remedy=f"replace `{cit.path}` with `{rel}`",
                    spec_ref="§11 Citations"))
        lines = index.lines(rel)
        if lines is None:
            # The path resolved but its content could not be read (over
            # MAX_FILE_BYTES, or an OSError). Silently continuing let a
            # citation into a >2MB file pass as if verified. Record the gap.
            failures.append(Failure(
                "CIT-FILE-UNVERIFIABLE", "warn", "citation", artifact=artifact,
                artifact_line=cit.line_no, subject=cit.ref,
                message=f"cited file {rel} could not be read for verification "
                        f"(larger than {MAX_FILE_BYTES} bytes or unreadable); "
                        f"the quote was not checked against the pinned tree",
                remedy="quote a smaller file, or note the size limit as a "
                       "scope gap",
                spec_ref="§11 Citations"))
            continue
        a, b = max(1, cit.a), max(1, cit.b)
        # a single-line citation carrying a multi-line quote means
        # "starting here": extend the window to the quote's length
        if cit.quote and a == b:
            b = min(len(lines), a + len(cit.quote) - 1)
        if a > len(lines) or b > len(lines):
            failures.append(Failure(
                "CIT-RANGE-OOB", "error", "citation", artifact=artifact,
                artifact_line=cit.line_no, subject=cit.ref,
                message=f"cited lines {a}-{b} but {rel} has {len(lines)} lines",
                remedy="cite the real range", spec_ref="§11 Citations"))
            continue

        # ---- quoted-block comparison (load-bearing)
        if cit.quote:
            # The index holds the tree as the model was shown it, so mask the
            # quote by the same rule: in ASCII-only mode the model cannot see
            # which glyph a <non-ASCII:N> stands for, and a quote that writes
            # the en dash it guessed (or the arrow it prefers) is still a
            # faithful copy. One run spent three repair rounds guessing
            # dashes in a single table row.
            raw_quote = [neutralize(t) for _, t in cit.quote]
            quote_norm = _norm_block(raw_quote)
            segs = _segments(quote_norm)
            window = lines[a - 1:b]
            win_norm = [it for it in _norm_block(window) if it is not ELISION]
            if _match_from(segs, win_norm) is None:
                # Retry once without a leading caption line the agent wrote to
                # label the quote (see LEADING_COMMENT_RE), then once more
                # without trailing "// note" annotations appended to real
                # code (see TRAILING_COMMENT_RE). Adopt a trimmed variant
                # ONLY when it matches inside the cited window -- letting it
                # fall through to the whole-file search instead converts a
                # mismatch into a CIT-LINE-OFFSET off by exactly the dropped
                # text, telling the model to "fix" a citation that was right,
                # which is the deadlock the tier-2 `real == a` branch below
                # exists to avoid.
                for alt_raw in (_drop_leading_comment(raw_quote),
                                _drop_trailing_comments(raw_quote)):
                    if alt_raw is None:
                        continue
                    alt = _norm_block(alt_raw)
                    alt_segs = _segments(alt)
                    if _match_from(alt_segs, win_norm) is not None:
                        quote_norm, segs = alt, alt_segs
                        break
            if _match_from(segs, win_norm) is not None:
                pass                                     # tier 1: exact
            else:
                tracked = _norm_block_tracked(list(enumerate(lines, 1)))
                stream = [it for _, it in tracked if it is not ELISION]
                at = _match_from(segs, stream)
                if at is not None:
                    # map the stream index back to a real source line number
                    real = [ln for ln, it in tracked
                            if it is not ELISION][at]
                    if real == a:
                        # The quote DOES begin at the cited line; the window is
                        # merely wider than the quote (cited 1276-1280, quoted 3
                        # lines). Reporting "the text is at :1276; you cited
                        # 1276-1280" and remedying "cite :1276" asks for a change
                        # that is already true — on one run three of these
                        # deadlocked the entropy gate for three attempts, the
                        # model dutifully "fixing" a citation it had right.
                        pass
                    else:
                        failures.append(Failure(
                            "CIT-LINE-OFFSET", "error", "citation",
                            artifact=artifact, artifact_line=cit.line_no,
                            subject=cit.ref,
                            message=f"the quoted text is at {rel}:{real}; you "
                                    f"cited {a}-{b}",
                            remedy=f"change the citation to {rel}:{real}"
                                   + (f"-{real + (b - a)}" if b > a else ""),
                            spec_ref="§11 Citations"))
                else:
                    diff = "\n".join(list(difflib.unified_diff(
                        win_norm, [s for s in quote_norm if s is not ELISION],
                        fromfile=f"{rel}:{a}-{b}", tofile="quoted",
                        lineterm=""))[:8])
                    failures.append(Failure(
                        "CIT-BLOCK-MISMATCH", "error", "citation",
                        artifact=artifact, artifact_line=cit.line_no,
                        subject=cit.ref,
                        message="quoted block does not match the cited lines"
                                + (f":\n{diff}" if diff else ""),
                        remedy="call quote_file(path, start_line, end_line) "
                               "and paste its block unchanged — it writes the "
                               "caption from the lines it actually read, so it "
                               "cannot disagree with the tree. Do not retype "
                               "the range (elide with '...' alone on a line "
                               "if you must shorten).",
                        spec_ref="§11 Citations"))

        # ---- symbol proximity
        if cit.source != "verdict":
            symbols = [s for s in SYMBOL_RE.findall(cit.context or "")
                       if s.lower() not in SYMBOL_STOPLIST
                       and not re.fullmatch(r"\d+", s)]
            if symbols and ABSENCE_CLAIM_RE.search(cit.context or ""):
                symbols = []          # absence claim: see ABSENCE_CLAIM_RE
            # A symbol that only ever appears on an import line cannot anchor a
            # citation; demanding it moves the citation to the imports.
            symbols = [s for s in symbols if not _only_on_import_lines(lines, s)]
            if symbols:
                lo, hi = max(0, a - 1 - SYMBOL_WINDOW_ABOVE), b + SYMBOL_WINDOW
                window_text = "\n".join(lines[lo:hi])
                missing = [s for s in symbols
                           if not re.search(r"(?<![\w])" + re.escape(s) + r"(?![\w])",
                                            window_text)]
                if missing and len(missing) == len(symbols):
                    where = _first_occurrences(lines, missing)
                    failures.append(Failure(
                        "CIT-SYMBOL-ALL-ABSENT", "warn", "citation",
                        artifact=artifact, artifact_line=cit.line_no,
                        subject=cit.ref,
                        message="none of the cited row's symbols "
                                f"({', '.join(symbols)}) appear near "
                                f"{rel}:{a}-{b}" + where,
                        remedy=_symbol_remedy(
                            rel, lines, missing,
                            "cite the file that actually contains the symbol"),
                        spec_ref="§11 Citations"))
                elif missing:
                    where = _first_occurrences(lines, missing)
                    failures.append(Failure(
                        "CIT-SYMBOL-ABSENT", "warn", "citation",
                        artifact=artifact, artifact_line=cit.line_no,
                        subject=cit.ref,
                        message=f"symbol(s) {', '.join(missing)} not found "
                                f"within {SYMBOL_WINDOW_ABOVE} lines above or {SYMBOL_WINDOW} below "
                                f"{rel}:{a}-{b}" + where,
                        remedy=_symbol_remedy(
                            rel, lines, missing,
                            "tighten the citation to the symbol's location"),
                        spec_ref="§11 Citations"))

        # ---- build-guard rule: evaluated per CLAIM, after this loop.
        if BUILD_VOCAB_RE.search(cit.context or ""):
            # the opening of a multi-line call the citation sits inside counts
            # toward SELECTION only; GUARD_TOKEN_RE still reads the cited lines
            guard_lines = "\n".join(
                x for x in (_enclosing_call(lines, a), *lines[a - 1:b]) if x)
            claims.setdefault(cit.context or "", []).append(
                (cit, rel, a, b,
                 bool(GUARD_TOKEN_RE.search("\n".join(lines[a - 1:b]))),
                 guard_lines))

    failures.extend(_check_build_guards(claims, artifact))
    if basename_resolved:
        # One line instead of one per citation: each resolved to the only file
        # of that name and was verified against it.
        eg = ", ".join(f"{r} -> {p}" for r, p in basename_resolved[:3])
        failures.append(Failure(
            "CIT-PATH-BASENAME", "warn", "citation", artifact=artifact,
            subject=f"{len(basename_resolved)} citation(s)",
            message=(f"{len(basename_resolved)} citation(s) gave only a file name; "
                     f"each matched exactly one file in the tree and was verified "
                     f"against it (e.g. {eg})"),
            remedy="cite the full repo-relative path, as read_file prints it",
            spec_ref="§11 Citations"))
    # The budget stopped the loop early: the citations past it were NOT
    # verified, and a silent pass would overstate what "citations verified"
    # means. Record the gap so the validation output is honest about coverage.
    anchored = sum(1 for c in cits if c.source != "unanchored")
    if checked >= citation_max and anchored > checked:
        failures.append(Failure(
            "CIT-BUDGET-EXHAUSTED", "warn", "citation", artifact=artifact,
            subject=f"{anchored - checked} citation(s)",
            message=f"citation budget of {citation_max} reached; "
                    f"{anchored - checked} further citation(s) were not "
                    f"verified against the pinned tree",
            remedy="raise citation_max, or reduce quoted-block count",
            spec_ref="§11 Citations"))
    return failures, checked


#: Text within `window` characters of where this citation appears in its
#: context. A grouping context can be an entire table row describing a whole
#: entropy chain, and asking "does this claim assert a hard guard?" of all of
#: it lets one #error four sentences away answer for a citation that never
#: mentioned one. Falls back to the whole context when the reference cannot be
#: located, which keeps the conservative reading for anything unrecognised.
def _near(context: str, ref: str, window: int = 200) -> str:
    for probe in (ref, ref.split(":")[0],
                  ref.split(":")[0].rsplit("/", 1)[-1]):
        # The resolved reference is a full path; the sentence around it
        # usually writes the file short, so the basename is what is
        # actually findable and skipping it returned the whole row.
        i = context.find(probe)
        if i >= 0:
            return context[max(0, i - window):i + len(probe) + window]
    return context


def _check_build_guards(claims, artifact) -> list[Failure]:
    """A build-guard claim is made by a sentence, not by one citation.

    "Insecure PRNG at `crypto/rand_insecure.c:26-51` blocked by build.rs gate at
    `core/embed/crypto/build.rs:198-204`" is two citations making ONE claim: the
    guarded code, and the build file that guards it. Judged per citation the
    code-side one can never pass -- it is a C file with no guard construct,
    which is exactly what the claim says about it. On trezor-firmware that
    produced ten failures against four correct claims, and the remedy ("cite the
    build file") asked for a file already cited in the same clause.

    Group by context and ask what the rule actually means: does this claim show
    a build file, pinned, containing the construct that performs the exclusion?
    """
    out: list[Failure] = []
    for context, group in claims.items():
        # Compiler-optimization prose is not a build-selection claim. "volatile
        # fallback prevents compiler dead-store elimination" trips the soft
        # pairing (fallback + compil) while saying nothing about what is built.
        if OPTIMIZATION_CTX_RE.search(context) and not re.search(
                _BUILD_HARD, context, re.I):
            continue
        # A finding whose whole point is that nothing guards this path
        # cannot be asked to cite the guard. See ABSENT_GUARD_RE.
        if ABSENT_GUARD_RE.search(context):
            continue
        # A feature-flag #if/#ifdef in source, paired with the #define that
        # sets it -- checked before build_cits, since the #if citation is
        # usually in a plain .c file that BUILD_FILE_RE does not recognise.
        if _macro_pair_satisfies(group, context):
            continue
        build_cits = [g for g in group if BUILD_FILE_RE.search(g[0].path)]
        head = group[0][0]
        if build_cits:
            if any(g[4] for g in build_cits):
                continue                      # pinned build file, guard shown
            # A selection claim is proved by the line that performs the
            # selection. Only an exclusion claim -- "can never be built
            # into production" -- needs the hard abort token, and
            # EXCLUSION_CLAIM_RE is what tells them apart.
            # ...and a claim that NAMES a hard token has asserted an
            # exclusion whether or not it uses the vocabulary above.
            # Say #error, show the #error.
            # Read the words around THIS citation, not the whole row.
            local = _near(context, build_cits[0][0].ref)
            if (not EXCLUSION_CLAIM_RE.search(local)
                    and not GUARD_TOKEN_RE.search(local)
                    and any(BUILD_SELECT_RE.search(g[5])
                            for g in build_cits)):
                continue
            cit, rel, a, b, _has_guard, _lines_text = build_cits[0]
            out.append(Failure(
                "CIT-BUILDGUARD-WEAK", "error", "citation", artifact=artifact,
                artifact_line=cit.line_no, subject=cit.ref,
                message=f"build-guard claim cites the build file {rel}:{a}-{b}, "
                        "but those lines contain no guard construct (#error, "
                        "static_assert, bail, compile_error!, panic!, cfg!, "
                        "unsupported, ...)",
                remedy="move the citation to the lines that actually perform "
                       "the exclusion. " + "If nothing REFUSES the other configuration -- no #error, "
                       "static_assert or FATAL_ERROR -- the build only "
                       "SELECTS this path: say 'selected by' / 'set by' "
                       "and cite the selecting line, and keep 'blocked', "
                       "'excluded', 'never' for a hard guard. A guard "
                       "that is missing or broken is a finding: say so, "
                       "and it needs no build citation.",
                spec_ref="§11 Citations (build-guard rule)"))
        elif BUILD_FILE_IN_TEXT_RE.search(context):
            out.append(Failure(
                "CIT-BUILDGUARD-WEAK", "warn", "citation", artifact=artifact,
                artifact_line=head.line_no, subject=head.ref,
                message="build-guard claim names a build file in prose but "
                        "pins no line range in it, so the exclusion was not "
                        "verified",
                remedy="cite it as <build file>:<start>-<end> at the lines "
                       "performing the exclusion",
                spec_ref="§11 Citations (build-guard rule)"))
        else:
            out.append(Failure(
                "CIT-BUILDGUARD-WEAK", "error", "citation", artifact=artifact,
                artifact_line=head.line_no, subject=head.ref,
                message="build-guard claim cites only non-build files "
                        f"({', '.join(sorted({g[0].path for g in group}))}) "
                        "and names no build file that selects them",
                remedy="cite the build file the build actually uses at the "
                       "pinned commit, at the lines performing the exclusion. "
                       + "If nothing REFUSES the other configuration -- no #error, "
                       "static_assert or FATAL_ERROR -- the build only "
                       "SELECTS this path: say 'selected by' / 'set by' "
                       "and cite the selecting line, and keep 'blocked', "
                       "'excluded', 'never' for a hard guard. A guard "
                       "that is missing or broken is a finding: say so, "
                       "and it needs no build citation.",
                spec_ref="§11 Citations (build-guard rule)"))
    return out


def _locate_symbols(lines: list[str], symbols: list[str]) -> list[tuple[str, int]]:
    """[(symbol, 1-based line)] for the first occurrence of each, when present."""
    found = []
    for s in symbols[:3]:
        for i, l in enumerate(lines, 1):
            if re.search(r"(?<![\w])" + re.escape(s) + r"(?![\w])", l):
                found.append((s, i))
                break
    return found


def _first_occurrences(lines: list[str], symbols: list[str]) -> str:
    found = _locate_symbols(lines, symbols)
    return (" (" + "; ".join(f"{s} at :{i}" for s, i in found) + ")") if found else ""


def _symbol_remedy(rel: str, lines: list[str], symbols: list[str], fallback: str) -> str:
    """Name the exact citation to use.

    The validator already knows where the symbol is; on a real run it kept
    reporting '_parse_outputs at :90' against a citation of :86 while the remedy
    only said 'tighten the citation', and the model re-derived the line from
    memory each rewrite and missed again. Hand it the answer.
    """
    found = _locate_symbols(lines, symbols)
    if not found:
        return fallback
    return "change the citation to " + ", ".join(f"{rel}:{i} (for {s})"
                                                 for s, i in found)


# ------------------------------------------------- required-citation columns

def check_required_citations(bound: dict[str, Table]) -> list[Failure]:
    """Any column normalising to file_line must yield a citation per row;
    a sentinel (n/a, none found, UNRESOLVED, UNKNOWN, —) is acceptable."""
    from .taxonomy import SENTINELS
    failures: list[Failure] = []
    for section, table in bound.items():
        cols = table.columns
        if "file_line" not in cols:
            continue
        for line_no, cells in table.rows:
            cell = table.col(cells, "file_line")
            if cell.strip().lower() in SENTINELS:
                continue
            if not PATH_RE.search(cell):
                failures.append(Failure(
                    "CIT-MISSING", "error", "citation",
                    artifact_line=line_no, section=section,
                    table=section, row=line_no, column="file_line",
                    subject=cell[:60],
                    message=f"file:line column has no citation: {cell[:60]!r}",
                    remedy="add a file:line citation (or an explicit sentinel "
                           "like 'none found')",
                    spec_ref="§11"))
    return failures
