"""Parses §9 (FM catalogue) + §11 (required sections/columns) of
reference/ENTROPY_TAXONOMY.md — the single source of truth for the schema the
validator enforces. Adding a column to §11 automatically makes the validator
require it; tests/validate_repo.py asserts the parse stays well-formed.

Also holds the closed vocabularies (combiners, ops, ordering bindings, ...).
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from . import mdfence, mdtable

SPEC_REL = Path("reference") / "ENTROPY_TAXONOMY.md"
BUNDLED_SPEC = Path(__file__).resolve().parents[2] / SPEC_REL

LAYERS = ("M", "O", "A", "T")
COMBINERS = {"XOR", "HASH", "DRBG-RESEED", "CONCAT-TRUNCATE", "ARITHMETIC",
             "REPLACE", "SELECT"}
OPS = {"read", "expand", "transport", "consume", "concat"}  # plus combine:<COMBINER>
ORDERING_BINDINGS = {"commitment", "fixed-width-first", "length-prefixed",
                     "domain-tagged", "none", "n/a-commutative",
                     #: one input: ordering is meaningless, not omitted
                     "n/a-single-input", "n/a"}
EXT_ROLES = {"adversarial", "user-verification", "both", "none"}
BASIS_VOCAB = {"vendor", "standard", "assumption", "unknown"}
DETERMINISM = {"D-NONE", "D-SEEDED", "D-DERIVED", "D-PUBLIC"}
SENTINELS = {"n/a", "none found", "unresolved", "unknown", "—", "-", ""}
SEED_REQUIRED_BITS = 256
#: BIP39 allows 128-256 bits of seed entropy. 128 is therefore sound and
#: anything below it is not, whatever an artifact claims for itself.
SEED_FLOOR_BITS = 128

FM_ID_RE = re.compile(r"\bFM-(M|O|A|T|X)(\d+)\b|\bFM-GAP\b")


class TaxonomyError(RuntimeError):
    def __init__(self, errors: list[str]):
        self.errors = list(errors)
        super().__init__("; ".join(errors))


@dataclass
class CatEntry:
    id: str
    layer: str        # M/O/A/T/X or "" for FM-GAP
    text: str
    norm: str


@dataclass
class Skeleton:
    sections: list[str] = field(default_factory=list)      # ## headings, in order
    tables: dict = field(default_factory=dict)             # section -> [norm cols]
    chain_columns: list[str] = field(default_factory=list)
    verdict_keys: list[str] = field(default_factory=list)
    comparison_keys: list[str] = field(default_factory=list)
    site_keys: list[str] = field(default_factory=list)


def spec_path(skill_root) -> Path:
    return Path(skill_root) / SPEC_REL


def spec_sha256(skill_root) -> str:
    return hashlib.sha256(spec_path(skill_root).read_bytes()).hexdigest()


def _slice_section(text: str, start_re: str, end_re: str) -> str:
    m = re.search(start_re, text, re.M)
    if not m:
        return ""
    e = re.search(end_re, text[m.end():], re.M)
    return text[m.end():m.end() + e.start()] if e else text[m.end():]


# ------------------------------------------------------------------ §9 catalogue

def norm_fm(s: str) -> str:
    """Normalise an FM catalogue definition for equality matching:
    NFKC; unwrap backtick spans; fold ⇒/=>/→, dashes, quotes, NBSP; strip **/__;
    drop trailing (ex-…) cross-refs only; lowercase; collapse whitespace;
    drop trailing '.'."""
    s = unicodedata.normalize("NFKC", s)
    s = re.sub(r"`([^`]*)`", r"\1", s)
    s = s.replace("⇒", "=>").replace("→", "=>").replace("=>", "=>")
    s = s.replace("–", "-").replace("—", "-").replace("‑", "-")
    s = s.replace("“", '"').replace("”", '"').replace("‘", "'").replace("’", "'")
    s = s.replace(" ", " ")
    s = s.replace("**", "").replace("__", "")
    s = re.sub(r"\s+", " ", s.lower()).strip()
    # drop trailing '.' and trailing (ex-…) cross-refs, in either order
    for _ in range(3):
        s2 = s.rstrip(".").strip()
        s2 = re.sub(r"\s*\(ex-[a-z0-9-]+(?:\s*,\s*ex-[a-z0-9-]+)*\)\s*$", "",
                    s2).strip().rstrip(".").strip()
        if s2 == s:
            break
        s = s2
    return s



def vocab_token(cell: str, upper: bool = False, vocab=None) -> str:
    """Extract a closed-vocabulary token from a cell that may explain itself.

    Real runs produce cells like `fixed-width-first - the prior hash is always
    exactly 32 bytes, so hash_bytes || timestamp is injective` and
    `V-DERIVED (COMPUTED ON-DEVICE)`. Each is the right answer followed by
    reasoning that is MORE useful to a reader, not less. Rejecting them made the
    model fight the tool instead of auditing the code. Take the leading token;
    the explanation stays in the artifact.
    """
    s = (cell or "").strip()
    if not s:
        return ""
    # Backticks first AND last: the model writes `length-prefixed` because the
    # spec renders vocabulary in code spans. Stripping only before the split
    # leaves 'length-prefixed`', which reads as correct to a human and fails the
    # closed-set test — a whole repair attempt went on cells that looked right.
    s = s.strip("` ")
    s = re.split(r"\s+[—–-]\s+|[(:;,]", s, maxsplit=1)[0].strip()
    s = s.strip("` ").rstrip(".").strip()
    s = s.upper() if upper else s.lower()
    if vocab and s not in vocab:
        words = s.split()
        for n in range(len(words) - 1, 0, -1):
            cand = " ".join(words[:n])
            if cand in vocab:
                return cand
    return s


def vocab_rest(cell: str) -> str:
    """The explanation a self-describing cell carries AFTER its token.

    vocab_token() takes the leading token and drops the remainder. When the
    remainder is the justification that a separate key is supposed to hold, that
    drop turns one presentational choice into a missing answer. A site block
    reading

        - ordering_binding: n/a-commutative - XOR is commutative so input order
          does not change output and no domain separation is needed

    has answered ordering_binding AND ordering_justification on one line, and
    arguably better than the skeleton does, since the reason sits beside the
    value it justifies. Reading only the token and then reporting the
    justification absent cost trezor-firmware's ent_assemble 29.7M tokens and a
    gate, with two errors raised over 30 words of correct reasoning that were
    right there in the cell.
    """
    s = (cell or "").strip().strip("` ")
    if not s:
        return ""
    parts = re.split(r"\s+[—–-]\s+|[(:;,]", s, maxsplit=1)
    return parts[1].strip().rstrip(")").strip() if len(parts) > 1 else ""


def parse_catalogue(spec_text: str) -> dict[str, CatEntry]:
    """Parse §9 into {id: CatEntry}. Self-validates: ids unique, id letter
    matches its section, §9 <-> §13 closure both ways. Raises TaxonomyError."""
    errors: list[str] = []
    sec9 = _slice_section(spec_text, r"^## §9\b", r"^## §10\b")
    if not sec9:
        raise TaxonomyError(["§9 failure-mode catalogue not found in spec"])
    catalogue: dict[str, CatEntry] = {}
    layer = ""
    for line in sec9.splitlines():
        m = re.match(r"^\*\*Layer ([MOAT])\*\*", line)
        if m:
            layer = m.group(1)
            continue
        if re.match(r"^\*\*Cross-layer\*\*", line):
            layer = "X"
            continue
        if re.match(r"^\*\*Escape hatch\*\*", line):
            layer = "GAP"
            continue
        e = re.match(r"^-\s+`(FM-[A-Z]+\d+|FM-GAP)`\s*(.*)$", line)
        if not e:
            continue
        fid, text = e.group(1), e.group(2).strip()
        if fid in catalogue:
            errors.append(f"§9: duplicate id {fid}")
        letter = "" if fid == "FM-GAP" else fid.split("-")[1][0]
        if layer == "GAP":
            if fid != "FM-GAP":
                errors.append(f"§9: {fid} listed under Escape hatch")
        elif letter != layer:
            errors.append(f"§9: {fid} is under layer '{layer}' but its id "
                          f"letter is '{letter}'")
        catalogue[fid] = CatEntry(fid, "" if layer == "GAP" else layer,
                                  text, norm_fm(text))

    # §9 <-> §13 closure, both ways (§13 may use ranges: `FM-M1`–`FM-M4`)
    sec13 = _slice_section(spec_text, r"^## §13\b", r"^## §14\b")
    mapped: set[str] = set()
    for rm in re.finditer(
            r"`FM-([A-Z]+)(\d+)`\s*–\s*`FM-([A-Z]+)(\d+)`", sec13):
        if rm.group(1) == rm.group(3):
            for i in range(int(rm.group(2)), int(rm.group(4)) + 1):
                mapped.add(f"FM-{rm.group(1)}{i}")
    mapped.update(m.group(0) for m in FM_ID_RE.finditer(sec13))
    for fid in catalogue:
        if fid not in mapped:
            errors.append(f"§13 does not map §9 id {fid}")
    for fid in sorted(mapped):
        if fid not in catalogue:
            errors.append(f"§13 maps {fid} which is not defined in §9")
    if errors:
        raise TaxonomyError(errors)
    return catalogue


def token_diff(a: str, b: str, window: int = 3) -> str:
    """First token-level divergence between two normalised strings, ±window."""
    ta, tb = a.split(), b.split()
    for i, (x, y) in enumerate(zip(ta, tb)):
        if x != y:
            lo = max(0, i - window)
            return (f"first divergence at token {i}: "
                    f"catalogue has '{' '.join(ta[lo:i + window + 1])}' "
                    f"vs notes '{' '.join(tb[lo:i + window + 1])}'")
    if len(ta) != len(tb):
        i = min(len(ta), len(tb))
        return (f"length differs at token {i}: "
                f"catalogue '{' '.join(ta[max(0, i - window):i + window + 1])}' "
                f"vs notes '{' '.join(tb[max(0, i - window):i + window + 1])}'")
    return ""


# ------------------------------------------------------------------ §11 skeleton

def squash(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def parse_skeleton(spec_text: str) -> Skeleton:
    """Parse the §11 ````markdown skeleton into required sections, table column
    sets, verdict/comparison JSON keys and ### Site keys."""
    sec11 = _slice_section(spec_text, r"^## §11\b", r"^## §12\b")
    if not sec11:
        raise TaxonomyError(["§11 required output format not found in spec"])
    outer = mdfence.split_fences(sec11)
    big = [r for r in outer.fences if r.length >= 4 and "markdown" in r.info.lower()]
    if not big:
        raise TaxonomyError(["§11 skeleton fence (````markdown) not found"])
    body = "\n".join(l for _, l in outer.fence_body(big[0]))
    doc = mdfence.split_fences(body)
    skel = Skeleton()
    tables, issues = mdtable.parse_tables(doc)
    delim_issues = [i for i in issues if i.id == "TBL-NODELIM"]
    if delim_issues:
        raise TaxonomyError(
            [f"§11 skeleton table at line {i.line} has no delimiter row"
             for i in delim_issues])
    for ln, line in doc.text_lines():
        h = re.match(r"^##\s+(.*)$", line)
        if h:
            skel.sections.append(h.group(1).strip())
    for t in tables:
        skel.tables[t.section] = t.columns
        if t.section.lower().startswith("chain:") and not skel.chain_columns:
            skel.chain_columns = t.columns
    # verdict + comparison JSON keys
    section_at = ""
    for r in doc.fences:
        for ln in range(r.start - 1, 0, -1):
            h = re.match(r"^##\s+(.*)$", doc.lines[ln - 1])
            if h:
                section_at = h.group(1).strip()
                break
        try:
            obj = json.loads("\n".join(l for _, l in doc.fence_body(r)))
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        if section_at.lower().startswith("verdict block"):
            skel.verdict_keys = list(obj)
        elif section_at.lower().startswith("comparison row"):
            skel.comparison_keys = list(obj)
    for blk in mdtable.parse_kv_blocks(doc):
        skel.site_keys = list(blk.kv)
        break
    if not skel.sections or not skel.tables:
        raise TaxonomyError(["§11 skeleton parsed to nothing — is the fence "
                             "structure intact?"])
    return skel


def _load_bundled_columns() -> dict:
    try:
        return parse_skeleton(BUNDLED_SPEC.read_text(encoding="utf-8")).tables
    except (OSError, TaxonomyError):
        return {}


# Anchor used by tests/validate_repo.py to detect spec/code drift.
REQUIRED_COLUMNS = _load_bundled_columns()
