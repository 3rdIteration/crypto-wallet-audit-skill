"""Parses §9 (TX catalogue) + §11 (required sections/columns) of
reference/TX_SEMANTICS.md — the single source of truth for the transaction-
semantics schema. Mirrors taxonomy.py, which does the same job for the entropy
spec; the two files deliberately share shape so a fix in one ports to the other.

Adding a column to §11 automatically makes the validator require it;
tests/validate_repo.py asserts the parse stays well-formed.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import mdfence, mdtable
from .taxonomy import TaxonomyError, _slice_section, norm_fm, squash, token_diff

SPEC_REL = Path("reference") / "TX_SEMANTICS.md"
BUNDLED_SPEC = Path(__file__).resolve().parents[2] / SPEC_REL

# ------------------------------------------------------------ closed vocabularies

PROVENANCE = {"V-DEVICE", "V-DERIVED", "V-USER", "V-PSBT", "V-HOST"}
#: References the binding rule accepts without a promotion (§3 rule 5).
PROVENANCE_BOUND = {"V-DEVICE", "V-DERIVED", "V-USER"}
#: References that make a decision tautological unless promoted.
PROVENANCE_UNBOUND = {"V-PSBT", "V-HOST"}

PROMOTIONS = {"hash-binding", "derivation-recompute", "registered-policy-match",
              "chain-validation", "user-confirmation", "none"}
DOMAINS = {"total", "partial"}
VERDICTS = {"CLEAN", "DEFECT", "UNVERIFIED"}
APPLIES = {"yes", "no"}
ADVERSARY = {"HOST-SETS", "COSIGNER-SETS", "USER-SETS", "NONE"}
DEVICE_ROLES = {"signer", "coordinator", "watch-only", "both"}
#: PSBT format versions a target may parse (verdict-block `psbt_versions`).
#: `none` is a real answer, not an evasion: trezor-firmware signs over its own
#: THP streaming protocol and parses no PSBT at all, so it wrote "proprietary
#: streaming protocol" and was rejected for using prose -- with no truthful
#: token available to it. A closed vocabulary that cannot express a true state
#: forces the model to write something false to pass.
PSBT_VERSIONS = {"v0", "v2", "none"}
LIFECYCLE = {"PARSE", "CLASSIFY", "DISPLAY", "CONFIRM", "SIGN", "BROADCAST"}
MODELS = {"binding", "coverage", "catalogue-only"}
PRINCIPLES = {"P-16", "P-17", "P-18", "P-23"}

SENTINELS = {"n/a", "none found", "unresolved", "unknown", "—", "-", ""}

#: Cells that assert nothing — an independence/justification cell reduced to one
#: of these is not a justification. Mirrors mixing.py's tautology handling.
TAUTOLOGIES = {"yes", "no", "correct", "ok", "fine", "verified", "checked",
               "it is correct", "as expected", "n/a", "none", "-"}

TX_ID_RE = re.compile(r"\bTX-(?:GAP|\d{2})\b")
TXQ_ID_RE = re.compile(r"\bTX-Q\d+\b")
TXL_ID_RE = re.compile(r"\bTXL-\d+\b")

#: Minimum words for a free-text justification to count as one.
MIN_JUSTIFICATION_WORDS = 8

GAP_OPENING = "no catalogue entry fits this shape"


@dataclass
class TxEntry:
    id: str
    principle: str          # P-16/P-17/P-18/P-23, or "" for TX-GAP
    text: str
    norm: str
    #: from §10, when present
    applies_to: str = ""
    model: str = ""
    severity_floor: str = ""
    precedent_confidence: str = ""


@dataclass
class TxSkeleton:
    sections: list[str] = field(default_factory=list)
    tables: dict = field(default_factory=dict)          # section -> [norm cols]
    verdict_keys: list[str] = field(default_factory=list)
    entry_keys: list[str] = field(default_factory=list)


def spec_path(skill_root) -> Path:
    return Path(skill_root) / SPEC_REL


def spec_sha256(skill_root) -> str:
    return hashlib.sha256(spec_path(skill_root).read_bytes()).hexdigest()


# ------------------------------------------------------------------ §9 catalogue

_GROUP_RE = re.compile(r"^\*\*(P-\d\d)\s*[—-]", re.U)
_ESCAPE_RE = re.compile(r"^\*\*Escape hatch\*\*")
_ENTRY_RE = re.compile(r"^-\s+`(TX-(?:GAP|\d{2}))`\s*(.*)$")


def parse_tx_catalogue(spec_text: str) -> dict[str, TxEntry]:
    """Parse §9 into {id: TxEntry}. Self-validates: ids unique, each id sits
    under a principle group, §9 <-> §13 closure both ways. Raises TaxonomyError.
    """
    errors: list[str] = []
    sec9 = _slice_section(spec_text, r"^## §9\b", r"^## §10\b")
    if not sec9:
        raise TaxonomyError(["§9 TX catalogue not found in spec"])

    catalogue: dict[str, TxEntry] = {}
    principle = ""
    for line in sec9.splitlines():
        g = _GROUP_RE.match(line)
        if g:
            principle = g.group(1)
            continue
        if _ESCAPE_RE.match(line):
            principle = "GAP"
            continue
        e = _ENTRY_RE.match(line)
        if not e:
            continue
        tid, text = e.group(1), e.group(2).strip()
        if tid in catalogue:
            errors.append(f"§9: duplicate id {tid}")
        if principle == "GAP":
            if tid != "TX-GAP":
                errors.append(f"§9: {tid} listed under Escape hatch")
        elif not principle:
            errors.append(f"§9: {tid} appears before any **P-nn** group header")
        elif principle not in PRINCIPLES:
            errors.append(f"§9: {tid} under unknown principle '{principle}'")
        catalogue[tid] = TxEntry(tid, "" if principle == "GAP" else principle,
                                 text, norm_fm(text))

    if not catalogue:
        raise TaxonomyError(["§9 parsed to zero entries — check the "
                             "'- `TX-nn` <definition>' bullet form"])

    # merge §10 metadata (applies-to / model / severity floor / precedent)
    sec10 = _slice_section(spec_text, r"^## §10\b", r"^## §11\b")
    # re.split with a capturing group yields [pre, id, body, id, body, ...]
    parts = re.split(r"^### (TX-(?:GAP|\d{2}))\b", sec10, flags=re.M)
    for i in range(1, len(parts) - 1, 2):
        tid, body = parts[i], parts[i + 1]
        ent = catalogue.get(tid)
        if ent is None:
            errors.append(f"§10 documents {tid} which is not defined in §9")
            continue
        if m := re.search(r"\*\*Applies to:\*\*\s*([^·\n]+)", body):
            ent.applies_to = m.group(1).strip()
        if m := re.search(r"\*\*model:\*\*\s*([a-z-]+)", body):
            ent.model = m.group(1).strip()
            if ent.model not in MODELS:
                errors.append(f"§10 {tid}: unknown model '{ent.model}'")
        if m := re.search(r"\*\*Severity floor:\*\*\s*(\w+)", body):
            ent.severity_floor = m.group(1).strip()
        if m := re.search(r"\*\*Precedent:\*\*\s*`?(confirmed|inferred|theoretical)`?",
                          body):
            ent.precedent_confidence = m.group(1)

    # §9 <-> §13 closure, both ways
    sec13 = _slice_section(spec_text, r"^## §13\b", r"^## §14\b")
    if not sec13:
        errors.append("§13 principle/sweep mapping not found in spec")
    mapped = {m.group(0) for m in TX_ID_RE.finditer(sec13)}
    for tid in catalogue:
        if tid not in mapped:
            errors.append(f"§13 does not map §9 id {tid}")
    for tid in sorted(mapped):
        if tid not in catalogue:
            errors.append(f"§13 maps {tid} which is not defined in §9")

    # every non-GAP entry must carry a principle that §13 agrees with
    for tid, ent in catalogue.items():
        if tid == "TX-GAP" or not ent.principle:
            continue
        row = next((l for l in sec13.splitlines()
                    if f"`{tid}`" in l), "")
        if row and ent.principle not in row:
            errors.append(f"§13 row for {tid} does not name its §9 principle "
                          f"{ent.principle}")

    if errors:
        raise TaxonomyError(errors)
    return catalogue


def parse_contested(spec_text: str) -> dict[str, str]:
    """Parse §15 into {TX-Qn: question}. Contested choices are reportable only
    as OBSERVATION with severity ceiling Info."""
    sec15 = _slice_section(spec_text, r"^## §15\b", r"\Z")
    out: dict[str, str] = {}
    for line in sec15.splitlines():
        m = re.match(r"^\|\s*`(TX-Q\d+)`\s*\|\s*([^|]+)\|", line)
        if m:
            out[m.group(1)] = m.group(2).strip()
    return out


def parse_residual_gaps(spec_text: str) -> dict[str, list[str]]:
    """Parse §8 into {TX-id: [residual gap, ...]}.

    An entry listed here may not be marked CLEAN unless the notes state how the
    positive evidence excludes the gap (TXV-RESIDUAL-UNADDRESSED).
    """
    sec8 = _slice_section(spec_text, r"^## §8\b", r"^## §9\b")
    out: dict[str, list[str]] = {}
    for line in sec8.splitlines():
        if not line.startswith("|") or line.startswith("|---"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 5 or cells[0].lower() == "the check":
            continue
        gap = cells[3]
        for tid in TX_ID_RE.findall(cells[4]):
            out.setdefault(tid, []).append(gap)
    return out


# ------------------------------------------------------------------ §11 skeleton

ENTRY_HEADING_RE = re.compile(r"^###\s+Entry\s+(TX-(?:GAP|\d{2}))\b.*$")


def parse_tx_skeleton(spec_text: str) -> TxSkeleton:
    """Parse the §11 ````markdown skeleton into required sections, table column
    sets, verdict JSON keys and '### Entry TX-nn' block keys."""
    sec11 = _slice_section(spec_text, r"^## §11\b", r"^## §12\b")
    if not sec11:
        raise TaxonomyError(["§11 required output format not found in spec"])
    outer = mdfence.split_fences(sec11)
    big = [r for r in outer.fences if r.length >= 4 and "markdown" in r.info.lower()]
    if not big:
        raise TaxonomyError(["§11 skeleton fence (````markdown) not found"])
    body = "\n".join(l for _, l in outer.fence_body(big[0]))
    doc = mdfence.split_fences(body)

    skel = TxSkeleton()
    tables, issues = mdtable.parse_tables(doc)
    delim = [i for i in issues if i.id == "TBL-NODELIM"]
    if delim:
        raise TaxonomyError(
            [f"§11 skeleton table at line {i.line} has no delimiter row"
             for i in delim])
    for _, line in doc.text_lines():
        h = re.match(r"^##\s+(.*)$", line)
        if h:
            skel.sections.append(h.group(1).strip())
    for t in tables:
        skel.tables[t.section] = t.columns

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
        if isinstance(obj, dict) and section_at.lower().startswith("verdict block"):
            skel.verdict_keys = list(obj)

    for blk in mdtable.parse_kv_blocks(doc, ENTRY_HEADING_RE):
        skel.entry_keys = list(blk.kv)
        break

    if not skel.sections or not skel.tables:
        raise TaxonomyError(["§11 skeleton parsed to nothing — is the fence "
                             "structure intact?"])
    if not skel.entry_keys:
        raise TaxonomyError(["§11 skeleton has no '### Entry TX-nn' block"])
    return skel


def _load_bundled():
    try:
        text = BUNDLED_SPEC.read_text(encoding="utf-8")
        skel = parse_tx_skeleton(text)
        return skel.tables, skel.entry_keys, skel.verdict_keys
    except (OSError, TaxonomyError):
        return {}, [], []


# Anchors used by tests/validate_repo.py to detect spec/code drift.
REQUIRED_TX_COLUMNS, REQUIRED_TX_ENTRY_KEYS, REQUIRED_TX_VERDICT_KEYS = _load_bundled()

__all__ = [
    "SPEC_REL", "BUNDLED_SPEC", "TxEntry", "TxSkeleton", "TaxonomyError",
    "PROVENANCE", "PROVENANCE_BOUND", "PROVENANCE_UNBOUND", "PROMOTIONS",
    "DOMAINS", "VERDICTS", "APPLIES", "ADVERSARY", "DEVICE_ROLES",
    "PSBT_VERSIONS", "LIFECYCLE",
    "MODELS", "PRINCIPLES", "SENTINELS", "TAUTOLOGIES", "GAP_OPENING",
    "TX_ID_RE", "TXQ_ID_RE", "TXL_ID_RE", "MIN_JUSTIFICATION_WORDS",
    "ENTRY_HEADING_RE", "spec_path", "spec_sha256", "parse_tx_catalogue",
    "parse_tx_skeleton", "parse_contested", "parse_residual_gaps",
    "norm_fm", "token_diff", "squash",
    "REQUIRED_TX_COLUMNS", "REQUIRED_TX_ENTRY_KEYS", "REQUIRED_TX_VERDICT_KEYS",
]
