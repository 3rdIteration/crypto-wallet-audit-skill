"""Width parsing, narrowest-hop derivation, and bit-accounting patterns
(D7, D8). Widths are in bits; a bare integer means bits, `N bytes` means N*8.

The bottleneck auto-finding (WID-BOTTLENECK) is pure arithmetic: any
seed-chain hop whose width_out is below seed_required_bits is reported with
the arithmetic spelled out. The validator never grades verdicts — only the
PRESENCE of justification prose (WID-WEAKEST-UNJUSTIFIED).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .mdfence import FencedDoc
from .mdtable import Table
from .records import Failure
from .taxonomy import SEED_FLOOR_BITS, SEED_REQUIRED_BITS

# A trailing parenthetical is explanation, not part of the value:
# "256 (SHA-256 digest)" is a width plus a helpful note. Stripped before parse.
_PAREN_TAIL_RE = re.compile(r"\s*\([^()]*\)\s*$")
# "256-bit signature" / "128 bit seed" — a width with its unit spelled out.
_NBIT_RE = re.compile(r"^\s*~?\s*(\d+)[\s-]*bits?\b.*$", re.I)
# Leading approximation markers are legitimate on an estimate.
_APPROX_RE = re.compile(r"^\s*[~≈]\s*")

NUM_RE = re.compile(r"^\s*(\d+)\s*(bytes?|B|bits?|b)?\s*$", re.I)
SUM_RE = re.compile(r"^\s*.+\+.+$")
NA_RE = re.compile(r"^\s*n/a\b", re.I)
UNKNOWN_RE = re.compile(r"^\s*UNKNOWN\b", re.I)
#: "variable" is a real answer, distinct from UNKNOWN: the width is not fixed
#: (a user-entered dice string, a camera frame) rather than undetermined. It
#: carries no number, so it is excluded from bottleneck arithmetic.
VARIABLE_RE = re.compile(r"^\s*(?:variable|varies|var\b|dynamic)", re.I)
#: Alternation: "128 or 256" for a 12-word vs 24-word build. Both are real; the
#: minimum is used for arithmetic, which is the conservative reading.
#: A bare "/" is deliberately NOT a separator here — it collides with "n/a".
ALT_RE = re.compile(r"\bor\b|\s\|\s", re.I)
_ALT_SPLIT_RE = re.compile(r"\bor\b|\s\|\s", re.I)
#: Word counts are not widths. Caught separately so the message can say so.
WORDS_RE = re.compile(r"\bwords?\b", re.I)

# §3 rule 7 made lexical: output width restated as entropy. Never applied
# inside fenced blocks (quoted vendor code legitimately says `32 * 8`).
ACC_WIDTH_AS_ENTROPY_RES = [
    re.compile(r"\d+\s*(?:bytes?|B)\s*[x×*]\s*8\b"),
    re.compile(r"\b(?:len|size|count)\s*[x×*]\s*8\b"),
    re.compile(r"\b8\s*[x×*]\s*\d+\s*bytes?\b"),
]
# "32 bytes = 256 bits" — fires only when the arithmetic precondition
# bits == 8*bytes holds, so a legitimate "reads 32 bytes; vendor credits
# 128 bits" does not fire.
ACC_LEN_RE = re.compile(
    r"(\d+)\s*bytes?\b[^\n.]{0,50}?(?:=|⇒|->|→|\bgives?\b|\byields?\b|\bi\.e\.\b)"
    r"[^\n.]{0,20}?(\d+)\s*bits?\b", re.I)

# A leading '~' is an honest estimate marker on a credited-bits figure, and a
# trailing note after the (where) is fine. Both were rejected on a real run.
# The count may be an alternation or a sum. parse_width already accepts 'a or b'
# and 'a + b' for width cells, and a source yielding either 12 or 24 words has no
# single honest number — so requiring one made the model write
# '~129 or ~256 bits [basis:assumption] (…)' and hear back "credited bits carry
# no [basis:…] tag", about a line whose tag was right there and correctly formed.
# Six gate attempts went into that on one run.
BASIS_RE = re.compile(
    r"^\s*(?P<count>[~≈]?\s*(?:\d+|UNKNOWN)"
    r"(?:\s*(?:or|\+|/)\s*[~≈]?\s*(?:\d+|UNKNOWN))*)\s*(?:bits?\b)?\s*"
    # A trailing qualifier -- "for 12-word", "per draw" -- says which
    # configuration this answer is for. It cannot contain ';', which
    # separates the answers themselves.
    r"(?:\[basis:([A-Za-z]+)\]\s*(?:\((.*?)\))?)?[^;]*?\s*\.?\s*$", re.I)
#: A [basis:…] tag that is visibly present but did not parse. Reporting that as
#: "no tag" sends the model to add one it has already written.
BASIS_PRESENT_RE = re.compile(r"\[basis:", re.I)
HEALTHTEST_RE = re.compile(r"repetition|adaptive[- ]proportion|health[- ]test", re.I)
#: "no ST min-entropy statement for F469 TRNG; no health tests present" is an
#: ABSENCE claim -- the opposite of the positive misuse this rule exists to
#: catch ("passing a repetition health test proves N bits"). HEALTHTEST_RE
#: alone reads "no health test" as "health test", which penalised an entry
#: for correctly reporting UNKNOWN with no health-test coverage to lean on.
#: Same shape as the absence-claim exemptions used elsewhere in this module.
_HEALTHTEST_NEGATED_RE = re.compile(
    r"(?i)\b(?:no|not|none|never|without|absent|lacks?|lacking)\b"
    r"[^.;()]{0,40}(?:" + HEALTHTEST_RE.pattern + r")")

EXPLAIN_RE = re.compile(r"narrowest", re.I)
EXPLAIN_WHY_RE = re.compile(r"because|excluded|passthrough|not counted", re.I)


@dataclass
class Width:
    #: bits    — a definite width
    #: atleast — a sum with a variable term; `bits` is a lower bound
    #: variable— not fixed (user input, camera frame); no number, excluded from
    #:           bottleneck arithmetic
    #: na      — declared passthrough / not applicable
    #: unknown — undetermined
    #: words   — a word count, which is NOT a width (rejected, with a message
    #:           saying so — a mnemonic length is not bits of entropy)
    #: bad     — unparseable
    kind: str
    bits: int | None


def _atom(part: str) -> Width:
    """One width term, after parenthetical/approximation stripping."""
    part = _APPROX_RE.sub("", _PAREN_TAIL_RE.sub("", part.strip()))
    if not part:
        return Width("bad", None)
    if NA_RE.match(part):
        return Width("na", None)
    if UNKNOWN_RE.match(part):
        return Width("unknown", None)
    if VARIABLE_RE.match(part):
        return Width("variable", None)
    m = NUM_RE.match(part)
    if m:
        unit = (m.group(2) or "").lower()
        return Width("bits", int(m.group(1)) * (8 if unit.startswith(("byte", "b"))
                                                and unit != "bit"
                                                and unit != "bits" else 1))
    if WORDS_RE.search(part):
        return Width("words", None)
    m = _NBIT_RE.match(part)
    if m:
        return Width("bits", int(m.group(1)))
    return Width("bad", None)


def parse_width(cell: str) -> Width:
    """Parse a width cell.

    Deliberately permissive about *form* and strict about *meaning*. A real run
    produced 16 WID-PARSE errors of which 15 were this parser being narrow —
    "256 (SHA-256 digest)", "256-bit signature", "128 or 256", "256 + variable",
    "variable" are all clear to a reader and are now accepted. A word count
    ("12 or 24 words") is still rejected, because a mnemonic length is not a
    width in bits, and that distinction is the point of the column.
    """
    raw = cell.strip()
    if not raw:
        return Width("bad", None)
    # sentinels first — "n/a (source)" must not be split on its slash
    stripped = _PAREN_TAIL_RE.sub("", raw).strip()
    if NA_RE.match(stripped):
        return Width("na", None)
    if UNKNOWN_RE.match(stripped):
        return Width("unknown", None)
    if VARIABLE_RE.match(stripped):
        return Width("variable", None)
    # alternation: "128 or 256" -> conservative minimum
    if ALT_RE.search(raw) and "+" not in raw:
        parts = [p for p in _ALT_SPLIT_RE.split(raw) if p.strip()]
        atoms = [_atom(p) for p in parts]
        if any(a.kind == "words" for a in atoms):
            return Width("words", None)
        nums = [a.bits for a in atoms if a.kind == "bits" and a.bits is not None]
        if nums and len(nums) == len(atoms):
            return Width("bits", min(nums))
        if nums:
            return Width("bits", min(nums))
        if atoms and all(a.kind == atoms[0].kind for a in atoms):
            return atoms[0]
        return Width("bad", None)
    # sums: "256 + ~48", "256 + variable"
    if "+" in raw:
        atoms = [_atom(p) for p in raw.split("+")]
        if any(a.kind == "bad" for a in atoms):
            return Width("bad", None)
        if any(a.kind == "words" for a in atoms):
            return Width("words", None)
        nums = [a.bits for a in atoms if a.kind == "bits" and a.bits is not None]
        if not nums:
            return Width("variable", None)
        # a variable/unknown term means the total is a lower bound, not a value
        if any(a.kind in ("variable", "unknown", "na") for a in atoms):
            return Width("atleast", sum(nums))
        return Width("bits", sum(nums))
    return _atom(raw)


@dataclass
class Hop:
    chain: str
    line: int            # notes line of the row
    num: str
    source_id: str
    op: str
    layer: str
    file_line: str
    width_in: Width
    width_out: Width


def chain_hops(chain_tables: dict[str, Table]) -> list[Hop]:
    hops: list[Hop] = []
    for section, t in chain_tables.items():
        for line_no, cells in t.rows:
            hops.append(Hop(
                chain=section, line=line_no,
                num=t.col(cells, "num"),
                source_id=t.col(cells, "source_id"),
                op=t.col(cells, "op"),
                layer=t.col(cells, "layer"),
                file_line=t.col(cells, "file_line"),
                width_in=parse_width(t.col(cells, "width_in")),
                width_out=parse_width(t.col(cells, "width_out"))))
    return hops


# Chains whose TITLE mentions a mnemonic but which do not produce seed entropy.
# The final-word calculator completes the checksum of a mnemonic the user
# already holds, so its hops legitimately carry 3, 0 and 11 bits. Judging them
# against the 128-bit seed floor produced an unsatisfiable demand: the widths
# were already correct, so the model annotated the cells (breaking WID-PARSE),
# removed the annotations (re-triggering WID-BOTTLENECK), and toggled the same
# 52 characters until the phase ran out of attempts.
NON_SEED_CHAIN_RE = re.compile(
    r"final[- ]word|checksum|calc\b|calculator|verify|verification|backup[- ]test|"
    r"restore|import\b", re.I)


def is_seed_chain(section: str) -> bool:
    s = section.lower()
    if NON_SEED_CHAIN_RE.search(s):
        return False
    return "mnemonic" in s or "seed" in s


def concatenated(hop: Hop, hops: list[Hop]) -> bool:
    """Is this hop one iteration of a loop a later `concat` hop accumulates?

    Coldcard's `my_random_bytes` draws a FRESH 32-bit TRNG word for every 4
    output bytes, so a 32-byte seed carries 256 bits of input. The model said
    so in prose, but a chain table had no way to say "this hop repeats", so
    the 32-bit row read as the chain's width: WID-BOTTLENECK failed
    phase2b_ent_chains five times in one run and again in the next. A
    `concat` hop states the repetition explicitly; its width_out is the total.

    Narrow only: the concat must come later in the same chain and carry a
    larger total. What this cannot check is that the loop really draws fresh
    entropy each time; that rests on the concat row's file:line, which the
    citation checks verify exists and quotes the loop. A 256-bit SE read
    squeezed through a 32-bit reseed (fixture coldcard_width) has no such loop
    to cite, and still fails.
    """
    return any(o.chain == hop.chain and o.line > hop.line
               and o.op.strip().lower() == "concat"
               and o.width_out.kind == "bits"
               and (hop.width_out.kind != "bits"
                    or o.width_out.bits > hop.width_out.bits)
               for o in hops)


def derive_narrowest(hops: list[Hop]) -> dict | None:
    """min(width_out) across all chain tables; ties broken seed chain first,
    then document order. Per-iteration hops that a later `concat` hop
    accumulates do not count — the concat's total is the chain's width."""
    best = None
    for h in hops:
        if h.width_out.kind != "bits" or concatenated(h, hops):
            continue
        cand = (h.width_out.bits, 0 if is_seed_chain(h.chain) else 1, h.line)
        if best is None or cand < best[0]:
            best = (cand, h)
    if best is None:
        return None
    h = best[1]
    return {"bits": h.width_out.bits, "chain": h.chain, "hop": h.num,
            "cite": h.file_line}


def check_widths(doc: FencedDoc, chain_tables: dict[str, Table],
                 verdict: dict | None, artifact: str,
                 seed_required_bits: int = SEED_REQUIRED_BITS
                 ) -> tuple[list[Failure], list[Hop], dict | None]:
    failures: list[Failure] = []
    hops = chain_hops(chain_tables)

    for h in hops:
        for label, w in (("width_in", h.width_in), ("width_out", h.width_out)):
            if w.kind == "words":
                failures.append(Failure(
                    "WID-UNIT-WORDS", "error", "width", artifact=artifact,
                    artifact_line=h.line, section=h.chain, row=h.line,
                    column=label, subject=h.file_line,
                    message=f"{label} is a word count, not a width — a mnemonic "
                            f"length is not bits of entropy",
                    remedy="give the width in bits (12 words = 128, 24 = 256)",
                    spec_ref="§3 rule 7"))
            elif w.kind == "bad":
                failures.append(Failure(
                    "WID-PARSE", "error", "width", artifact=artifact,
                    artifact_line=h.line, section=h.chain, row=h.line,
                    column=label, subject=h.file_line,
                    message=f"unparseable {label}; widths are in bits — a bare "
                            "int, 'N bytes', 'N-bit ...', 'a + b', 'a or b', "
                            "'variable', 'n/a (passthrough)' or UNKNOWN "
                            "(a trailing '(note)' is fine)",
                    remedy="fix the width cell", spec_ref="§11 Widths"))

    narrowest = derive_narrowest(hops)

    # verdict disagreement — only when UNEXPLAINED (prose containing
    # 'narrowest' + because/excluded/passthrough/not counted)
    if narrowest and verdict:
        claimed = None
        sc = verdict.get("seed_chain") if isinstance(verdict, dict) else None
        if isinstance(sc, dict):
            claimed = sc.get("narrowest_hop_bits")
        if isinstance(claimed, int) and claimed != narrowest["bits"]:
            explained = any(
                EXPLAIN_RE.search(l) and EXPLAIN_WHY_RE.search(l)
                for _, l in doc.text_lines())
            if not explained:
                failures.append(Failure(
                    "WID-NARROWEST-DISAGREE", "error", "width",
                    artifact=artifact,
                    subject=f"verdict {claimed} vs derived {narrowest['bits']}",
                    message=f"verdict claims narrowest_hop_bits={claimed} but "
                            f"the chain tables derive {narrowest['bits']} "
                            f"({narrowest['chain']} hop {narrowest['hop']}, "
                            f"{narrowest['cite']}) with no prose explanation",
                    remedy="fix the number, or explain the exclusion in prose "
                           "('narrowest … because/excluded/passthrough')",
                    spec_ref="§11"))

    # Bottleneck auto-finding, against an ABSOLUTE FLOOR rather than a claim.
    #
    # Two real artifacts settled this. A wallet offering 12-word seeds writes
    # seed_chain.bits = 128 and genuinely delivers 128; comparing hops against a
    # hardcoded 256 reported its own design as a defect. But comparing against
    # the claim instead is vacuous — the Coldcard shape writes bits = 32, the
    # width it actually delivers, so every hop trivially meets it.
    #
    # What separates them is not narrowing, it is adequacy: BIP39 seeds are
    # 128-256 bits, so 128 is sound and 32 is not, whatever the notes claim.
    floor = SEED_FLOOR_BITS
    sc = verdict.get("seed_chain") if isinstance(verdict, dict) else None
    claimed = sc.get("bits") if isinstance(sc, dict) else None
    def bounds_the_chain(hop: Hop) -> bool:
        """Does this narrow hop actually cap the chain's delivered entropy?

        Only if nothing downstream adds more. A reseed interface at the END of
        a chain caps it: the Coldcard shape reads 256 bits from the SE and can
        only carry 32 into the DRBG, and no later hop repairs that. A narrow
        hop FOLLOWED by combines that fold in fresh sources caps nothing: an
        8-bit CPU-serial fallback ahead of 50 camera frames does not bound a
        seed. Treating the two alike produced an unsatisfiable error — the
        width was already right, so the model annotated the cell (breaking
        WID-PARSE), removed it, and toggled the same characters until the
        phase ran out of attempts.

        Structural, not rhetorical: a sentence of prose must not be able to
        silence a real bottleneck.
        """
        later = [o for o in hops
                 if o.chain == hop.chain and o.line > hop.line]
        return not any(o.op.lower().startswith("combine")
                       and o.source_id and o.source_id != hop.source_id
                       for o in later)
    for h in hops:
        if not is_seed_chain(h.chain) or concatenated(h, hops):
            continue
        # a hop that cannot meet the chain's OWN claim is an inconsistency
        if (h.width_out.kind == "bits" and isinstance(claimed, int)
                and claimed > 0 and h.width_out.bits < claimed):
            failures.append(Failure(
                "WID-CLAIM-UNMET", "error", "width", artifact=artifact,
                artifact_line=h.line, section=h.chain, row=h.line,
                column="width_out", subject=h.file_line or f"hop {h.num}",
                message=f"seed-chain hop {h.num} delivers {h.width_out.bits} "
                        f"bits but the verdict claims the chain delivers "
                        f"{claimed}: the chain cannot deliver more than its "
                        f"narrowest hop",
                remedy="lower the claim to the delivered width, or show the "
                       "hop is not on the seed path",
                spec_ref="§3 rule 7"))
        if (h.width_out.kind == "bits" and h.width_out.bits < floor
                and bounds_the_chain(h)):
            failures.append(Failure(
                "WID-BOTTLENECK", "error", "width", artifact=artifact,
                artifact_line=h.line, section=h.chain, row=h.line,
                column="width_out", subject=h.file_line or f"hop {h.num}",
                message=f"seed-chain hop {h.num} ({h.op} at {h.file_line}) "
                        f"delivers {h.width_out.bits} bits < "
                        f"{floor} (the BIP39 minimum seed entropy) and no later "
                        f"hop mixes in another source: the chain is bounded by "
                        f"this hop regardless of source width",
                remedy="do NOT edit the width cell if the number is right — this "
                       "is a finding, not a formatting error. Report it as a lead "
                       "and say so in the chain's '- **Weakest link:**' line",
                spec_ref="§3 rule 7, §14 RBG3(RS)"))

    # weakest-hop justification: presence of prose, never its content
    for section, t in chain_tables.items():
        if not is_seed_chain(section):
            continue
        sec_lines = [(ln, l) for ln, l in doc.text_lines()
                     if l.strip().startswith("- **Weakest link:**")
                     or l.strip().startswith("**Weakest link:**")]
        ok = False
        for _, l in sec_lines:
            body = re.sub(r"`[^`]*`", "", l.split(":", 1)[-1])
            if len(body.split()) >= 8:
                ok = True
                break
        if not ok:
            failures.append(Failure(
                "WID-WEAKEST-UNJUSTIFIED", "error", "width",
                artifact=artifact, section=section,
                subject=section,
                message=f"'{section}' has no usable '**Weakest link:**' "
                        "justification (which hop, and why it is the weakest)",
                remedy="add '- **Weakest link:** <hop + why>' under the chain",
                spec_ref="§11"))
    return failures, hops, narrowest


# ------------------------------------------------- bit-accounting rejection

#: A credited-bits cell may hold one answer PER CONFIGURATION, because the
#: entropy genuinely differs by one:
#:
#:   ~166 [basis:assumption] (fair-die model per ENTROPY_TAXONOMY) for 12-word;
#:   ~329 [basis:assumption] (same basis) for 24-word
#:
#: BASIS_RE is anchored to a single value, so that failed -- and the remedy
#: ("credited bits must be '<bits> [basis:...] (<where>)'") described exactly
#: what the model had written, twice. Split on ';' and require every part to
#: parse; the cell is answering more completely than the schema imagined, not
#: less.
def _split_top_level(cell: str) -> list[str]:
    """Split on ';' outside parentheses.

    The where-clause is free text and legitimately contains one:
    `256 [basis:assumption] (vendor gives no min-entropy figure; full-width read
    assumed)` is ONE answer, and splitting through it produced a fragment that
    could not parse -- caught by trezor_good, which had been clean for months.
    """
    out, buf, depth = [], [], 0
    for ch in cell:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        if ch == ";" and depth == 0:
            out.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    out.append("".join(buf).strip())
    return [x for x in out if x]


def parse_basis_cell(cell: str):
    """-> (matches, parts) with one BASIS_RE match per ';'-separated answer.

    `matches` is None when any part fails, so callers keep the old behaviour of
    treating an unparseable cell as unparseable.
    """
    parts = [x for x in _split_top_level(cell or "") if x]
    if not parts:
        return None, []
    out = []
    for part in parts:
        m = BASIS_RE.match(part)
        if not m:
            return None, parts
        out.append(m)
    return out, parts


def check_accounting(doc: FencedDoc, bound: dict[str, Table],
                     artifact: str) -> list[Failure]:
    """ACC-* over claimed/credited/accounting cells and prose — never inside
    fenced blocks (quoted vendor code legitimately says `32 * 8`)."""
    from .taxonomy import BASIS_VOCAB
    failures: list[Failure] = []

    def acc_scan(text: str, ln: int, where: str):
        for rx in ACC_WIDTH_AS_ENTROPY_RES:
            if rx.search(text):
                failures.append(Failure(
                    "ACC-WIDTH-AS-ENTROPY", "error", "accounting",
                    artifact=artifact, artifact_line=ln, subject=text[:60],
                    message=f"output width restated as entropy ({where}): "
                            f"'{rx.search(text).group(0)}' — expansion never "
                            "creates entropy",
                    remedy="report input min-entropy, never output width",
                    spec_ref="§3 rule 7"))
                return
        m = ACC_LEN_RE.search(text)
        if m and 8 * int(m.group(1)) == int(m.group(2)):
            failures.append(Failure(
                "ACC-LENGTH-RESTATED", "error", "accounting",
                artifact=artifact, artifact_line=ln, subject=text[:60],
                message=f"length restated as entropy ({where}): "
                        f"'{m.group(0)[:60]}' — {m.group(1)} bytes is a "
                        f"length, not an entropy claim",
                remedy="state the min-entropy basis, not the byte count",
                spec_ref="§3 rule 7"))

    for ln, line in doc.text_lines():
        if line.lstrip().startswith("|"):
            continue                     # table cells handled per-column below
        acc_scan(line, ln, "prose")

    for section, t in bound.items():
        for colname in ("claimed_bits", "credited_bits"):
            if colname not in t.columns:
                continue
            for line_no, cells in t.rows:
                cell = t.col(cells, colname)
                if cell.strip():
                    acc_scan(cell, line_no, f"{colname} cell")

        # basis format on credited bits: '<bits> [basis:vendor|standard|
        # assumption|UNKNOWN] (<where>)'
        if "credited_bits" in t.columns:
            for line_no, cells in t.rows:
                cell = t.col(cells, "credited_bits").strip()
                if not cell or cell in ("—", "-"):
                    continue
                ms, _parts = parse_basis_cell(cell)
                m = ms[0] if ms else None
                if not m:
                    failures.append(Failure(
                        "ACC-BASIS-MISSING", "error", "accounting",
                        artifact=artifact, artifact_line=line_no,
                        row=line_no, column="credited_bits", subject=cell[:60],
                        message="credited bits must be '<bits> [basis:vendor|"
                                "standard|assumption|UNKNOWN] (<where>)' or "
                                "bare UNKNOWN",
                        remedy="add the [basis:…] tag", spec_ref="§11"))
                    continue
                bits, basis, where = m.group("count"), m.group(2), m.group(3) or ""
                if basis is None and bits != "UNKNOWN":
                    # Distinguish "no tag" from "tag present but the cell did
                    # not parse". Telling the model to add a tag it has already
                    # written sends it to rewrite the wrong half of the cell.
                    present = BASIS_PRESENT_RE.search(cell)
                    failures.append(Failure(
                        "ACC-BASIS-MISSING", "error", "accounting",
                        artifact=artifact, artifact_line=line_no,
                        row=line_no, column="credited_bits", subject=cell[:60],
                        message=("credited bits carry a [basis:…] tag but the "
                                 "cell does not parse"
                                 if present else
                                 "credited bits carry no [basis:…] tag"),
                        remedy=("the tag is there; the problem is the rest of "
                                "the cell. It must read "
                                "'<bits> [basis:…] (<where>)', where <bits> is a "
                                "number, an alternation ('128 or 256'), a sum, "
                                "or UNKNOWN — not prose."
                                if present else
                                "add [basis:vendor|standard|assumption|UNKNOWN]"),
                        spec_ref="§11"))
                elif basis and basis.lower() not in BASIS_VOCAB:
                    failures.append(Failure(
                        "ACC-BASIS-VOCAB", "error", "accounting",
                        artifact=artifact, artifact_line=line_no,
                        row=line_no, column="credited_bits", subject=cell[:60],
                        message=f"unknown basis '{basis}'",
                        remedy="basis ∈ {vendor, standard, assumption, UNKNOWN}",
                        spec_ref="§11"))
                elif (basis and HEALTHTEST_RE.search(where)
                      and not _HEALTHTEST_NEGATED_RE.search(where)):
                    failures.append(Failure(
                        "ACC-HEALTHTEST-BASIS", "error", "accounting",
                        artifact=artifact, artifact_line=line_no,
                        row=line_no, column="credited_bits", subject=cell[:60],
                        message="a continuous health test is never a basis "
                                "for a min-entropy claim",
                        remedy="cite a vendor/standard min-entropy assessment "
                               "or mark it UNKNOWN",
                        spec_ref="§7 rule 6"))
    return failures
