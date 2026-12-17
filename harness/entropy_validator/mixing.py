"""Mixing-site completeness — the primary steer.

Every step where entropy is combined must be accounted for: every inventory
source feeds a mixing site (MIX-SOURCE-ORPHAN), every combine hop in a chain
has a documented site (MIX-HOP-UNDOCUMENTED), and every site carries the full
bullet block with closed vocabularies (ordering/binding, degenerate input,
external entropy commitment+reveal, independence justification).

With `Op` on every chain hop, "is this hop a combine?" is a lookup, not a
guess.
"""

from __future__ import annotations

import re

from .mdtable import KvBlock, Table
from .records import Failure
from .taxonomy import (COMBINERS, EXT_ROLES, OPS, ORDERING_BINDINGS,
                       vocab_rest, vocab_token)
from .widths import Hop, parse_width

SITE_REF_RE = re.compile(r"^(.*?):(\d+)(?:\s*[-–]\s*\d+)?$")
BOOL_ONLY_RE = re.compile(
    r"returns?\s+(?:true|ok|success)|rc\s*==\s*0|ok\(\(\)\)|boolean|"
    r"return\s+code|status\s+(?:is\s+)?checked", re.I)
FILE_LINE_RE = re.compile(r"[A-Za-z0-9_./-]+:\d+")
ZERO_DETECT_RE = re.compile(
    r"zero|==\s*0|!=\s*0|is_zero|all_zero|constant|memcmp|memset|empty|"
    r"short|len\s*[<!=]|buffer\s+unmodified|stuck|repeat", re.I)
INJECTIVE_RE = re.compile(r"length[- ]?prefix|fixed[- ]width|domain[- ]?tag|"
                          r"injectiv|commit", re.I)
TAUTOLOGY = {"independent", "yes", "n/a", "na", "none", "independence",
             "independent sources", "true"}
UNUSED_RE = re.compile(r"^\s*UNUSED\b")


def _site_ref(ref: str) -> tuple[str, int]:
    s = ref.strip().strip("`")
    # A site heading may explain itself, exactly as closed-vocabulary cells do:
    #   ### Site main/random.c:71-136 (`get_random_internal` - core combiner)
    # SITE_REF_RE is anchored, so that fell through to line 0, which matches no
    # hop — and MIX-HOP-UNDOCUMENTED then reported "no mixing site documents it"
    # about a site documented twice over. One run spent five gate attempts and
    # ~110M prompt tokens re-adding sites that were already there.
    s = re.split(r"\s+[(\[]|\s+[—–]\s+", s, maxsplit=1)[0].strip()
    m = SITE_REF_RE.match(s)
    if not m:
        return s, 0
    return m.group(1).replace("\\", "/"), int(m.group(2))


def _sites_match(a: tuple[str, int], b: tuple[str, int]) -> bool:
    return a[0] == b[0] and abs(a[1] - b[1]) <= 3


def _words(s: str) -> int:
    return len(re.sub(r"`[^`]*`", " ", s).split())


#: Which key carries the justification for which. The names are not derivable:
#: ordering_justification justifies ordering_BINDING. A model that answers both
#: on one line -- "ordering_binding: n/a-commutative - XOR is commutative so
#: order cannot change the output" -- has satisfied the pair, and reading only
#: the token then reporting the justification absent raised two blocking errors
#: over 30 words of correct reasoning already in the cell.
JUSTIFIES = {"ordering_justification": "ordering_binding"}
MIN_INLINE_JUSTIFICATION_WORDS = 5


def _justified_inline(key: str, blk) -> bool:
    """True when `key` is absent but its partner carries the answer inline."""
    partner = JUSTIFIES.get(key)
    if not partner:
        return False
    return _words(vocab_rest(blk.kv.get(partner, ""))) >=         MIN_INLINE_JUSTIFICATION_WORDS


def _input_count(blk) -> int:
    """How many sources this site actually combines.

    The skeleton spells the key `input_ids`, but real blocks write
    `inputs` about as often -- seedsigner-stock used `inputs` for every
    site. Reading one spelling makes each such block look like it has
    ZERO inputs, which silently passed a genuine four-source site
    through the single-input exemption below.
    """
    cell = blk.kv.get("input_ids") or blk.kv.get("inputs") or ""
    return len(set(re.findall(r"\bS-\d+\b", cell)))


def check_mixing(inventory: Table | None, chains: dict[str, Table],
                 hops: list[Hop], overview: Table | None,
                 sites: list[KvBlock], degradation: Table | None,
                 read_lines, artifact: str,
                 chain_verdicts: dict[str, str] | None = None,
                 site_keys: list[str] | None = None
                 ) -> tuple[list[Failure], dict]:
    """read_lines(path, a, b) -> str|None — cited-lines text for DEG checks.
    chain_verdicts maps chain section heading -> claimed verdict layer letter.
    site_keys is the required key set parsed from the §11 skeleton."""
    failures: list[Failure] = []

    inv_rows = []
    if inventory is not None:
        for line_no, cells in inventory.rows:
            inv_rows.append({
                "line": line_no,
                "id": inventory.col(cells, "id"),
                "layer": inventory.col(cells, "layer"),
                "consumers": inventory.col(cells, "consumers")})

    site_blocks: dict[tuple[str, int], KvBlock] = {}
    for blk in sites:
        site_blocks[_site_ref(blk.site)] = blk
    overview_rows = []
    if overview is not None:
        for line_no, cells in overview.rows:
            overview_rows.append({
                "line": line_no,
                "site": _site_ref(overview.col(cells, "file_line")),
                "inputs": overview.col(cells, "input_ids"),
                "combiner": overview.col(cells, "combiner").strip("`").strip(),
                "width_in": overview.col(cells, "combined_width_in"),
                "width_out": overview.col(cells, "width_out")})

    combine_hops = [h for h in hops if h.op.lower().startswith("combine:")]

    # ---- Op vocabulary (with Op, combine-detection is a lookup)
    for h in hops:
        op = h.op.strip().strip("`").strip()
        if not op:
            continue
        if op in OPS:
            continue
        m = re.match(r"^combine:([A-Z-]+)$", op)
        if not m or m.group(1) not in COMBINERS:
            failures.append(Failure(
                "MIX-OP-VOCAB", "error", "mixing", artifact=artifact,
                artifact_line=h.line, section=h.chain, row=h.line,
                column="op", subject=op,
                message=f"unknown Op '{op}'",
                remedy="Op ∈ {read, combine:<COMBINER>, expand, transport, "
                       "consume}; COMBINER ∈ " + "/".join(sorted(COMBINERS)),
                spec_ref="§11"))

    # ---- every combine hop needs a mixing site within ±3 lines, same path
    for h in combine_hops:
        href = _site_ref(h.file_line)
        hit = any(_sites_match(href, s) for s in site_blocks) or \
              any(_sites_match(href, r["site"]) for r in overview_rows)
        if not hit:
            failures.append(Failure(
                "MIX-HOP-UNDOCUMENTED", "error", "mixing", artifact=artifact,
                artifact_line=h.line, section=h.chain, row=h.line,
                column="op", subject=h.file_line,
                message=f"chain hop {h.num} is '{h.op}' at {h.file_line} but "
                        "no mixing site documents it",
                remedy="add the site to '## Mixing & combiners' plus a "
                       "'### Site <file:line>' bullet block",
                spec_ref="§7, §11"))
    for sref, blk in site_blocks.items():
        if not any(_sites_match(sref, _site_ref(h.file_line))
                   for h in combine_hops):
            failures.append(Failure(
                "MIX-SITE-ORPHAN", "warn", "mixing", artifact=artifact,
                artifact_line=blk.line, subject=blk.site,
                message=f"mixing site {blk.site} has no matching combine hop "
                        "in any chain table",
                remedy="add the hop (Op = combine:<COMBINER>) or remove the "
                       "site",
                spec_ref="§7, §11"))

    # ---- every inventory source feeds a mixing site (or is declared UNUSED)
    if site_blocks or overview_rows or combine_hops:
        site_text = " ".join(
            [blk.kv.get("input_ids", "") for blk in site_blocks.values()]
            + [r["inputs"] for r in overview_rows])
        for row in inv_rows:
            sid = row["id"].strip()
            if not sid:
                continue
            if UNUSED_RE.match(row["consumers"] or ""):
                continue
            if not re.search(r"(?<![\w-])" + re.escape(sid) + r"(?![\w-])",
                             site_text):
                failures.append(Failure(
                    "MIX-SOURCE-ORPHAN", "error", "mixing", artifact=artifact,
                    artifact_line=row["line"], row=row["line"],
                    column="input_ids", subject=sid,
                    message=f"source {sid} never appears as an input to any "
                            "mixing site",
                    remedy="account for it at a combine site, or mark its "
                           "Consumers cell 'UNUSED — <reason>'",
                    spec_ref="§7"))

    # ---- REPLACE/SELECT are not mixing
    for sref, blk in site_blocks.items():
        # The combiner cell self-describes like every other closed-set
        # cell: "XOR - in-place block-wise XOR of SE output with the MCU
        # TRNG buffer". Compared exactly it matches nothing, which here
        # fails BOTH ways: the site above never matches REPLACE/SELECT
        # so a mislabelled hop is missed, and n/a-commutative is called
        # illegal on a combiner that is XOR.
        comb = vocab_token(blk.kv.get("combiner", ""), upper=True,
                           vocab=COMBINERS)
        if comb in ("REPLACE", "SELECT"):
            failures.append(Failure(
                "MIX-REPLACE-MISLABELLED", "error", "mixing", artifact=artifact,
                artifact_line=blk.line, subject=blk.site,
                message=f"{comb} is not mixing (§7 rule 1); it must not be a "
                        "mixing site",
                remedy="label the hop REPLACE/SELECT and apply the "
                       "weakest-link rule (§3 rule 5)",
                spec_ref="§7 rule 1"))
    for r in overview_rows:
        if r["combiner"].upper() in ("REPLACE", "SELECT"):
            failures.append(Failure(
                "MIX-REPLACE-MISLABELLED", "error", "mixing", artifact=artifact,
                artifact_line=r["line"], row=r["line"], column="combiner",
                subject=r["site"][0],
                message=f"{r['combiner']} is not mixing (§7 rule 1)",
                remedy="label the hop REPLACE/SELECT and apply the "
                       "weakest-link rule",
                spec_ref="§7 rule 1"))
    # weakest-link rule made mechanical: a REPLACE/SELECT hop inherits the
    # replacement's layer, so a chain whose verdict claims a *better* layer
    # than its REPLACE/SELECT hop is contradictory (§3 rule 5)
    for h in combine_hops:
        if not re.match(r"^combine:(REPLACE|SELECT)$", h.op.strip()):
            continue
        claimed = (chain_verdicts or {}).get(h.chain, "")
        hop_layer = h.layer.strip().upper()
        if claimed and hop_layer in ("M", "O", "A", "T") and claimed != hop_layer:
            failures.append(Failure(
                "MIX-REPLACE-LAYER", "error", "mixing", artifact=artifact,
                artifact_line=h.line, section=h.chain, row=h.line,
                column="op", subject=h.file_line,
                message=f"hop {h.num} is {h.op} at layer {hop_layer} but the "
                        f"chain verdict claims {claimed}-rooted — "
                        "REPLACE/SELECT inherits the replacement's layer",
                remedy="apply the weakest-link rule: the chain is "
                       f"{hop_layer}-rooted unless a real combiner mixes in "
                       "the better layer",
                spec_ref="§3 rule 5, §7 rule 1"))

    # ---- per-site bullet-block checks
    for sref, blk in site_blocks.items():
        if site_keys:
            missing_keys = [k for k in site_keys if k not in blk.kv]
            # A justification given inline on the key it justifies answers
            # both, so it must not also be reported missing -- otherwise one
            # presentational choice raises MIX-SITE-KEYS here AND the
            # justification check below. Paired explicitly: the partner of
            # ordering_justification is ordering_binding, not "ordering".
            missing_keys = [k for k in missing_keys
                            if not _justified_inline(k, blk)]
            if missing_keys:
                failures.append(Failure(
                    "MIX-SITE-KEYS", "error", "mixing", artifact=artifact,
                    artifact_line=blk.line, subject=blk.site,
                    message=f"site block is missing required key(s): "
                            f"{', '.join(missing_keys)}",
                    remedy="copy the full key set from the §11 skeleton "
                           "('none found' is a valid value)",
                    spec_ref="§11"))
        # The combiner cell self-describes like every other closed-set
        # cell: "XOR - in-place block-wise XOR of SE output with the MCU
        # TRNG buffer". Compared exactly it matches nothing, which here
        # fails BOTH ways: the site above never matches REPLACE/SELECT
        # so a mislabelled hop is missed, and n/a-commutative is called
        # illegal on a combiner that is XOR.
        comb = vocab_token(blk.kv.get("combiner", ""), upper=True,
                           vocab=COMBINERS)
        ordering = vocab_token(
            blk.kv.get("ordering_binding", "").strip("`"),
            vocab=ORDERING_BINDINGS)
        # A justification written inline after the token answers the separate
        # key too - see vocab_rest(). Falling back to it keeps one
        # presentational choice from reading as a missing answer.
        just = (blk.kv.get("ordering_justification", "")
                or vocab_rest(blk.kv.get("ordering_binding", "")))
        if ordering and ordering not in ORDERING_BINDINGS:
            failures.append(Failure(
                "ORD-VOCAB", "error", "mixing", artifact=artifact,
                artifact_line=blk.kv_lines.get("ordering_binding", blk.line),
                subject=blk.site,
                message=f"ordering_binding '{ordering}' not in the closed set",
                remedy="ordering_binding ∈ " + ", ".join(
                    sorted(ORDERING_BINDINGS)),
                spec_ref="§7 rule 7"))
        if ordering == "n/a-commutative":
            if comb != "XOR" or _words(just) < 5:
                failures.append(Failure(
                    "ORD-COMMUTATIVE-MISUSE", "error", "mixing",
                    artifact=artifact,
                    artifact_line=blk.kv_lines.get("ordering_binding",
                                                   blk.line),
                    subject=blk.site,
                    message="n/a-commutative is legal only for XOR and must "
                            "be justified (≥5 words)",
                    remedy="state the real ordering binding, or justify "
                           "commutativity",
                    spec_ref="§7 rule 7"))
        # A single-input HASH has no concatenation, so there is nothing
        # for an injectivity argument to be about. The check sat dead on
        # decorated combiner cells until `comb` began resolving through
        # vocab_token; switched on, it demanded the argument at two
        # SeedSigner sites that hash one dice-roll string and had
        # correctly said "single source, no concatenation of inputs".
        if comb == "HASH" and _input_count(blk) >= 2:
            if ordering in ("none", "n/a-commutative", "") or (
                    ordering != "commitment" and not (
                    INJECTIVE_RE.search(ordering) or INJECTIVE_RE.search(just))):
                failures.append(Failure(
                    "INJ-HASH-UNSTATED", "error", "mixing", artifact=artifact,
                    artifact_line=blk.kv_lines.get("ordering_binding",
                                                   blk.line),
                    subject=blk.site,
                    message="HASH combiner never states why the concatenation "
                            "is injective (length-prefixed / fixed-width-first "
                            "/ domain-tagged)",
                    remedy="state the injectivity argument — that reasoning "
                           "is the finding",
                    spec_ref="§7 rule 7"))

        deg = blk.kv.get("degenerate_input_check", "")
        if deg:
            low = deg.lower()
            has_ref = bool(FILE_LINE_RE.search(deg))
            none_found = low.startswith("none found")
            if not none_found and not has_ref and BOOL_ONLY_RE.search(deg):
                failures.append(Failure(
                    "DEG-BOOLEAN-ONLY", "error", "mixing", artifact=artifact,
                    artifact_line=blk.kv_lines.get("degenerate_input_check",
                                                   blk.line),
                    subject=blk.site,
                    message="degenerate-input check describes only a boolean "
                            "success return — a boolean success return is not "
                            "sufficient (an SE returning OK with a zeroed "
                            "buffer turns XOR into a no-op)",
                    remedy="find the all-zero / short-read / unmodified-"
                           "buffer check and cite file:line, or state "
                           "'none found'",
                    spec_ref="§7 rule 9"))
            elif not none_found and has_ref:
                m = FILE_LINE_RE.search(deg)
                path, ln0 = m.group(0).rsplit(":", 1)
                cited = read_lines(path, int(ln0), int(ln0)) if read_lines else None
                if cited is not None and not ZERO_DETECT_RE.search(cited):
                    failures.append(Failure(
                        "DEG-CHECK-WEAK", "warn", "mixing", artifact=artifact,
                        artifact_line=blk.kv_lines.get(
                            "degenerate_input_check", blk.line),
                        subject=blk.site,
                        message=f"degenerate-input check cites {m.group(0)} "
                                "but that line contains no zero/constant-"
                                "detecting construct",
                        remedy="cite the line that actually detects the "
                               "degenerate input",
                        spec_ref="§7 rule 9"))

        # vocab_token, not a raw comparison — the one closed-vocabulary field in
        # this file that still compared literally. The model wrote
        # `none — all inputs are device-local or user-supplied at setup time`,
        # which is the right answer plus a useful reason; the literal match
        # rejected it, EXT-COMMIT-MISSING then fired three more times because the
        # role had not parsed as 'none', and the six errors survived four repair
        # attempts in a phase that cost 20.8M prompt tokens. vocab_token exists
        # for exactly this and was already imported at the top of this file.
        raw_role = blk.kv.get("external_entropy_role", "")
        # vocab_token extracts the leading token but does not judge it — the
        # membership test stays here, matching how ordering_binding is handled
        # 78 lines above.
        role = vocab_token(raw_role, vocab=EXT_ROLES)
        if role and role not in EXT_ROLES:
            failures.append(Failure(
                "EXT-VOCAB", "error", "mixing", artifact=artifact,
                artifact_line=blk.kv_lines.get("external_entropy_role",
                                               blk.line),
                subject=blk.site,
                message=f"external_entropy_role '{raw_role.strip()[:60]}' does "
                        f"not begin with a value from the closed set",
                # Name the convention, not just the vocabulary. Listing the
                # vocabulary is what left the model rewriting its explanation
                # four times over, since the explanation was never the problem.
                remedy="start the value with one of: adversarial, "
                       "user-verification, both, none. Anything after it is "
                       "kept — the leading token is what is read.",
                spec_ref="§5, §7 rule 8"))
        if role and role != "none":
            commit = blk.kv.get("commitment", "").strip()
            reveal = blk.kv.get("reveal", "").strip()
            c_ref = bool(FILE_LINE_RE.search(commit))
            r_ref = bool(FILE_LINE_RE.search(reveal))
            c_none = commit.lower() in ("none found", "n/a", "")
            r_none = reveal.lower() in ("none found", "n/a", "")
            if c_none and r_none:
                failures.append(Failure(
                    "EXT-COMMIT-MISSING", "error", "mixing", artifact=artifact,
                    artifact_line=blk.kv_lines.get("commitment", blk.line),
                    subject=blk.site,
                    message=f"external entropy role is '{role}' but no "
                            "commitment or reveal is cited — open the "
                            "protocol state machine, not just the mixing call",
                    remedy="cite file:line for the commitment and the "
                           "reveal, or 'none found' with the protocol "
                           "evidence",
                    spec_ref="§7 rule 8"))
            elif c_ref != r_ref and not (c_ref and r_ref):
                failures.append(Failure(
                    "EXT-COMMIT-NO-BINDING", "error", "mixing",
                    artifact=artifact,
                    artifact_line=blk.kv_lines.get("commitment", blk.line),
                    subject=blk.site,
                    message="commitment and reveal must BOTH be cited — one "
                            "without the other binds nothing",
                    remedy="cite both file:line values",
                    spec_ref="§7 rule 8"))

        indep = blk.kv.get("independence", "")
        norm_indep = re.sub(r"[`*_]", "", indep).strip().lower()
        # A single-input site has nothing to be independent OF. Demanding a
        # justification there is a spec gap, not a finding — it fired three
        # times on one real run against sites the model had correctly labelled
        # "n/a (single input)".
        single_input = _input_count(blk) < 2
        if indep and not single_input and (norm_indep in TAUTOLOGY
                                           or _words(indep) < 8):
            failures.append(Failure(
                "MIX-INDEP-EMPTY", "error", "mixing", artifact=artifact,
                artifact_line=blk.kv_lines.get("independence", blk.line),
                subject=blk.site,
                message="independence claim is a tautology or under 8 words — "
                        "independence must be justified, not asserted",
                remedy="state why the sources are independent (separate "
                       "dies/clocks/supplies, no shared PLL, …)",
                spec_ref="§7 rule 5"))

        # site widths as arithmetic (§3 rule 7)
        wi = parse_width(blk.kv.get("combined_width_in", ""))
        wo = parse_width(blk.kv.get("width_out", ""))
        if wi.kind == "bits" and wo.kind == "bits":
            parts = [parse_width(p) for p in
                     blk.kv.get("combined_width_in", "").split("+")]
            max_in = max((p.bits for p in parts if p.kind == "bits"),
                         default=0)
            if wo.bits > wi.bits:
                failures.append(Failure(
                    "MIX-WIDTH-INFLATION", "error", "mixing", artifact=artifact,
                    artifact_line=blk.kv_lines.get("width_out", blk.line),
                    subject=blk.site,
                    message=f"width_out {wo.bits} exceeds combined input "
                            f"{wi.bits} — expansion never creates entropy",
                    remedy="report input min-entropy, never output width",
                    spec_ref="§3 rule 7"))
            elif wo.bits < max_in:
                failures.append(Failure(
                    "MIX-WIDTH-NARROWING", "warn", "mixing", artifact=artifact,
                    artifact_line=blk.kv_lines.get("width_out", blk.line),
                    subject=blk.site,
                    message=f"site narrows {max_in} -> {wo.bits} bits",
                    remedy="confirm the narrowing is intended and carried "
                           "into the chain width",
                    spec_ref="§3 rule 7"))

    # ---- degradation matrix: two rows per source
    if degradation is not None and inv_rows:
        deg_rows = []
        for line_no, cells in degradation.rows:
            deg_rows.append((line_no,
                             degradation.col(cells, "source_id").strip(),
                             degradation.col(cells, "failure_mode").lower()))
        for row in inv_rows:
            sid = row["id"].strip()
            if not sid or UNUSED_RE.match(row["consumers"] or ""):
                continue
            modes = [fm for _, s, fm in deg_rows if s == sid]
            # The match is exact, so `S-01 (CPU serial)` reads as no row at all
            # — and the resulting "no 'returns error' row for S-01" is true but
            # deeply misleading, because the row is right there. One run spent a
            # whole phase rewriting the failure-mode column, which was already
            # correct, then gave up: the degradation matrix went unwritten and
            # the next phase inherited 18 errors and burned 27M tokens on them.
            # Name the offending cell instead of reporting an absence.
            if not modes:
                decorated = [(ln, s) for ln, s, _ in deg_rows
                             if s != sid and sid in s]
                if decorated:
                    ln, bad = decorated[0]
                    failures.append(Failure(
                        "DEG-SOURCE-DECORATED", "error", "mixing",
                        artifact=artifact, artifact_line=ln,
                        section="Degradation matrix", row=row["line"],
                        column="source_id", subject=sid,
                        message=f"the degradation rows for {sid} carry "
                                f"'{bad}' in the Source ID column, so they "
                                f"match no source",
                        remedy=f"the Source ID cell must be exactly '{sid}' — "
                               f"move '{bad[len(sid):].strip()}' into the "
                               f"description or drop it",
                        spec_ref="§7 rule 4, §11"))
                    continue
            for needed, label in (
                    (r"returns?\s+error", "returns error"),
                    (r"returns?\s+success\s+with\s+(constant|zero)",
                     "returns success with constant/zero output")):
                if not any(re.search(needed, fm) for fm in modes):
                    failures.append(Failure(
                        "DEG-ROW-MISSING", "error", "mixing", artifact=artifact,
                        section="Degradation matrix", row=row["line"],
                        column="failure_mode", subject=sid,
                        message=f"degradation matrix has no '{label}' row "
                                f"for {sid}",
                        remedy="two rows per source: one for 'returns "
                               "error', one for 'returns success with "
                               "constant/zero output'",
                        spec_ref="§7 rule 4, §11"))
    elif inv_rows:
        failures.append(Failure(
            "DEG-ROW-MISSING", "error", "mixing", artifact=artifact,
            section="Degradation matrix",
            message="no degradation matrix found — every source needs its "
                    "two failure rows",
            remedy="add the '## Degradation matrix' table",
            spec_ref="§7 rule 4, §11"))

    derived = {"sources": len(inv_rows), "mixing_sites": len(site_blocks)}
    return failures, derived
