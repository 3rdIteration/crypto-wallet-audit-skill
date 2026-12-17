"""Document-level checks + the public validate_entropy / validate_report.

Checks here: required sections, verdict schema, table shape and column sets,
FM closure and catalogue matching, layer coherence, severity gating, the
provenance header — then delegation to citations / widths / mixing / compare.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from . import citations, compare, mixing, mdfence, mdtable, taxonomy, widths
from .mdtable import Table
from .provenance import scan_placeholders
from .records import Failure, Provenance, Result, build_run_meta

HEADER_RE = re.compile(r"^-\s*Commit:\s*(\S+)")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
FM_TABLE_HEAD = "Failure modes observed"
SE_VOCAB_RE = re.compile(r"atcab|atecc|optiga|stsafe|jcop|secure\s+element|"
                         r"smart\s?card", re.I)
SEV_PENDING_RE = re.compile(r"severity-pending:\s*(E-\d+)", re.I)
VERDICT_LAYER_RE = re.compile(r"\*\*Verdict:\*\*\s*([MOAT])\b")


def _norm_heading(s: str) -> str:
    return taxonomy.squash(s)


def _heading_matches(notes_heading: str, required: str) -> bool:
    return _norm_heading(notes_heading).startswith(_norm_heading(required)[:12])


def _sections_of(doc: mdfence.FencedDoc) -> list[tuple[int, str]]:
    out = []
    for ln, line in doc.text_lines():
        h = re.match(r"^##\s+(.*)$", line)
        if h:
            out.append((ln, h.group(1).strip()))
    return out


def _bind_tables(tables: list[Table], skel: taxonomy.Skeleton
                 ) -> tuple[dict[str, Table], dict[str, list[str]]]:
    """Bind notes tables to skeleton column sets by section heading.
    Returns (bound, expected): bound maps notes section -> Table; expected
    maps notes section -> required normalised columns."""
    bound: dict[str, Table] = {}
    expected: dict[str, list[str]] = {}
    skel_items = list(skel.tables.items())
    for t in tables:
        for sk_section, cols in skel_items:
            if _heading_matches(t.section, sk_section):
                bound[t.section] = t
                expected[t.section] = cols
                break
        else:
            if _norm_heading(t.section).startswith("chain"):
                bound[t.section] = t
                expected[t.section] = skel.chain_columns
    return bound, expected


def _find_table(bound: dict[str, Table], prefix: str) -> Table | None:
    p = _norm_heading(prefix)
    for section, t in bound.items():
        if _norm_heading(section).startswith(p):
            return t
    return None


def _section_text(doc: mdfence.FencedDoc, heading_prefix: str) -> str:
    """Text-region lines under the first matching ## heading, to the next ##."""
    out, on = [], False
    p = _norm_heading(heading_prefix)
    for ln, line in doc.text_lines():
        h = re.match(r"^##\s+(.*)$", line)
        if h:
            on = _norm_heading(h.group(1)).startswith(p)
            continue
        if on:
            out.append(line)
    return "\n".join(out)


def _load_json_block(doc: mdfence.FencedDoc, section_prefix: str):
    return compare.json_block_under(doc, section_prefix)


# ---------------------------------------------------------------- main entry

def validate_entropy(notes, repo, skill_root, prov: Provenance, cfg=None,
                     artifact: str = "entropy.md", run_meta: dict | None = None
                     ) -> Result:
    """Validate an entropy.md against the spec and the pinned tree.

    notes: file text (str) or Path. prov is INJECTED (never resolved here).
    """
    cfg = cfg or {}
    if isinstance(notes, Path):
        text = notes.read_text(encoding="utf-8", errors="replace")
    else:
        text = notes
    spec_text = taxonomy.spec_path(skill_root).read_text(encoding="utf-8")
    tsha = taxonomy.spec_sha256(skill_root)
    res = Result(taxonomy_sha256=tsha)
    res.run = run_meta or build_run_meta(
        target=Path(repo).name, repo_path=str(repo), prov=prov,
        module=str(cfg.get("module", "")), model=str(cfg.get("model", "")),
        phase=str(cfg.get("phase", "")), attempt=int(cfg.get("attempt", 0)),
        taxonomy_sha256=tsha)

    try:
        catalogue = taxonomy.parse_catalogue(spec_text)
    except taxonomy.TaxonomyError as e:
        res.add(Failure("SPEC-CATALOGUE", "error", "structure",
                        artifact=artifact,
                        message="the spec's own §9 catalogue is malformed: "
                                + "; ".join(e.errors),
                        remedy="fix reference/ENTROPY_TAXONOMY.md"))
        return res
    try:
        skel = taxonomy.parse_skeleton(spec_text)
    except taxonomy.TaxonomyError as e:
        res.add(Failure("SPEC-SKELETON", "error", "structure",
                        artifact=artifact,
                        message="the spec's §11 skeleton does not parse: "
                                + "; ".join(e.errors),
                        remedy="fix reference/ENTROPY_TAXONOMY.md"))
        return res

    doc = mdfence.split_fences(text)
    artifact_name = artifact

    # ---- fences + tables parse
    for r in doc.unclosed:
        res.add(Failure("FENCE-UNCLOSED", "error", "parse",
                        artifact=artifact_name, artifact_line=r.start,
                        subject=r.info[:40],
                        message=f"fence opened at line {r.start} is never "
                                "closed",
                        remedy="close the fence", spec_ref="§11 Tables"))
    tables, issues = mdtable.parse_tables(doc)
    for i in issues:
        sev = "error" if i.id in ("TBL-NODELIM", "TBL-MULTI") else "warn"
        res.add(Failure(i.id, sev, "parse", artifact=artifact_name,
                        artifact_line=i.line, section=i.section,
                        message=i.message,
                        remedy="rewrite the table; it needs a |---| delimiter "
                               "row and one table per section",
                        spec_ref="§11 Tables"))
    site_blocks = mdtable.parse_kv_blocks(doc)

    # ---- required sections
    notes_sections = _sections_of(doc)
    required = [s for s in skel.sections
                if not s.lower().startswith("chain: <")]
    for req in required:
        if not any(_heading_matches(h, req) for _, h in notes_sections):
            res.add(Failure("SEC-MISSING", "error", "structure",
                            artifact=artifact_name, section=req,
                            subject=req,
                            message=f"required section missing: '## {req}'",
                            remedy="add the section (N/A + reason is a valid "
                                   "body; silence is not)",
                            spec_ref="§11"))

    # ---- provenance header: - Commit: <sha> must match the pinned commit
    header_line = None
    for ln, line in doc.text_lines():
        m = HEADER_RE.match(line.strip())
        if m:
            header_line = (ln, m.group(1))
            break
        if ln > 12:
            break
    if header_line is None:
        res.add(Failure("PROV-HEADER-MISSING", "error", "provenance",
                        artifact=artifact_name,
                        message="no '- Commit: <sha> Date: … Origin: …' "
                                "header line at the top of the file",
                        remedy="copy the provenance line supplied by the "
                               "harness verbatim",
                        spec_ref="§11 Provenance"))
    elif not SHA_RE.match(header_line[1]):
        res.add(Failure("PROV-PLACEHOLDER", "error", "provenance",
                        artifact=artifact_name, artifact_line=header_line[0],
                        subject=header_line[1][:40],
                        message="header Commit is not a 40-char sha",
                        remedy="use the commit supplied by the harness",
                        spec_ref="§11 Provenance"))
    elif prov.sha and header_line[1] != prov.sha:
        res.add(Failure("PROV-COMMIT-MISMATCH", "error", "provenance",
                        artifact=artifact_name, artifact_line=header_line[0],
                        subject=header_line[1][:12],
                        message=f"header commit {header_line[1][:12]} != "
                                f"pinned commit {prov.sha[:12]}",
                        remedy="use the commit supplied by the harness",
                        spec_ref="§11 Provenance"))

    # ---- placeholder scan (D2), outside fenced blocks
    for f in scan_placeholders(doc, artifact_name):
        res.add(f)

    # ---- verdict block
    verdict, vline = _load_json_block(doc, "Verdict block")
    if verdict is None:
        res.add(Failure("VERDICT-PARSE", "error", "structure",
                        artifact=artifact_name,
                        section="Verdict block",
                        message="no parseable ```json verdict block found",
                        remedy="emit the verdict JSON per §11",
                        spec_ref="§11"))
        verdict = None
    elif isinstance(verdict, dict) and "__parse_error__" in verdict:
        res.add(Failure("VERDICT-PARSE", "error", "structure",
                        artifact=artifact_name, artifact_line=vline,
                        section="Verdict block",
                        message="verdict JSON does not parse: "
                                + verdict["__parse_error__"][:120],
                        remedy="emit valid JSON per §11", spec_ref="§11"))
        verdict = None
    elif isinstance(verdict, dict):
        for k in skel.verdict_keys:
            if k not in verdict:
                res.add(Failure("VERDICT-SCHEMA", "warn", "structure",
                                artifact=artifact_name, artifact_line=vline,
                                section="Verdict block", column=k,
                                subject=k,
                                message=f"verdict block is missing key "
                                        f"'{k}'",
                                remedy="follow the §11 verdict schema",
                                spec_ref="§11"))
        vc = verdict.get("commit", "")
        if vc and prov.sha and vc != prov.sha:
            res.add(Failure("PROV-COMMIT-MISMATCH", "error", "provenance",
                            artifact=artifact_name, artifact_line=vline,
                            section="Verdict block", subject=str(vc)[:12],
                            message=f"verdict commit {str(vc)[:12]} != "
                                    f"pinned commit {prov.sha[:12]}",
                            remedy="use the commit supplied by the harness",
                            spec_ref="§11 Provenance"))

    # ---- table binding, shape, columns
    bound, expected = _bind_tables(tables, skel)
    for section, t in bound.items():
        cols = expected[section]
        missing = [c for c in cols if c not in t.columns]
        extra = [c for c in t.columns if c not in cols]
        if missing:
            res.add(Failure("TBL-COLS-MISSING", "error", "columns",
                            artifact=artifact_name, artifact_line=t.start,
                            section=section, table=section,
                            subject=", ".join(missing),
                            message=f"table under '{section}' is missing "
                                    f"column(s): {', '.join(missing)}",
                            remedy="copy the column set from §11 exactly",
                            spec_ref="§11"))
        if extra:
            res.add(Failure("TBL-COLS-EXTRA", "warn", "columns",
                            artifact=artifact_name, artifact_line=t.start,
                            section=section, table=section,
                            subject=", ".join(extra),
                            message=f"table under '{section}' has unexpected "
                                    f"column(s): {', '.join(extra)}",
                            remedy="copy the column set from §11 exactly",
                            spec_ref="§11"))
    for t in tables:
        for line_no, cells in t.rows:
            if len(cells) != len(t.header):
                res.add(Failure(
                    "TBL-SHAPE", "error", "shape", artifact=artifact_name,
                    artifact_line=line_no, section=t.section, table=t.section,
                    row=line_no,
                    subject=" | ".join(cells)[:60],
                    message=f"row has {len(cells)} cells, header has "
                            f"{len(t.header)}: "
                            f"{' | '.join(cells)[:80]}",
                    remedy="fix the row arity (escape literal pipes as \\| "
                           "or wrap them in backticks)",
                    spec_ref="§11 Tables"))

    chain_tables = {s: t for s, t in bound.items()
                    if _norm_heading(s).startswith("chain")}
    inventory = _find_table(bound, "Entropy source inventory")
    overview = _find_table(bound, "Mixing & combiners")
    degradation = _find_table(bound, "Degradation matrix")
    fm_table = _find_table(bound, FM_TABLE_HEAD)

    # ---- required-citation columns
    for f in citations.check_required_citations(bound):
        f.artifact = artifact_name
        res.add(f)

    # ---- FM closure + catalogue matching (D5)
    fm_body: list[str] = []
    if fm_table is not None:
        seen_gap_shapes: dict[str, int] = {}
        for line_no, cells in fm_table.rows:
            fid = fm_table.col(cells, "fm_id").strip().strip("`")
            layer = fm_table.col(cells, "layer").strip().strip("`")
            cat = fm_table.col(cells, "catalogue_definition").strip()
            sev = fm_table.col(cells, "severity_floor").strip()
            if not fid:
                continue
            fm_body.append(fid)
            entry = catalogue.get(fid)
            if entry is None:
                res.add(Failure(
                    "FM-CLOSURE-UNKNOWN", "error", "catalogue",
                    artifact=artifact_name, artifact_line=line_no,
                    section=fm_table.section, row=line_no, column="fm_id",
                    subject=fid,
                    message=f"{fid} is not in the §9 catalogue",
                    remedy="use a catalogue id, or FM-GAP with the literal "
                           "opening text",
                    spec_ref="§9"))
            else:
                if fid != "FM-GAP":
                    parts = fid.split("-")
                    letter = parts[1][0] if len(parts) > 1 and parts[1] else ""
                    if not letter:
                        # A catalogue row shaped oddly (no layer letter after
                        # the dash) must not abort the whole validation with an
                        # IndexError; report it and move on.
                        res.add(Failure(
                            "FM-CLOSURE-UNKNOWN", "error", "catalogue",
                            artifact=artifact_name, artifact_line=line_no,
                            section=fm_table.section, row=line_no,
                            column="fm_id", subject=fid,
                            message=f"{fid} is malformed (no layer letter); "
                                    f"cannot check its layer",
                            remedy="use a well-formed catalogue id "
                                   "(FM-<letter><n>) or FM-GAP",
                            spec_ref="§9"))
                    elif layer and layer != letter:
                        res.add(Failure(
                            "FM-CLOSURE-LAYER", "error", "catalogue",
                            artifact=artifact_name, artifact_line=line_no,
                            section=fm_table.section, row=line_no,
                            column="layer", subject=fid,
                            message=f"row lists layer {layer} but {fid} is a "
                                    f"layer-{letter} failure mode",
                            remedy="fix the layer column",
                            spec_ref="§9"))
                    if cat:
                        norm = taxonomy.norm_fm(cat)
                        if norm != entry.norm:
                            swap = next((e for e in catalogue.values()
                                         if e.id != fid and e.norm == norm),
                                        None)
                            if swap is not None:
                                res.add(Failure(
                                    "FM-CAT-SWAP", "error", "catalogue",
                                    artifact=artifact_name,
                                    artifact_line=line_no,
                                    section=fm_table.section, row=line_no,
                                    column="catalogue_definition",
                                    subject=fid,
                                    message=f"the pasted definition is "
                                            f"{swap.id}'s, not {fid}'s",
                                    remedy=f"copy {fid}'s definition "
                                           "verbatim from §9",
                                    spec_ref="§9"))
                            else:
                                res.add(Failure(
                                    "FM-CAT-MISMATCH", "error", "catalogue",
                                    artifact=artifact_name,
                                    artifact_line=line_no,
                                    section=fm_table.section, row=line_no,
                                    column="catalogue_definition",
                                    subject=fid,
                                    message=f"catalogue definition for {fid} "
                                            "is not verbatim: "
                                    + taxonomy.token_diff(entry.norm, norm),
                                    remedy="copy the definition verbatim "
                                           "from §9",
                                    spec_ref="§9"))
                else:
                    low = cat.lower()
                    if not low.startswith("no catalogue entry fits this "
                                          "shape"):
                        res.add(Failure(
                            "FM-GAP-FORMAT", "error", "catalogue",
                            artifact=artifact_name, artifact_line=line_no,
                            section=fm_table.section, row=line_no,
                            column="catalogue_definition", subject=fid,
                            message="FM-GAP rows must open with the literal "
                                    "'no catalogue entry fits this shape'",
                            remedy="use the literal opening plus a one-line "
                                   "shape description",
                            spec_ref="§9"))
                    else:
                        desc = low[len("no catalogue entry fits this "
                                       "shape"):].strip(" :—-.")
                        if len(desc.split()) < 6:
                            res.add(Failure(
                                "FM-GAP-FORMAT", "error", "catalogue",
                                artifact=artifact_name,
                                artifact_line=line_no,
                                section=fm_table.section, row=line_no,
                                column="catalogue_definition", subject=fid,
                                message="FM-GAP shape description needs at "
                                        "least 6 words",
                                remedy="describe the shape",
                                spec_ref="§9"))
                        elif desc in seen_gap_shapes:
                            res.add(Failure(
                                "FM-GAP-DUP", "warn", "catalogue",
                                artifact=artifact_name,
                                artifact_line=line_no,
                                section=fm_table.section, row=line_no,
                                column="catalogue_definition", subject=fid,
                                message="duplicate FM-GAP shape description "
                                        f"(first used at line "
                                        f"{seen_gap_shapes[desc]}) — FM-GAP "
                                        "must not become a dumping ground",
                                remedy="differentiate the shape or reuse the "
                                       "earlier row",
                                spec_ref="§9"))
                        else:
                            seen_gap_shapes[desc] = line_no
            # severity gating: severity-pending caps at Info
            m = SEV_PENDING_RE.search(sev)
            if m and not re.match(r"(?i)^\*{0,2}info\b", sev.strip()):
                res.add(Failure(
                    "SEV-PENDING-CAP", "error", "coherence",
                    artifact=artifact_name, artifact_line=line_no,
                    section=fm_table.section, row=line_no,
                    column="severity_floor", subject=fid,
                    message=f"severity depends on open lead {m.group(1)} but "
                            f"is not capped at Info: '{sev[:50]}'",
                    remedy="cap at Info and keep 'severity-pending: E-nn'",
                    spec_ref="§11 Severity gating"))

    # FM ids referenced anywhere else must exist in the catalogue
    fm_json: list[str] = []
    if isinstance(verdict, dict):
        fm_json = [str(x) for x in verdict.get("failure_modes", []) or []]
    ref_ids = set(fm_json)
    for ln, line in doc.text_lines():
        if fm_table is not None and any(
                ln == rln for rln, _ in fm_table.rows):
            continue
        for m in taxonomy.FM_ID_RE.finditer(line):
            ref_ids.add(m.group(0))
    for fid in sorted(ref_ids):
        if fid not in catalogue:
            res.add(Failure("FM-CLOSURE-UNKNOWN", "error", "catalogue",
                            artifact=artifact_name,
                            subject=fid,
                            message=f"{fid} is referenced but is not in the "
                                    "§9 catalogue",
                            remedy="use a catalogue id, or FM-GAP",
                            spec_ref="§9"))

    # ---- layer coherence: a secure element is layer M, always
    layers_asserted: list[str] = []
    if inventory is not None:
        for line_no, cells in inventory.rows:
            layer = inventory.col(cells, "layer").strip().strip("`").upper()
            sym = (inventory.col(cells, "source_symbol") + " " +
                   inventory.col(cells, "consumers"))
            if layer:
                layers_asserted.append(layer)
            if SE_VOCAB_RE.search(sym) and layer != "M":
                res.add(Failure(
                    "COH-SE-LAYER", "error", "coherence",
                    artifact=artifact_name, artifact_line=line_no,
                    section=inventory.section, row=line_no, column="layer",
                    subject=inventory.col(cells, "source_symbol")[:40],
                    message=f"a secure element is layer M, always — row "
                            f"claims {layer or '?'}",
                    remedy="reclassify as M (it is never T: no human "
                           "mediates it)",
                    spec_ref="§2"))

    # ---- chain verdict layers (for MIX-REPLACE-LAYER)
    chain_verdicts = {}
    for section in chain_tables:
        m = VERDICT_LAYER_RE.search(_section_text(doc, section))
        if m:
            chain_verdicts[section] = m.group(1)

    # ---- citations (D1)
    index = citations.RepoIndex(repo,
                                skip_dirs=(str(cfg.get("notes_dirname",
                                                      "audit-notes")),),
                                vendor=cfg.get("vendor_src"))
    cits = citations.extract_citations(doc)
    if isinstance(verdict, dict):
        sc = verdict.get("seed_chain") or {}
        for key in ("narrowest_hop", "weakest_hop"):
            v = sc.get(key, "")
            m = citations.PATH_RE.search(str(v))
            if m:
                cits.append(citations.Citation(
                    citations.norm_rel(m.group(1)), int(m.group(2)),
                    int(m.group(3) or m.group(2)), vline,
                    source="verdict", context=str(v)))
    cit_failures, checked = citations.verify_citations(
        cits, index, prov, artifact_name,
        citation_max=int(cfg.get("citation_max", 400)))
    for f in cit_failures:
        res.add(f)
    cit_failed = sum(1 for f in cit_failures
                     if f.cls == "citation" and f.severity == "error")

    # ---- widths (D7, D8)
    wid_failures, hops, narrowest = widths.check_widths(
        doc, chain_tables, verdict, artifact_name,
        seed_required_bits=int(cfg.get("seed_required_bits",
                                       taxonomy.SEED_REQUIRED_BITS)))
    for f in wid_failures:
        res.add(f)
    for f in widths.check_accounting(doc, bound, artifact_name):
        res.add(f)

    # ---- mixing (primary steer)
    def read_lines(path, a, b):
        rel, status = index.resolve(path)
        if rel is None:
            return None
        lines = index.lines(rel)
        if lines is None or a < 1 or a > len(lines):
            return None
        return "\n".join(lines[a - 1:min(b, len(lines))])

    mix_failures, mix_derived = mixing.check_mixing(
        inventory, chain_tables, hops, overview, site_blocks, degradation,
        read_lines, artifact_name, chain_verdicts=chain_verdicts,
        site_keys=skel.site_keys)
    for f in mix_failures:
        res.add(f)

    # ---- comparison row
    cmp_row, cmp_failures = compare.extract_and_check(doc, narrowest,
                                                      artifact_name)
    for f in cmp_failures:
        res.add(f)

    # ---- derived
    layers_present = []
    if isinstance(verdict, dict):
        layers_present = [str(x) for x in verdict.get("layers_present", [])
                          or []]
    res.derived = {
        "narrowest_hop": narrowest,
        "seed_required_bits": int(cfg.get("seed_required_bits",
                                          taxonomy.SEED_REQUIRED_BITS)),
        "layers_present": layers_present,
        "layers_asserted": sorted(set(layers_asserted)),
        "fm_body": fm_body,
        "fm_json": fm_json,
        "sources": mix_derived.get("sources", 0),
        "mixing_sites": mix_derived.get("mixing_sites", 0),
        "citations_checked": checked,
        "citations_failed": cit_failed,
    }
    if cmp_row is not None:
        res.derived["comparison_row"] = cmp_row
    res.attach_anchors(text)
    return res


# ------------------------------------------------------------- report subset

def validate_report(report, repo, skill_root, prov: Provenance, cfg=None,
                    artifact: str = "report.md",
                    run_meta: dict | None = None) -> Result:
    """The report subset: placeholders, citations, table shape, FM closure.
    Non-fatal by default in the runner (advisory), but the same machinery."""
    cfg = cfg or {}
    if isinstance(report, Path):
        text = report.read_text(encoding="utf-8", errors="replace")
    else:
        text = report
    spec_text = taxonomy.spec_path(skill_root).read_text(encoding="utf-8")
    tsha = taxonomy.spec_sha256(skill_root)
    res = Result(taxonomy_sha256=tsha)
    res.run = run_meta or build_run_meta(
        target=Path(repo).name, repo_path=str(repo), prov=prov,
        module=str(cfg.get("module", "")), model=str(cfg.get("model", "")),
        phase=str(cfg.get("phase", "")), attempt=int(cfg.get("attempt", 0)),
        taxonomy_sha256=tsha)
    try:
        catalogue = taxonomy.parse_catalogue(spec_text)
    except taxonomy.TaxonomyError as e:
        res.add(Failure("SPEC-CATALOGUE", "error", "structure",
                        artifact=artifact,
                        message="spec catalogue malformed: "
                                + "; ".join(e.errors)))
        return res

    doc = mdfence.split_fences(text)
    for r in doc.unclosed:
        res.add(Failure("FENCE-UNCLOSED", "error", "parse", artifact=artifact,
                        artifact_line=r.start,
                        message=f"fence opened at line {r.start} is never "
                                "closed",
                        remedy="close the fence", spec_ref="§11 Tables"))
    tables, issues = mdtable.parse_tables(doc)
    for i in issues:
        sev = "error" if i.id in ("TBL-NODELIM", "TBL-MULTI") else "warn"
        res.add(Failure(i.id, sev, "parse", artifact=artifact,
                        artifact_line=i.line, section=i.section,
                        message=i.message, spec_ref="§11 Tables"))
    for t in tables:
        for line_no, cells in t.rows:
            if len(cells) != len(t.header):
                res.add(Failure(
                    "TBL-SHAPE", "error", "shape", artifact=artifact,
                    artifact_line=line_no, section=t.section, row=line_no,
                    subject=" | ".join(cells)[:60],
                    message=f"row has {len(cells)} cells, header has "
                            f"{len(t.header)}",
                    remedy="fix the row arity", spec_ref="§11 Tables"))
    for f in scan_placeholders(doc, artifact):
        res.add(f)

    for ln, line in doc.text_lines():
        for m in taxonomy.FM_ID_RE.finditer(line):
            if m.group(0) not in catalogue:
                res.add(Failure("FM-CLOSURE-UNKNOWN", "error", "catalogue",
                                artifact=artifact, artifact_line=ln,
                                subject=m.group(0),
                                message=f"{m.group(0)} is not in the §9 "
                                        "catalogue",
                                remedy="use a catalogue id, or FM-GAP",
                                spec_ref="§9"))

    index = citations.RepoIndex(repo,
                                skip_dirs=(str(cfg.get("notes_dirname",
                                                      "audit-notes")),),
                                vendor=cfg.get("vendor_src"))
    cits = citations.extract_citations(doc)
    cit_failures, checked = citations.verify_citations(
        cits, index, prov, artifact,
        citation_max=int(cfg.get("citation_max", 400)))
    for f in cit_failures:
        res.add(f)
    res.derived = {"citations_checked": checked,
                   "citations_failed": sum(1 for f in cit_failures
                                           if f.severity == "error")}

    # phase2c gates tx-semantics.md; nothing gates the step that turns it into
    # report.md, and on one run that step published a DEFECT the artifact had
    # established as "DENIED — on-chain validation prevents exploitation" at
    # severity Info. Compare the two.
    notes_dir = cfg.get("notes_dir")
    if notes_dir:
        tx_path = Path(notes_dir) / "tx-semantics.md"
        if tx_path.is_file():
            try:
                from . import txsemantics, txtaxonomy
                tx_cat = txtaxonomy.parse_tx_catalogue(
                    txtaxonomy.spec_path(skill_root).read_text(encoding="utf-8"))
                tx_text = tx_path.read_text(encoding="utf-8", errors="replace")
                for f in txsemantics.check_report_against_defects(
                        text, tx_text, tx_cat, artifact):
                    res.add(f)
                for f in txsemantics.check_report_strengths(
                        text, tx_text, artifact):
                    res.add(f)
            except Exception as e:
                # A malformed tx artifact is the tx gate's business, but a
                # failure here (import error, bug in a check) must NOT be
                # silent: this gate is what stops a report publishing a DEFECT
                # the artifact had denied. Record that the gate did not run so
                # the operator knows the carryover check was skipped.
                res.add(Failure(
                    "TX-CARRYOVER-SKIPPED", "warn", "coherence",
                    artifact=artifact,
                    message=f"the report-vs-tx-semantics carryover check did "
                            f"not run ({e.__class__.__name__}: {e}); a DEFECT "
                            f"denied in tx-semantics.md may have reached the "
                            f"report unchecked",
                    remedy="ensure tx-semantics.md is readable and the "
                           "entropy_validator.txsemantics import succeeds",
                    spec_ref="RUNBOOK Phase 4, reconcile against tx-semantics"))
    # Outside the tx block on purpose: this one reads only the report, so it
    # must still run when tx-semantics.md is absent -- and it must not be
    # swallowed by the bare except above.
    from . import txsemantics as _txs
    for f in _txs.check_finding_absence_claims(text, artifact):
        res.add(f)
    for f in _txs.check_consequence_claims(text, artifact):
        res.add(f)
    for f in _txs.check_report_substance(text, cfg.get("notes_dir"), artifact):
        res.add(f)
    from . import findingrules
    for f in findingrules.check_findings(text, artifact):
        res.add(f)
    res.attach_anchors(text)
    return res


def validate_freeform(text, repo, prov: Provenance, cfg=None,
                      artifact: str = "freeform-report.md",
                      record_name: str = "freeform-validation.json") -> Result:
    """The free-form pass's gate: its quotes and citations against the pinned
    tree, and nothing else.

    That pass plans its own audit with no runbook, so the runbook's rules
    (Attacker/Impact ceilings, Follow-through, FM ids, the report's sections)
    do not apply. What still applies is that it cannot cite code that is not
    there: the same check a structured report gets. The comment-blind pass
    (blind-report.md) is checked against the blind copy it quoted.
    """
    cfg = cfg or {}
    res = Result(taxonomy_sha256="", label=f"{artifact} validator",
                 record_name=record_name)
    doc = mdfence.split_fences(text)
    for r in doc.unclosed:
        res.add(Failure("FENCE-UNCLOSED", "error", "parse", artifact=artifact,
                        artifact_line=r.start,
                        message=f"fence opened at line {r.start} is never closed",
                        remedy="close the fence"))
    for f in scan_placeholders(doc, artifact):
        res.add(f)
    index = citations.RepoIndex(repo,
                                skip_dirs=(str(cfg.get("notes_dirname",
                                                      "audit-notes")),),
                                vendor=cfg.get("vendor_src"))
    cit_failures, checked = citations.verify_citations(
        citations.extract_citations(doc), index, prov, artifact,
        citation_max=int(cfg.get("citation_max", 400)))
    for f in cit_failures:
        res.add(f)
    res.derived = {"citations_checked": checked,
                   "citations_failed": sum(1 for f in cit_failures
                                           if f.severity == "error")}
    res.attach_anchors(text)
    return res


def validate_findings(text, artifact: str = "findings.md") -> Result:
    """Phase 3's gate: the per-finding rules alone, on findings.md.

    Run where the finding is written, not only in phase 5: by the report the
    model is assembling twenty findings at once, and a missing Follow-through
    or an over-ceiling severity costs a repair round per batch of twelve.
    """
    from . import findingrules
    res = Result(taxonomy_sha256="", label="findings validator",
                 record_name="findings-validation.json")
    for f in findingrules.check_findings(text, artifact):
        res.add(f)
    res.attach_anchors(text)
    return res
