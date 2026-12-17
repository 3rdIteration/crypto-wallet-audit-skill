"""Validator for audit-notes/tx-semantics.md.

The rule this module exists for:

    A CLEAN verdict is a claim that must be paid for.

Two real misses motivated it — a change check that derived at a request-supplied
path (so the comparison constrained nothing) and an OP_RETURN branch that left
the accounting domain — and both were reported as positive CLEAN verdicts. The
CLEAN conjunction below turns "what does this check constrain?" and "what does
it not reach?" into machine-evaluable clauses:

    TXV-CLEAN-UNBOUND         the reference is request-supplied and unpromoted
    TXV-CLEAN-PARTIAL-DOMAIN  the decision does not cover its whole set

Everything else here exists to stop those two being escapable.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from . import capability, citations, mdfence, mdtable, txtaxonomy as tx
from .provenance import scan_placeholders
from .records import Failure, Provenance, Result, build_run_meta
from .taxonomy import vocab_token

SCHEMA = "tx-semantics-validation/1"
LABEL = "tx-semantics validator"
RECORD_NAME = "tx-semantics-validation.json"

#: The `\S+` arm swallows markdown decoration. The model writes the commit
#: the way the spec renders it -- `- Commit: `ded1c...a6` Date: ...` -- and the
#: backticks travel with the capture, so SHA_RE fails on an otherwise correct
#: 40-char sha and the remedy ("use the commit supplied by the harness") asks
#: for the commit already there. That failed phase2c_tx_final on
#: trezor-firmware at 14.8M tokens. Strip the code span before testing.
HEADER_RE = re.compile(r"^-\s*Commit:\s*`?([0-9a-fA-F]{6,40}|\S+?)`?(?=\s|$)")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
#: NOTE: UNVERIFIED is deliberately absent. In entropy.md it is a placeholder;
#: here it is one of the three legal verdict values (§11). An unpinned commit is
#: caught by the header check, and over-use by TXV-UNVERIFIED-FLOOD.
TOKENS_CLAIM_RE = re.compile(r"tokens\s*\[([^\]]*)\]\s*[—-]\s*0\s*hits", re.I)
CITE_RE = re.compile(r"[\w./+-]+\.[A-Za-z0-9_+-]{1,12}:\d+")


def _sections_of(doc) -> list[tuple[int, str]]:
    out = []
    for ln, line in doc.text_lines():
        m = re.match(r"^##\s+(.*)$", line)
        if m:
            out.append((ln, m.group(1).strip()))
    return out


def _norm_heading(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def _find_table(tables, section_prefix: str):
    want = _norm_heading(section_prefix)
    for t in tables:
        if _norm_heading(t.section).startswith(want):
            return t
    return None


def _words(s: str) -> int:
    return len(re.findall(r"[A-Za-z0-9][\w'-]*", s or ""))


def _is_sentinel(s: str) -> bool:
    return (s or "").strip().lower() in tx.SENTINELS





_ENTRY_HEAD_RE = re.compile(r"^###\s+Entry\s+TX-\d+")
_KV_RE = re.compile(r"^-\s*([a-z_]+)\s*:\s*(.*)$")


def fill_missing_lead(text: str) -> tuple[str, int]:
    """Insert `- lead: none found` after `- severity_floor:` in each entry
    block that has no `lead:` and is not a DEFECT. Returns (text, n_filled).

    TXE-KEYS fired 91 times across the last batch, nearly all for this one
    line, and its remedy already spells out the exact insertion -- yet it cost
    coldcard's tx_cover2 its gate after two rounds. There is no judgement in
    it for a non-DEFECT block ('none found' is the right value), so it should
    not cost a model round. A DEFECT must name its TXL id, so it is left for
    the model and still fails TXE-KEYS.
    """
    lines = text.split("\n")
    out: list[str] = []
    n = 0
    block: list[str] | None = None
    in_fence = False

    def flush():
        nonlocal n
        if block is None:
            return
        keys = {}
        for i, ln in enumerate(block):
            m = _KV_RE.match(ln)
            if m and m.group(1) not in keys:
                keys[m.group(1)] = (i, m.group(2))
        verdict = keys.get("verdict", (0, ""))[1].strip("`* ").upper()
        if ("lead" not in keys and "severity_floor" in keys
                and not verdict.startswith("DEFECT")):
            block.insert(keys["severity_floor"][0] + 1, "- lead: none found")
            n += 1
        out.extend(block)

    for ln in lines:
        if ln.lstrip().startswith("```"):
            in_fence = not in_fence
        heading = not in_fence and ln.startswith("#")
        if heading and _ENTRY_HEAD_RE.match(ln):
            flush()
            block = [ln]
        elif heading and block is not None:
            flush()
            block = None
            out.append(ln)
        elif block is not None:
            block.append(ln)
        else:
            out.append(ln)
    flush()
    return "\n".join(out), n


def validate_txsemantics(notes, repo, skill_root, prov: Provenance, cfg=None,
                         artifact: str = "tx-semantics.md",
                         run_meta: dict | None = None,
                         index: citations.RepoIndex | None = None) -> Result:
    """Validate a tx-semantics.md against the spec and the pinned tree.

    notes: file text (str) or Path. prov is INJECTED (never resolved here).
    """
    cfg = cfg or {}
    text = (notes.read_text(encoding="utf-8", errors="replace")
            if isinstance(notes, Path) else notes)
    spec_text = tx.spec_path(skill_root).read_text(encoding="utf-8")
    tsha = tx.spec_sha256(skill_root)

    res = Result(taxonomy_sha256=tsha, schema=SCHEMA, label=LABEL,
                 record_name=RECORD_NAME)
    res.run = run_meta or build_run_meta(
        target=Path(repo).name, repo_path=str(repo), prov=prov,
        module=str(cfg.get("module", "")), model=str(cfg.get("model", "")),
        phase=str(cfg.get("phase", "")), attempt=int(cfg.get("attempt", 0)),
        taxonomy_sha256=tsha)

    def fail(fid, sev, cls, **kw):
        res.add(Failure(fid, sev, cls, artifact=artifact, **kw))

    # ---- the spec itself must be sane before we judge anything by it
    try:
        catalogue = tx.parse_tx_catalogue(spec_text)
    except tx.TaxonomyError as e:
        fail("SPEC-CATALOGUE", "error", "structure",
             message="the spec's own §9 catalogue is malformed: "
                     + "; ".join(e.errors),
             remedy="fix reference/TX_SEMANTICS.md")
        return res
    try:
        skel = tx.parse_tx_skeleton(spec_text)
    except tx.TaxonomyError as e:
        fail("SPEC-SKELETON", "error", "structure",
             message="the spec's §11 skeleton does not parse: "
                     + "; ".join(e.errors),
             remedy="fix reference/TX_SEMANTICS.md")
        return res
    residual_gaps = tx.parse_residual_gaps(spec_text)
    contested = tx.parse_contested(spec_text)
    all_ids = {t for t in catalogue if t != "TX-GAP"}

    # ---- parse the notes
    doc = mdfence.split_fences(text)
    for r in doc.unclosed:
        fail("FENCE-UNCLOSED", "error", "parse", artifact_line=r.start,
             subject=r.info[:40],
             message=f"fence opened at line {r.start} is never closed",
             remedy="close the fence", spec_ref="§11")
    tables, issues = mdtable.parse_tables(doc)
    for i in issues:
        sev = "error" if i.id in ("TBL-NODELIM", "TBL-MULTI") else "warn"
        fail(i.id, sev, "parse", artifact_line=i.line, section=i.section,
             message=i.message,
             remedy="rewrite the table; it needs a |---| delimiter row and "
                    "one table per section",
             spec_ref="§11")
    blocks = mdtable.parse_kv_blocks(doc, tx.ENTRY_HEADING_RE)
    by_id = {b.site: b for b in blocks}

    # ---- required sections
    have = _sections_of(doc)
    for req in skel.sections:
        if not any(_norm_heading(h).startswith(_norm_heading(req))
                   for _, h in have):
            fail("SEC-MISSING", "error", "structure", section=req, subject=req,
                 message=f"required section missing: '## {req}'",
                 remedy="add the section", spec_ref="§11")

    # ---- provenance header + placeholder scan
    header = None
    for ln, line in doc.text_lines():
        m = HEADER_RE.match(line.strip())
        if m:
            header = (ln, m.group(1))
            break
        if ln > 12:
            break
    if header is None:
        fail("PROV-HEADER-MISSING", "error", "provenance",
             message="no '- Commit: <sha> Date: … Origin: …' header line",
             remedy="copy the provenance line supplied by the harness verbatim",
             spec_ref="§11 Provenance")
    elif not SHA_RE.match(header[1]):
        fail("PROV-PLACEHOLDER", "error", "provenance", artifact_line=header[0],
             subject=header[1][:40],
             message="header Commit is not a 40-char sha",
             remedy="use the commit supplied by the harness",
             spec_ref="§11 Provenance")
    elif prov.sha and header[1] != prov.sha:
        fail("PROV-COMMIT-MISMATCH", "error", "provenance",
             artifact_line=header[0], subject=header[1][:12],
             message=f"header commit {header[1][:12]} != pinned "
                     f"{prov.sha[:12]}",
             remedy="use the pinned commit", spec_ref="§11 Provenance")

    # Shared with the entropy validator rather than re-implemented: this file
    # once carried its own copy, which never gained the referential-TODO
    # exemption and deadlocked the tx gate for six attempts on four citations of
    # the TARGET's own TODO comment.
    for f in scan_placeholders(doc, artifact):
        res.failures.append(f)

    # ---- verdict JSON
    verdict = None
    for r in doc.fences:
        if "json" not in r.info.lower():
            continue
        try:
            obj = json.loads("\n".join(l for _, l in doc.fence_body(r)))
        except json.JSONDecodeError as e:
            fail("VERDICT-PARSE", "error", "structure", artifact_line=r.start,
                 message=f"verdict block is not valid JSON: {e}",
                 remedy="emit a parseable JSON object", spec_ref="§11")
            continue
        if isinstance(obj, dict) and "applicable" in obj:
            verdict = obj
            break
    if verdict is None:
        fail("VERDICT-SCHEMA", "error", "structure",
             message="no '## Verdict block' JSON object with an 'applicable' key",
             remedy="emit the verdict block from §11", spec_ref="§11")
        verdict = {}
    else:
        missing = [k for k in skel.verdict_keys if k not in verdict]
        if missing:
            fail("VERDICT-SCHEMA", "error", "structure",
                 subject=",".join(missing[:5]),
                 message=f"verdict block missing key(s): {missing}",
                 remedy="emit every key from the §11 skeleton", spec_ref="§11")
        # vocab_token, like every other closed-vocabulary read: a JSON value is
        # still model-written prose, and "signer (air-gapped)" is the same
        # decorated shape that has cost five separate multi-attempt failures
        # elsewhere.
        role = vocab_token(str(verdict.get("device_role", "")),
                           vocab=tx.DEVICE_ROLES)
        if role and role not in tx.DEVICE_ROLES:
            fail("TXE-VERDICT-VOCAB", "error", "structure", subject=role,
                 message=f"device_role '{role}' outside "
                         f"{sorted(tx.DEVICE_ROLES)}",
                 remedy="use one of the closed-vocabulary roles", spec_ref="§12")
        # psbt_versions is a list (a target may parse both v0 and v2). Each
        # element is still model-written prose, so normalize it exactly like
        # every other closed-vocabulary read before testing membership — this
        # field drives TX-12's "v0-only signers are not exposed" guard.
        versions = verdict.get("psbt_versions", [])
        if isinstance(versions, str):
            versions = [versions]
        for raw in versions:
            ver = vocab_token(str(raw), vocab=tx.PSBT_VERSIONS)
            if ver and ver not in tx.PSBT_VERSIONS:
                fail("TXE-VERDICT-VOCAB", "error", "structure", subject=ver,
                     message=f"psbt_versions '{ver}' outside "
                             f"{sorted(tx.PSBT_VERSIONS)}",
                     remedy="use 'v0' and/or 'v2'", spec_ref="§11")

    # ---- repo index + capability probe
    if index is None:
        index = citations.RepoIndex(repo, vendor=cfg.get("vendor_src"))
    cap = capability.probe(index)

    # ---- applicability
    applicable: set[str] = set()
    not_applicable: set[str] = set()
    tbl = _find_table(tables, "Applicability")
    if tbl is None:
        fail("TXA-ENTRY-MISSING", "error", "structure",
             message="no '## Applicability' table — all catalogue entries must "
                     "be named there",
             remedy="add the table from §11", spec_ref="§11")
    else:
        seen: set[str] = set()
        for line_no, cells in tbl.rows:
            tid = tbl.col(cells, "tx_id").strip().strip("`")
            if not tid:
                continue
            applies = vocab_token(tbl.col(cells, "applies"), vocab=tx.APPLIES)
            evidence = tbl.col(cells, "evidence").strip()
            if tid not in catalogue:
                fail("TXCAT-UNKNOWN", "error", "catalogue", row=line_no,
                     subject=tid, table="Applicability",
                     message=f"{tid} is not defined in §9",
                     remedy="use a catalogue id, or TX-GAP", spec_ref="§9")
                continue
            seen.add(tid)
            if applies not in tx.APPLIES:
                fail("TXA-VOCAB", "error", "structure", row=line_no,
                     subject=tid, column="applies",
                     message=f"{tid}: Applies '{applies}' not in "
                             f"{sorted(tx.APPLIES)}",
                     remedy="use yes or no", spec_ref="§11")
                continue
            if applies == "yes":
                applicable.add(tid)
                continue
            not_applicable.add(tid)
            # an N/A claim must be machine-refutable
            if tid in cap.forced_ids:
                fail("TXA-NA-CONTRADICTED", "error", "coherence", row=line_no,
                     subject=tid, column="applies",
                     message=f"{tid} marked N/A but the capability probe found "
                             f"{cap.forced[tid][0]}",
                     remedy="mark it applicable and give it a verdict",
                     spec_ref="§11 Applicability",
                     extra={"hits": cap.forced[tid][:5]})
                continue
            claim = TOKENS_CLAIM_RE.search(evidence)
            if not claim and not CITE_RE.search(evidence):
                fail("TXA-NA-UNCITED", "error", "structure", row=line_no,
                     subject=tid, column="evidence",
                     message=f"{tid} marked N/A without a citation or a "
                             f"'tokens[a, b] — 0 hits' absence claim",
                     remedy="give a refutable absence claim", spec_ref="§11")
            elif claim:
                toks = [t for t in re.split(r"[,\s]+", claim.group(1)) if t]
                hits = capability.refute_absence(index, toks)
                if hits:
                    fail("TXA-NA-REFUTED", "error", "coherence", row=line_no,
                         subject=tid, column="evidence",
                         message=f"{tid}'s absence claim is refuted: {hits[0]}",
                         remedy="the tokens are present — mark it applicable",
                         spec_ref="§11 Applicability",
                         extra={"hits": hits[:5]})
        for tid in sorted(all_ids - seen):
            fail("TXA-ENTRY-MISSING", "error", "structure", subject=tid,
                 table="Applicability",
                 message=f"{tid} has no row in the Applicability table",
                 remedy="every §9 entry must be named applicable or not",
                 spec_ref="§11")
        if applicable == set() and cap.has_signing_surface and seen:
            fail("TXA-ALL-NA", "error", "coherence",
                 message="every catalogue entry marked N/A although the target "
                         "has a signing surface",
                 remedy="the probe found signing code — re-check applicability",
                 spec_ref="§11 Applicability")

    # ---- entry blocks
    verdict_by_id: dict[str, str] = {}
    for tid in sorted(applicable):
        blk = by_id.get(tid)
        if blk is None:
            fail("TXA-BLOCK-MISSING", "error", "structure", subject=tid,
                 message=f"{tid} is applicable but has no "
                         f"'### Entry {tid}' block",
                 remedy="write the block, or mark the entry N/A with evidence",
                 spec_ref="§11")
            continue
        missing = [k for k in skel.entry_keys if k not in blk.kv]
        if missing:
            # Anchor on the key that should precede the missing one, not on the
            # block heading. A heading tells the model WHERE the block is; it
            # does not give it a line to paste into edit_note, and "use 'none
            # found'" names the value without naming the operation. One run was
            # handed six blocks each missing `promotion_site`, made a single
            # unrelated edit, and stopped on no-progress — six one-line
            # insertions it never found a way to express.
            order = list(skel.entry_keys)
            after = ""
            for k in reversed(order[:order.index(missing[0])]):
                if k in blk.kv:
                    after = k
                    break
            where = (f"directly after the `- {after}:` line"
                     if after else "directly after the `### Entry` heading")
            line = blk.kv_lines.get(after, blk.line) if after else blk.line
            adds = "; ".join(f"- {k}: none found" for k in missing)
            fail("TXE-KEYS", "error", "structure", artifact_line=line,
                 subject=tid,
                 message=f"{tid} block missing key(s): {missing}",
                 remedy=f"insert `{adds}` {where}. Every key from §11 is "
                        f"required; 'none found' is a legitimate value and is "
                        f"how you say the block was considered.",
                 spec_ref="§11")
        v = vocab_token(blk.kv.get("verdict", ""), upper=True, vocab=tx.VERDICTS)
        verdict_by_id[tid] = v
        if v and v not in tx.VERDICTS:
            fail("TXE-VERDICT-VOCAB", "error", "structure",
                 artifact_line=blk.kv_lines.get("verdict", blk.line),
                 subject=tid, column="verdict",
                 message=f"{tid}: verdict '{v}' not in {sorted(tx.VERDICTS)}",
                 remedy="use CLEAN, DEFECT or UNVERIFIED", spec_ref="§11")
        prov_lbl = vocab_token(blk.kv.get("reference_provenance", ""), upper=True, vocab=tx.PROVENANCE)
        if prov_lbl and prov_lbl not in tx.PROVENANCE:
            fail("TXE-PROV-VOCAB", "error", "structure",
                 artifact_line=blk.kv_lines.get("reference_provenance", blk.line),
                 subject=tid, column="reference_provenance",
                 message=f"{tid}: provenance '{prov_lbl}' not in "
                         f"{sorted(tx.PROVENANCE)}",
                 remedy="use a §2 label", spec_ref="§2")
        promo = vocab_token(blk.kv.get("promotion", ""), vocab=tx.PROMOTIONS)
        # 'n/a' / 'none found' / '-' all mean "no promotion applied". Accepting
        # them costs nothing: the binding rule only bites when the provenance is
        # request-supplied, and there they are equivalent to 'none'.
        if promo in tx.SENTINELS:
            promo = "none"
        if promo and promo not in tx.PROMOTIONS:
            fail("TXE-PROMO-VOCAB", "error", "structure",
                 artifact_line=blk.kv_lines.get("promotion", blk.line),
                 subject=tid, column="promotion",
                 message=f"{tid}: promotion '{promo}' not in "
                         f"{sorted(tx.PROMOTIONS)}",
                 remedy="use a §3 rule-5 promotion", spec_ref="§3")
        dom = vocab_token(blk.kv.get("domain", ""), vocab=tx.DOMAINS)
        if dom and dom not in tx.DOMAINS:
            fail("TXE-DOMAIN-VOCAB", "error", "structure",
                 artifact_line=blk.kv_lines.get("domain", blk.line),
                 subject=tid, column="domain",
                 message=f"{tid}: domain '{dom}' not in {sorted(tx.DOMAINS)}",
                 remedy="use total or partial", spec_ref="§6")
        site = blk.kv.get("decision_site", "")
        if not CITE_RE.search(site) and not _is_sentinel(site):
            fail("TXE-SITE-UNCITED", "error", "citation",
                 artifact_line=blk.kv_lines.get("decision_site", blk.line),
                 subject=tid, column="decision_site",
                 message=f"{tid}: decision_site is not a file:line citation",
                 remedy="cite the site as path:line", spec_ref="§11")
        ent = catalogue[tid]
        if v == "DEFECT" and not tx.TXL_ID_RE.search(blk.kv.get("lead", "")):
            fail("TXV-DEFECT-NO-LEAD", "error", "structure",
                 artifact_line=blk.line, subject=tid,
                 message=f"{tid} is a DEFECT but names no TXL-nn lead",
                 remedy="this pass writes leads, not findings — add TXL-nn",
                 spec_ref="§11")
        if v == "UNVERIFIED":
            unres = blk.kv.get("positive_evidence", "") + " " + \
                blk.kv.get("domain_escapes", "")
            if _words(unres) < 3:
                fail("TXV-UNVERIFIED-NO-ARTIFACT", "error", "structure",
                     artifact_line=blk.line, subject=tid,
                     message=f"{tid} is UNVERIFIED without naming the missing "
                             f"artifact",
                     remedy="name what you could not read and why",
                     spec_ref="§11")

        # ---------- the CLEAN conjunction ----------
        if v != "CLEAN":
            continue
        pe = blk.kv.get("positive_evidence", "")
        pe_line = blk.kv_lines.get("positive_evidence", blk.line)
        if not CITE_RE.search(pe):
            fail("TXV-CLEAN-UNCITED", "error", "coherence", artifact_line=pe_line,
                 subject=tid, column="positive_evidence",
                 message=f"{tid} is CLEAN but positive_evidence has no "
                         f"file:line citation",
                 remedy=f"cite the evidence §10 requires: "
                        f"{ent.text[:120]}",
                 spec_ref="§11 CLEAN")
        if prov_lbl in tx.PROVENANCE_UNBOUND:
            promo_site = blk.kv.get("promotion_site", "")
            if promo in ("", "none") or not CITE_RE.search(promo_site):
                fail("TXV-CLEAN-UNBOUND", "error", "coherence",
                     artifact_line=blk.kv_lines.get("reference_provenance",
                                                    blk.line),
                     subject=tid, column="reference_provenance",
                     message=f"{tid} is CLEAN but its reference is "
                             f"{prov_lbl} with promotion '{promo or 'none'}' — "
                             f"the check compares two request-supplied values "
                             f"and constrains nothing",
                     remedy="cite a promotion (hash-binding, "
                            "derivation-recompute, registered-policy-match, "
                            "chain-validation, user-confirmation) with its "
                            "file:line, or report the defect",
                     spec_ref="§3 rule 5")
        if dom == "partial":
            esc = blk.kv.get("domain_escapes", "")
            # Two independent requirements. Reported as one message they are
            # unactionable: on Jade the escapes were enumerated WITH their
            # economic effect and referenced as "(line 861)" -- a bare line
            # number, which is not a citation. The model read "enumerate the
            # escapes and their economic effect", saw that it had, rewrote the
            # prose, and the gate text came back byte-identical; the repair loop
            # then stopped on "no change since the last attempt". Say which half
            # is missing, and for a citation show the form.
            has_cite = bool(CITE_RE.search(esc))
            long_enough = _words(esc) >= tx.MIN_JUSTIFICATION_WORDS
            if not (has_cite and long_enough):
                if not has_cite:
                    why = ("no <path>:<line> citation — a bare line number "
                           "such as '(line 861)' does not bind to a file")
                    how = ("write each escape's branch as a full citation, "
                           "e.g. main/process/sign_psbt.c:861, not 'line 861'")
                    if not long_enough:
                        why += ", and the entry is too short to state what "\
                               "each escape costs the user"
                        how += "; then, for every cited branch, say what "\
                               "leaves the accounting and what the user is "\
                               "therefore not shown"
                else:
                    why = (f"fewer than {tx.MIN_JUSTIFICATION_WORDS} words, so "
                           f"it cannot be stating what each escape costs the "
                           f"user")
                    how = ("for every cited branch, say what leaves the "
                           "accounting and what the user is therefore not "
                           "shown")
                fail("TXV-CLEAN-PARTIAL-DOMAIN", "error", "coherence",
                     artifact_line=blk.kv_lines.get("domain_escapes", blk.line),
                     subject=tid, column="domain_escapes",
                     message=f"{tid} is CLEAN over a partial domain but "
                             f"domain_escapes has {why}",
                     remedy=how, spec_ref="§6")
        elif dom != "total":
            fail("TXV-CLEAN-PARTIAL-DOMAIN", "error", "coherence",
                 artifact_line=blk.kv_lines.get("domain", blk.line),
                 subject=tid, column="domain",
                 message=f"{tid} is CLEAN but its domain is not stated as "
                         f"total or partial",
                 remedy="state the domain; coverage is half the claim",
                 spec_ref="§6")
        # a verbatim quote must be bound to this block's decision site: a fence
        # between this heading and the next block's, whose info cites the same
        # file as decision_site
        nexts = [b.line for b in blocks if b.line > blk.line]
        upper = min(nexts) if nexts else blk.line + 200
        site_path = (CITE_RE.search(site).group(0).rsplit(":", 1)[0]
                     if CITE_RE.search(site) else "")
        quoted = any(blk.line < r.start < upper
                     and site_path and site_path in (r.info or "")
                     for r in doc.fences)
        if not quoted:
            fail("TXV-CLEAN-NO-QUOTE", "warn", "citation", artifact_line=blk.line,
                 subject=tid,
                 message=f"{tid} is CLEAN with no verbatim fenced quote bound "
                         f"to its decision site",
                 remedy="paste the lines, in the ```lang path:a-b form",
                 spec_ref="§11 Citations")
        # §8 residual gap must be excluded explicitly
        if tid in residual_gaps:
            rg = blk.kv.get("residual_gap_excluded", "")
            if _is_sentinel(rg) or _words(rg) < tx.MIN_JUSTIFICATION_WORDS:
                fail("TXV-RESIDUAL-UNADDRESSED", "error", "coherence",
                     artifact_line=blk.kv_lines.get("residual_gap_excluded",
                                                    blk.line),
                     subject=tid, column="residual_gap_excluded",
                     message=f"{tid} is CLEAN but does not say how the "
                             f"evidence excludes the §8 residual gap: "
                             f"{residual_gaps[tid][0]}",
                     remedy="state how your evidence rules this out",
                     spec_ref="§8")

    for tid in sorted(set(by_id) - applicable):
        if tid in catalogue:
            fail("TXA-BLOCK-ORPHAN", "warn", "structure",
                 artifact_line=by_id[tid].line, subject=tid,
                 message=f"{tid} has an entry block but is not marked "
                         f"applicable",
                 remedy="mark it applicable or drop the block", spec_ref="§11")

    # ---- UNVERIFIED flood
    if applicable:
        unv = sum(1 for t in applicable if verdict_by_id.get(t) == "UNVERIFIED")
        ratio = unv / len(applicable)
        if ratio > 0.8 and cap.has_signing_surface:
            fail("TXV-UNVERIFIED-FLOOD", "error", "coherence",
                 message=f"{unv}/{len(applicable)} applicable entries are "
                         f"UNVERIFIED while the probe shows the signing code "
                         f"is present and readable",
                 remedy="UNVERIFIED is not an escape hatch — open the files",
                 spec_ref="§11")
        elif ratio > 0.5:
            fail("TXV-UNVERIFIED-FLOOD", "warn", "coherence",
                 message=f"{unv}/{len(applicable)} applicable entries are "
                         f"UNVERIFIED",
                 remedy="check whether these are genuinely unreadable",
                 spec_ref="§11")
        res.derived["unverified_ratio"] = round(ratio, 3)

    # ---- decision inventory
    dtbl = _find_table(tables, "Decision inventory")
    unbound: list[str] = []
    if dtbl is None or not dtbl.rows:
        fail("TXD-EMPTY", "error", "structure",
             message="the Decision inventory is missing or empty — it is the "
                     "artifact that generalises beyond the catalogue",
             remedy="enumerate every verified/is_mine/change/total decision",
             spec_ref="§11")
    else:
        for line_no, cells in dtbl.rows:
            p = vocab_token(dtbl.col(cells, "ref_provenance"), upper=True, vocab=tx.PROVENANCE)
            pr = vocab_token(dtbl.col(cells, "promotion"), vocab=tx.PROMOTIONS)
            vv = vocab_token(dtbl.col(cells, "verdict"), upper=True, vocab=tx.VERDICTS)
            site = dtbl.col(cells, "file_line").strip()
            if p and p not in tx.PROVENANCE:
                fail("TXE-PROV-VOCAB", "error", "structure", row=line_no,
                     subject=site[:60], column="ref_provenance",
                     message=f"provenance '{p}' not in {sorted(tx.PROVENANCE)}",
                     remedy="use a §2 label", spec_ref="§2")
            if p in tx.PROVENANCE_UNBOUND and pr in ("", "none"):
                unbound.append(site)
                if vv == "CLEAN":
                    fail("TXD-UNBOUND-CLEAN", "error", "coherence", row=line_no,
                         subject=site[:60], column="verdict",
                         message=f"decision at {site} has an unpromoted "
                                 f"{p} reference but is marked CLEAN",
                         remedy="an unpromoted request-supplied reference "
                                "cannot support a CLEAN verdict",
                         spec_ref="§3 rule 5")
        res.derived["unbound_decisions"] = unbound
        res.derived["decisions_inventoried"] = len(dtbl.rows)

    # ---- catalogue verbatim match in Defects observed
    ftbl = _find_table(tables, "Defects observed")
    if ftbl is not None:
        for line_no, cells in ftbl.rows:
            tid = ftbl.col(cells, "tx_id").strip().strip("`")
            pasted = ftbl.col(cells, "catalogue_definition").strip()
            if not tid:
                continue
            if tid == "TX-GAP":
                if not tx.norm_fm(pasted).startswith(tx.GAP_OPENING):
                    fail("TXGAP-FORMAT", "error", "catalogue", row=line_no,
                         subject=tid, column="catalogue_definition",
                         message="TX-GAP row must open with the literal "
                                 f"'{tx.GAP_OPENING}' plus a shape description",
                         remedy="use the escape hatch format", spec_ref="§9")
                continue
            ent = catalogue.get(tid)
            if ent is None:
                fail("TXCAT-UNKNOWN", "error", "catalogue", row=line_no,
                     subject=tid, message=f"{tid} is not defined in §9",
                     remedy="use a catalogue id, or TX-GAP", spec_ref="§9")
                continue
            if not pasted:
                continue
            got = tx.norm_fm(pasted)
            if got != ent.norm:
                swap = next((o.id for o in catalogue.values()
                             if o.id != tid and o.norm == got), "")
                if swap:
                    fail("TXCAT-SWAP", "error", "catalogue", row=line_no,
                         subject=tid, column="catalogue_definition",
                         message=f"the definition pasted under {tid} is "
                                 f"{swap}'s",
                         remedy=f"replace that cell with exactly: {ent.text}",
                         spec_ref="§9")
                else:
                    fail("TXCAT-MISMATCH", "error", "catalogue", row=line_no,
                         subject=tid, column="catalogue_definition",
                         message=f"{tid}: pasted definition does not match §9. "
                                 + tx.token_diff(ent.norm, got),
                         # The old remedy said "paste the §9 definition
                         # verbatim". The model cannot open the spec — it lives
                         # in the skill repo, not the target — so it grepped for
                         # it, got 0 hits, and gave up. Carry the text.
                         remedy=f"replace that cell with exactly: {ent.text}",
                         spec_ref="§9")
            principle = ftbl.col(cells, "principle").strip()
            if principle and ent.principle and ent.principle not in principle:
                fail("TXCAT-PRINCIPLE", "error", "catalogue", row=line_no,
                     subject=tid, column="principle",
                     message=f"{tid} mapped to '{principle}' but §13 maps it "
                             f"to {ent.principle}",
                     remedy="use the §13 principle", spec_ref="§13")

    # ---- contested design choices reported as defects
    for tid, blk in by_id.items():
        body = " ".join(str(v) for v in blk.kv.values())
        q = tx.TXQ_ID_RE.search(body)
        if q and blk.kv.get("verdict", "").strip().upper() == "DEFECT":
            fail("TXQ-AS-DEFECT", "error", "coherence", artifact_line=blk.line,
                 subject=tid,
                 message=f"{tid} cites contested choice {q.group(0)} as the "
                         f"basis of a DEFECT",
                 remedy="contested choices are OBSERVATION, ceiling Info",
                 spec_ref="§15")

    # ---- citations (reused wholesale)
    cits = citations.extract_citations(doc)
    cit_failures, checked = citations.verify_citations(
        cits, index, prov, artifact, int(cfg.get("citation_max", 400)))
    for f in cit_failures:
        res.add(f)
    bound = {t.section: t for t in tables}
    for f in citations.check_required_citations(bound):
        f.artifact = artifact
        res.add(f)

    # ---- JSON vs derived cross-check
    if verdict:
        j_app = {str(x) for x in verdict.get("applicable", []) or []}
        if applicable and j_app and j_app != applicable:
            fail("TXV-JSON-DISAGREE", "error", "coherence",
                 message=f"verdict 'applicable' {sorted(j_app)} != the "
                         f"Applicability table {sorted(applicable)}",
                 remedy="make the JSON agree with the table", spec_ref="§11")
        j_all = ({str(x) for x in verdict.get("clean", []) or []}
                 | {str(x) for x in verdict.get("defect", []) or []}
                 | {str(x) for x in verdict.get("unverified", []) or []})
        if applicable and j_all and j_all != applicable:
            fail("TXV-JSON-DISAGREE", "error", "coherence",
                 message="clean ∪ defect ∪ unverified must equal applicable; "
                         f"got {sorted(j_all)} vs {sorted(applicable)}",
                 remedy="every applicable entry needs exactly one verdict",
                 spec_ref="§11")

    res.derived.update({
        "applicable_count": len(applicable),
        "not_applicable_count": len(not_applicable),
        "clean_count": sum(1 for v in verdict_by_id.values() if v == "CLEAN"),
        "defect_count": sum(1 for v in verdict_by_id.values() if v == "DEFECT"),
        "citations_checked": checked,
        "citations_failed": sum(1 for f in cit_failures if f.severity == "error"),
        "forced_applicable": sorted(cap.forced_ids),
        "has_signing_surface": cap.has_signing_surface,
        "contested_known": sorted(contested),
    })
    res.attach_anchors(text)
    return res


# ------------------------------------------------- report vs gated artifact ---
#: Ranked low to high. A report may raise a severity freely; lowering one below
#: the catalogue floor is the move that needs justifying.
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

#: Finding ids as reports actually write them. Three forms are in use:
#:
#:     F-001       a numbered finding
#:     F-U-F02     derived from umbrella family U-F (also U-C, U-D, ...)
#:     F-G1        derived from a coverage gap
#:
#: Only the first matched `F-\d+`, so the other two were invisible to every
#: check in this module -- eight real findings across the two reports that
#: completed. They also broke _FINDINGS_SECTION_RE, which ends the section at
#: the first `^## ` that is not a finding heading: `## [F-U-F02]` did not look
#: like one, so the section stopped there and ten write-ups fell outside it,
#: producing a REP-FINDINGS-PARTIAL against a report that wrote up all
#: eighteen.
FINDING_ID = r"F-(?:[A-Z]+-)*[A-Z]*\d+"

_FINDING_RE = re.compile(rf"^#{{2,4}}\s*\[({FINDING_ID})\]\s*(.+)$", re.M)


def _finding_marks(report_text: str) -> list[re.Match]:
    """Finding headings outside fenced code. Offsets index `report_text`."""
    return list(_FINDING_RE.finditer(mdfence.mask_fences(report_text)))
_SEV_RE = re.compile(r"\*\*Severity:\*\*\s*([A-Za-z]+)")
#: The finding's own decision site, per the template's `- **Location:**` line.
_LOCATION_RE = re.compile(r"\*\*Location:\*\*\s*(.+)")
_DEFECT_LIST_RE = re.compile(r'"defect"\s*:\s*\[(.*?)\]', re.S)


def parse_defect_ids(tx_notes: str) -> set[str]:
    """The `defect` array from tx-semantics.md's verdict block."""
    m = _DEFECT_LIST_RE.search(tx_notes)
    return set(re.findall(r"TX-\d+", m.group(1))) if m else set()


#: A DEFECT can be legitimately resolved OUTSIDE a `### [F-nnn]` block, and the
#: workflow actually forces it: tx-semantics.md is gated and finalised in
#: phase2c, before phase3 investigates its own TXL leads, so a defect that
#: phase3 then disproves has nowhere to be retracted. The report is the only
#: artifact left that can say so.
#:
#: The bar is the one this module's own TXR-DEFECT-SOFTENED remedy already
#: states -- "a retraction has to clear the bar the finding cleared" -- so a
#: disposition is accepted only when it NAMES the entry, states what happened
#: to it, and cites file:line for the evidence that overturned or bounded it.
#:
#: That distinction is the whole point. The reversal this check was built for
#: read "DENIED — on-chain validation prevents exploitation": a conclusion with
#: no citation, and wrong. A run that writes "DENIED — get_prevtx_output() at
#: core/src/apps/bitcoin/sign_tx/bitcoin.py:809-857 streams the FULL previous
#: transaction and verifies it hashes to claimed prev_hash at line 854" has
#: done the work and shown it. Requiring the citation separates them; requiring
#: a finding block does not.
_DISPOSITION_RE = re.compile(
    r"(?i)\b(?:denied|disproved|disproven|refuted|overturned|retracted|"
    r"withdrawn|merged into|covered by|not reported as a (?:separate )?finding|"
    r"coverage gap|remains open|observation)\b")

#: The paragraph, list item or TABLE ROW the entry id appears in -- enough
#: context to see its disposition and citation, without swallowing the
#: neighbouring entry's.
#:
#: Splitting on table rows is not cosmetic. A markdown table carries no
#: blank lines, so without it a twenty-row tx-semantics table is a single
#: paragraph, and one `denied` in any row would satisfy this check for
#: every entry in the table at once -- the exact cross-contamination
#: TestScopingIsPerParagraph pins for adjacent list items.
_PARA_SPLIT_RE = re.compile(
    r"\n\s*\n|\n(?=\s*[-*]\s)|\n(?=\s*\|)")


#: A DEFECT was established by reading code that does something wrong; it
#: cannot be overturned by failing to find code. seedsigner-stock's report
#: marked TX-19 (locktime never shown) N/A because "nLockTime ... 0 hits —
#: tokens exist only in non-application files" -- the absence IS the defect.
_ABSENCE_REFUTATION_RE = re.compile(
    r"(?i)\b0\s+hits\b|\bno\s+(?:hits|matches)\b|tokens?\s+(?:exist|appear)"
    r"\w*\s+only\b|\bnot\s+(?:found|present)\s+in\b")


def _resolved_outside_findings(report_text: str, tid: str) -> str:
    """The passage resolving `tid` outside any finding block, or ""."""
    for para in _PARA_SPLIT_RE.split(report_text):
        if not re.search(rf"\b{tid}\b", para):
            continue
        if _ABSENCE_REFUTATION_RE.search(para):
            continue
        if _DISPOSITION_RE.search(para) and CITE_RE.search(para):
            return " ".join(para.split())[:200]
    return ""


def _denied_by_absence(report_text: str, tid: str) -> bool:
    """A passage that tries to dispose of `tid` and rests on absence."""
    for para in _PARA_SPLIT_RE.split(report_text):
        if (re.search(rf"\b{tid}\b", para) and _DISPOSITION_RE.search(para)
                and _ABSENCE_REFUTATION_RE.search(para)):
            return True
    return False


#: A report row that relabels a DEFECT. "CLEAN (Info observation)" on krux's
#: TX-19 and "N/A" on seedsigner-stock's both passed: the row named the entry,
#: carried a disposition-ish word and a citation. Relabelling is a stronger
#: act than leaving a defect open, so it needs the strong form: an explicit
#: denial, with file:line, not resting on absence.
_RELABEL_RE = re.compile(
    r"^\|\s*`?(TX-\d+)`?\s*\|\s*\**\s*(CLEAN|N/?A|NOT[ -]APPLICABLE|"
    r"UNVERIFIED)\b(.*)$", re.M | re.I)
_DENIAL_RE = re.compile(
    r"(?i)\b(?:denied|disproved|disproven|refuted|overturned|retracted|"
    r"withdrawn)\b")


def check_defect_relabels(report_text: str, defects: set,
                          artifact: str = "report.md") -> list[Failure]:
    out: list[Failure] = []
    for m in _RELABEL_RE.finditer(report_text):
        tid, label, rest = m.group(1).upper(), m.group(2).upper(), m.group(3)
        if tid not in defects:
            continue
        if (_DENIAL_RE.search(rest) and CITE_RE.search(rest)
                and not _ABSENCE_REFUTATION_RE.search(rest)):
            continue
        out.append(Failure(
            "TXR-DEFECT-RELABELED", "error", "compare", artifact=artifact,
            artifact_line=report_text.count("\n", 0, m.start()) + 1,
            subject=tid, column="verdict",
            message=f"{tid} is a DEFECT in tx-semantics.md but the report's "
                    f"table calls it {label}",
            remedy=(f"keep {tid} as DEFECT and point the row at its finding "
                    f"(or 'remains open: <why>, file:line'), or — if "
                    f"phase 3 overturned it — write 'DENIED — <the code that "
                    f"performs the check>, file:line'. Not finding the code "
                    f"('0 hits', 'tokens only in …') cannot overturn a defect "
                    f"that is itself about missing code."),
            spec_ref="§11"))
    return out


#: A report names the entry a finding answers in TWO places: inside the
#: finding block, and in the findings summary table at the top --
#:
#:     | F-001 | Medium | Confirmed | P-18 | Change output classified for
#:       unscanned accounts within schema range (TX-01) |
#:
#: Scanning only block bodies missed that. trezor-firmware reported TX-01 as
#: F-001 and TX-17 as F-007, each named in the summary row and in the
#: tx-semantics section table but not repeated inside the block, and both
#: were called unreported. The summary table is where a reader looks first;
#: a binding stated there is stated.
_SUMMARY_ROW_RE = re.compile(
    rf"^\|\s*`?({FINDING_ID})`?\s*\|(.+)$", re.M)


def _summary_bindings(report_text: str) -> dict:
    """{F-id: {TX-id, ...}} declared in the findings summary table."""
    out: dict = {}
    for m in _SUMMARY_ROW_RE.finditer(report_text):
        tids = set(re.findall(r"\bTX-\d+\b", m.group(2)))
        if tids:
            out.setdefault(m.group(1), set()).update(tids)
    return out


#: And a THIRD place, running the other way: the report's tx-semantics
#: section keys its table by entry and names the finding in the row --
#:
#:     | TX-19 | DEFECT | psbt.py:1066 | V-PSBT | ... | Leads to F-003. |
#:
#: That is the same statement as a summary row naming (TX-19), written from
#: the other end. passport2 wrote all twenty bindings this way and only this
#: way, and drew seven TXR-DEFECT-UNREPORTED for entries whose findings the
#: report carries at the severities the table gives them. Reading it changes
#: nothing about the bar: the F-id still has to resolve to a real finding
#: with a real severity, and the catalogue floor still applies through it.
_TXROW_RE = re.compile(r"^\|\s*`?(TX-\d+)`?\s*\|(.+)$", re.M)


def _txrow_bindings(report_text: str) -> dict:
    """{F-id: {TX-id, ...}} declared by entry-keyed rows in the report."""
    out: dict = {}
    for m in _TXROW_RE.finditer(report_text):
        for fid in set(re.findall(rf"\b{FINDING_ID}\b", m.group(2))):
            out.setdefault(fid, set()).add(m.group(1))
    return out


def _summary_severities(report_text: str) -> dict:
    """{F-id: severity} from the findings summary table's own column."""
    out: dict = {}
    for m in _SUMMARY_ROW_RE.finditer(report_text):
        cells = [c.strip().strip("`*") for c in m.group(2).split("|")]
        for c in cells[:2]:
            if c.lower() in SEVERITY_RANK:
                out.setdefault(m.group(1), c)
                break
    return out


#: Words that bound an impact rather than assert one. A downgrade below the
#: catalogue floor is accepted only alongside one of these AND a citation --
#: the pairing is the point, since either half alone is how a defect gets
#: talked away.
_BOUNDING_RE = re.compile(
    r"(?i)\b(?:minimal|limited|bounded|no funds? (?:at risk|can be)|not exploitable|no (?:practical|direct) (?:impact|exploit)|information (?:gap|only)|mitigated by|already (?:displayed|shown|verified)|requires physical access|defen[cs]e is effective|informational|cosmetic|theoretical)\b")


def _downgrade_is_argued(body: str) -> bool:
    """Does this block earn a severity below the floor, or just assert one?"""
    if not CITE_RE.search(body):
        return False
    if _BOUNDING_RE.search(body):
        return True
    m = LAYER_BELOW_RE.search(body)
    return bool(m and _words(m.group(1)) >= MIN_LAYER_BELOW_WORDS)


def check_report_against_defects(report_text: str, tx_notes: str,
                                 catalogue: dict, artifact: str = "report.md"
                                 ) -> list[Failure]:
    """A defect established in the gated artifact must survive into the report.

    phase2c gates `tx-semantics.md`; nothing gates the step that turns it into
    `report.md`. On one run the artifact had TX-03 exactly right — verdict
    DEFECT, with an `attacker_capability` describing the splice attack that
    Rashid reported and Trezor fixed in 1.9.1 — and the report then published it
    as "DENIED — on-chain validation prevents exploitation", severity Info. The
    reasoning was wrong (each per-input signature is valid over the amount it
    committed to; the divergence is between displayed fee and real fee, which
    nothing on-chain checks) but the structural problem is worse than the
    reasoning: correct analysis was reversed in the one artifact a reader sees,
    and no gate looked.

    The comparison is against the HIGHEST severity among findings that reference
    the entry, so an entry mentioned in passing by some Info note is not flagged
    while its real finding stands elsewhere.
    """
    failures: list[Failure] = []
    defects = parse_defect_ids(tx_notes)
    if not defects:
        return failures
    failures += check_defect_relabels(report_text, defects, artifact)

    # Split the report into finding blocks once, then index by entry id.
    blocks: list[tuple[str, str, str, int]] = []      # (fid, title, body, line)
    marks = _finding_marks(report_text)
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(report_text)
        body = report_text[m.start():end]
        sev = (_SEV_RE.search(body) or [None, ""])[1]
        line = report_text.count("\n", 0, m.start()) + 1
        blocks.append((m.group(1), sev, body, line))

    bindings = _summary_bindings(report_text)
    for fid, tids in _txrow_bindings(report_text).items():
        bindings.setdefault(fid, set()).update(tids)

    # A finding listed in the summary table but not written up has a
    # stated severity all the same, and REP-FINDINGS-PARTIAL is what
    # says the write-up is missing. Let the row stand in so the floor
    # comparison happens once, in the check that is about severity.
    have = {fid for fid, _, _, _ in blocks}
    for m in _SUMMARY_ROW_RE.finditer(report_text):
        fid = m.group(1)
        if fid in have:
            continue
        sev = _summary_severities(report_text).get(fid, "")
        line = report_text.count(chr(10), 0, m.start()) + 1
        blocks.append((fid, sev, m.group(0), line))
        have.add(fid)

    for tid in sorted(defects):
        floor = (catalogue.get(tid).severity_floor if catalogue.get(tid) else "")
        if not floor:
            continue
        want = SEVERITY_RANK.get(floor.lower())
        if want is None:
            continue
        seen = [(fid, sev, line) for fid, sev, body, line in blocks
                if re.search(rf"\b{tid}\b", body)
                or tid in bindings.get(fid, ())]
        if not seen:
            # An explicit, cited disposition elsewhere in the report is a
            # legitimate answer -- see _resolved_outside_findings.
            if _resolved_outside_findings(report_text, tid):
                continue
            if _denied_by_absence(report_text, tid):
                # Jade wrote "TX-19 | DEFECT — DENIED | … 0 hits for
                # nLockTime" four times running: told only that the entry
                # was unreported, it kept re-wording the same denial.
                failures.append(Failure(
                    "TXR-DEFECT-UNREPORTED", "error", "compare",
                    artifact=artifact, subject=tid,
                    message=f"{tid} is a DEFECT and the report denies it "
                            f"only by not finding code ('0 hits', 'no "
                            f"matches') — that is the defect, not a "
                            f"refutation of it",
                    remedy=f"write {tid} up as a finding (for missing "
                           f"display: Impact misdirect, Medium at most) and "
                           f"point its table row at that finding. Deny it "
                           f"only by citing the code that DOES perform the "
                           f"check, file:line.",
                    spec_ref="§11"))
                continue
            failures.append(Failure(
                # Was advisory, and that is how a report shipped with 14 of
                # them and a Findings section holding nothing but the
                # template placeholder. A defect the gated artifact carries
                # is not optional to report.
                "TXR-DEFECT-UNREPORTED", "error", "compare", artifact=artifact,
                subject=tid,
                message=f"{tid} is a DEFECT in tx-semantics.md but the report "
                        f"neither carries a finding for it nor resolves it "
                        f"with cited evidence",
                remedy=f"report {tid} as a finding, name the finding it was "
                       f"merged into, or state its disposition (denied / "
                       f"merged / coverage gap) WITH the file:line evidence "
                       f"that overturned or bounded it — a retraction has to "
                       f"clear the bar the finding cleared",
                spec_ref="§11"))
            continue
        best = max(seen, key=lambda s: SEVERITY_RANK.get((s[1] or "").lower(), -1))
        got = SEVERITY_RANK.get((best[1] or "").lower(), -1)
        if got < want:
            # A floor says "at least this high unless you show your
            # work". Accept the work when it is shown -- see
            # _downgrade_is_argued -- and keep failing the assertion
            # that is only an assertion.
            # The finding's own Attacker/Impact can cap it below the floor:
            # a catalogue floor is written for the worst case of an entry,
            # the rubric for the case this finding actually traced.
            from .findingrules import ceiling_for
            argued = [b for fid, sev, b, _ in blocks
                      if fid == best[0] and (
                          _downgrade_is_argued(b)
                          or (ceiling_for(b) is not None
                              and ceiling_for(b) < want
                              and got >= ceiling_for(b)))]
            if argued:
                failures.append(Failure(
                    "TXR-DEFECT-DOWNGRADED", "warn", "compare",
                    artifact=artifact, artifact_line=best[2],
                    subject=tid, column="severity",
                    message=(f"{tid} carries a {floor} floor and the "
                             f"report rates it {best[1] or 'no severity'} "
                             f"at {best[0]}, with cited reasoning for the "
                             f"lower rating — accepted, and flagged "
                             f"because it is a disagreement with the "
                             f"catalogue, not agreement with it"),
                    remedy=(f"no action required in the run. For the "
                            f"operator: check {best[0]}'s bounding "
                            f"argument, and if runs keep landing below "
                            f"{floor} on {tid} across targets, the floor "
                            f"is the thing to revisit"),
                    spec_ref="§10 severity floor"))
                continue
            failures.append(Failure(
                "TXR-DEFECT-SOFTENED", "error", "compare", artifact=artifact,
                artifact_line=best[2], subject=tid, column="severity",
                message=f"{tid} is a DEFECT in tx-semantics.md with a "
                        f"{floor} severity floor, but the report's highest "
                        f"treatment is {best[0]} at "
                        f"{best[1] or 'no severity'}",
                remedy=f"restore {tid} to at least {floor}, or — if the "
                       f"analysis in tx-semantics.md is genuinely wrong — "
                       f"correct the entry there first and say in the finding "
                       f"which cited evidence overturned it — or keep the "
                       f"severity and say in the finding what bounds the "
                       f"impact below {floor}, WITH the file:line that "
                       f"shows it. A retraction has to clear the bar the "
                       f"finding cleared.",
                spec_ref="§10 severity floor"))
    return failures


# ------------------------------------------------------- report strengths ----
_CLEAN_LIST_RE = re.compile(r'"clean"\s*:\s*\[(.*?)\]', re.S)
_STRENGTHS_RE = re.compile(r"^##\s+Strengths\s*$", re.M)
_SUBSEC_RE = re.compile(r"^###\s+(Design|Implementation)\s*$", re.M)
#: A table row carrying content — not the header, not the |---| delimiter.
_ROW_RE = re.compile(r"^\|(?!\s*-)(.+)\|\s*$", re.M)


def parse_clean_ids(tx_notes: str) -> set[str]:
    """The `clean` array from tx-semantics.md's verdict block."""
    m = _CLEAN_LIST_RE.search(tx_notes)
    return set(re.findall(r"TX-\d+", m.group(1))) if m else set()


def _strengths_body(report_text: str, masked: bool = False) -> str:
    """The `## Strengths` section, to the next `## ` heading outside a fence.
    masked=True returns it with fenced lines blanked, for row scanning."""
    mask = mdfence.mask_fences(report_text)
    m = _STRENGTHS_RE.search(mask)
    if not m:
        return ""
    nxt = re.search(r"^##\s+\S", mask[m.end():], re.M)
    end = m.end() + nxt.start() if nxt else len(report_text)
    return (mask if masked else report_text)[m.end():end]


def _strengths_rows(report_text: str):
    """-> {'Design'|'Implementation': [(line_no, cells), ...]}."""
    out = {"Design": [], "Implementation": []}
    m = _STRENGTHS_RE.search(mdfence.mask_fences(report_text))
    if not m:
        return out
    body = _strengths_body(report_text, masked=True)
    base = report_text.count("\n", 0, m.end()) + 1
    current = ""
    for i, line in enumerate(body.splitlines(), start=1):
        sub = _SUBSEC_RE.match(line)
        if sub:
            current = sub.group(1)
            continue
        if not current:
            continue
        r = _ROW_RE.match(line)
        if not r:
            continue
        cells = [c.strip() for c in r.group(1).split("|")]
        head = cells[0].lower().strip("* ")
        if head in ("strength", "") or not any(cells):
            continue                      # header row, or an unfilled template
        out[current].append((base + i, cells))
    return out


def check_report_strengths(report_text: str, tx_notes: str,
                           artifact: str = "report.md") -> list[Failure]:
    """The report must say what the target gets right, on the same evidence.

    A reader cannot tell a well-built device from a shallowly-audited one when
    both produce only a list of problems — and the audit already holds the other
    half. Every CLEAN verdict in tx-semantics.md was made to prove itself against
    the TXV-CLEAN-* conjunction, a higher bar than most findings clear, and none
    of it reached the report.

    Symmetric with check_report_against_defects: that one stops the report
    quietly dropping a defect the artifact established, this one stops it
    quietly dropping the best-evidenced positive the audit has.
    """
    failures: list[Failure] = []
    if not _STRENGTHS_RE.search(report_text):
        failures.append(Failure(
            "REP-STRENGTHS-MISSING", "error", "structure", artifact=artifact,
            message="report has no '## Strengths' section",
            remedy="add '## Strengths' with '### Design' and '### Implementation' "
                   "subsections, seeded from the CLEAN verdicts in "
                   "tx-semantics.md and any finding resolved DENIED / MITIGATED "
                   "/ BY DESIGN. An audit that only lists problems cannot "
                   "distinguish a good device from a shallow review.",
            spec_ref="FINDING_TEMPLATE report template"))
        return failures

    rows = _strengths_rows(report_text)
    for kind, entries in rows.items():
        for line_no, cells in entries:
            joined = " ".join(cells)
            if kind == "Implementation" and not CITE_RE.search(joined):
                failures.append(Failure(
                    "REP-STRENGTH-UNCITED", "error", "structure",
                    artifact=artifact, artifact_line=line_no,
                    subject=cells[0][:60],
                    message="implementation strength has no file:line",
                    remedy="cite the site that implements it. An implementation "
                           "strength is a claim about specific lines and is held "
                           "to the rule findings live under; a claim that rests "
                           "on architecture rather than a site belongs under "
                           "'### Design'.",
                    spec_ref="FINDING_TEMPLATE strengths"))
            # The last column is "What it prevents". An entry that never says
            # what would be worse without it is an observation, not a strength.
            impact = cells[-1] if len(cells) >= 2 else ""
            if _words(impact) < 8:
                failures.append(Failure(
                    "REP-STRENGTH-VACUOUS", "warn", "structure",
                    artifact=artifact, artifact_line=line_no,
                    subject=cells[0][:60],
                    message="strength does not say what it prevents",
                    remedy="name the attack it removes or the mistake it avoids. "
                           "'well-structured code' is unfalsifiable; 'a wrong PIN "
                           "does not leak the position of the first mismatched "
                           "digit' is checkable.",
                    spec_ref="FINDING_TEMPLATE strengths"))

    # A strength must not contradict a finding at the same site.
    sites = {}
    marks = _finding_marks(report_text)
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(report_text)
        body = report_text[m.start():end]
        sev = (_SEV_RE.search(body) or [None, ""])[1]
        if SEVERITY_RANK.get(sev.lower(), -1) < SEVERITY_RANK["medium"]:
            continue
        # ONLY the Location field. Scanning the whole block treated every path a
        # finding mentions in passing — remediation snippets, context, related
        # code — as a site the finding calls defective, and on one report that
        # produced 14 contradictions against a single finding whose actual
        # location was a different file entirely.
        loc = _LOCATION_RE.search(body)
        for c in CITE_RE.findall(loc.group(1) if loc else ""):
            sites.setdefault(c, (m.group(1), sev))
    for kind, entries in rows.items():
        for line_no, cells in entries:
            for c in CITE_RE.findall(" ".join(cells)):
                if c in sites:
                    fid, sev = sites[c]
                    # A warning, not an error. One decision site is
                    # legitimately both: specter-diy cites
                    # manager.py:516-520 as TX-01/TX-21 CLEAN (the
                    # byte-for-byte scriptPubKey comparison IS a sound
                    # ownership proof) and TX-20 DEFECT (that same
                    # comparison never decodes the script for CLTV/CSV).
                    # Both are true, and that pairing is §10's binding
                    # and coverage axes -- the defect class this
                    # catalogue exists to find. Blocking on it cost one
                    # run 136 requests and 24m of repairs against a
                    # report that was right.
                    failures.append(Failure(
                        "REP-STRENGTH-CONTRADICTS", "warn", "structure",
                        artifact=artifact, artifact_line=line_no, subject=c,
                        message=f"{c} is claimed as a strength and cited by "
                                f"{fid} ({sev}) as a defect",
                        remedy=f"usually fine and worth one look: a site can "
                               f"bind correctly and still not reach a property, "
                               f"which is the binding/coverage pair in §10. "
                               f"Check the strength and {fid} are about "
                               f"DIFFERENT properties of {c}; if they are about "
                               f"the same one, one of them is wrong.",
                        spec_ref="FINDING_TEMPLATE strengths"))

    # CLEAN entries are the best-evidenced positives the audit produced. Reported
    # as ONE failure listing them: a well-built target has many, and seventeen
    # separate warnings saying the same thing crowd out everything else in the
    # gate text without telling the reader anything the list does not.
    body = _strengths_body(report_text)
    missing = [tid for tid in sorted(parse_clean_ids(tx_notes))
               if not re.search(r"\b" + tid + r"\b", body)]
    if missing:
        failures.append(Failure(
            "REP-STRENGTH-OMITTED", "warn", "structure",
            artifact=artifact, subject=", ".join(missing),
            message=f"{len(missing)} CLEAN verdict(s) in tx-semantics.md appear "
                    f"nowhere in Strengths: {', '.join(missing)}",
            remedy="a CLEAN verdict passed the CLEAN conjunction — cited "
                   "evidence, a bound reference, a total domain. Those are the "
                   "best-evidenced positives the audit has; report them as "
                   "strengths, or say why they do not warrant one.",
            spec_ref="§10"))
    return failures

# ------------------------------------------------ absence claims in findings ---
#: The template's rule, enforced. "Absence of a check in the target is not
#: absence of the check": wallet code delegates sighash selection, nonce
#: generation, signature encoding, PSBT parsing and address derivation to a
#: library or to a confirmation screen, so a finding whose evidence is that the
#: target never does X must say what the layer beneath it does.
#:
#: Enforced for Strengths since the feature landed (REP-STRENGTH-CONTRADICTS)
#: but never for findings, which is the asymmetry this closes. On run 4
#: seedsigner-stock raised a CRITICAL for a multisig descriptor not bound to the
#: device's own key; the mechanism was real, but the finding never mentioned
#: that MultisigWalletDescriptorScreen displays the policy and every cosigner
#: fingerprint for user confirmation before the descriptor is used. A reader
#: cannot calibrate that severity without the other half.
#: Deliberately NOT "any negation". Every security finding is phrased as
#: something not happening, so a general negation regex fired on 22 of 26
#: Medium+ findings across three real reports -- a check that fires on
#: everything carries no information and would only tax the gate.
#:
#: The shape the template actually warns about is narrower: the target never
#: performs a NAMED CHECK. That is the claim a library or a confirmation screen
#: can silently refute, and all three of the false findings that motivated the
#: rule had it ("no sighash validation - 0 hits for SIGHASH", "checksum NOT
#: validated", "no low-S enforcement").
_CHECK_NOUN = (r"check|validat\w*|verif\w*|assert\w*|enforc\w*|compar\w*|"
               r"guard|test|binding|bound|constraint|sanit\w*|whitelist|"
               r"allowlist|bounds check|membership")
ABSENCE_IN_FINDING_RE = re.compile(
    # "no/without/missing <check>"      e.g. "no assertion that input == ..."
    rf"(?i)\b(?:no|without|missing|absent|lacks?|lacking)\s+"
    rf"(?:\w+\s+){{0,2}}(?:{_CHECK_NOUN})\b"
    # "never/does not <check>"          e.g. "never validates the descriptor"
    rf"|\b(?:never|does not|doesn't|do not|don't|fails? to)\s+"
    rf"(?:\w+\s+){{0,2}}(?:{_CHECK_NOUN})\b"
    # "<check> is not performed"
    rf"|\b(?:{_CHECK_NOUN})\s+(?:is|are)\s+(?:not|never)\b"
    # a refuted-absence grep, written the way the tables require it
    rf"|\b0\s+hits\b|\bno\s+(?:hits|matches|occurrences)\b")

#: What answers it. A prose hedge ("however", "but note") is deliberately NOT
#: accepted: every finding contains one, so accepting them would make the check
#: fire on nothing. The template gives this field a name so the answer is
#: findable by a reader, not just present somewhere in the paragraph.
LAYER_BELOW_RE = re.compile(
    r"\*\*(?:Layer below|Downstream check|What the layer below does)\s*:?\*\*"
    r"\s*(.+?)(?=\n\s*\n|\n\*\*|\Z)", re.S)

#: Enough to be an answer rather than a shrug. "n/a" and "none" are legal
#: answers -- the point is to force the LOOK, not to require a mitigation to
#: exist -- but they have to be said with their basis.
MIN_LAYER_BELOW_WORDS = 6


#: The two claims a finding can make about itself. `code-confirmed` says the
#: cited lines say what the finding says they say -- the gates check that.
#: `consequence-traced` says the stated outcome was followed to where it is
#: enforced or defeated. specter-diy's F-007 claimed `Confirmed` while having
#: done only the first: every citation was right and the published miner fee
#: attack could not happen, because the witness_utxo that supplied the
#: unverified amount also forces BIP-143, which commits it.
_STATUS_RE = re.compile(r"(?im)^[-*]?\s*\*\*Status\s*:?\*\*\s*(.+)$")
_TRACED_RE = re.compile(r"(?i)\bconsequence[- ]traced\b")

#: Named so a reader can find the answer, exactly as LAYER_BELOW_RE is.
CONSEQUENCE_TRACE_RE = re.compile(
    r"\*\*(?:Consequence trace|Consequence|Where it is enforced)\s*:?\*\*"
    r"\s*(.+?)(?=\n\s*\n|\n\*\*|\Z)", re.S)

MIN_CONSEQUENCE_WORDS = 6


def check_consequence_claims(report_text: str,
                             artifact: str = "report.md") -> list[Failure]:
    """A finding claiming `consequence-traced` must cite where it traced to.

    Not an attempt to judge the inference -- no gate can. It asks only that
    the stronger of the two self-assessments be accompanied by the file:line
    it rests on, the same bar rule 1a sets for a path. A finding that leaves
    Status at `code-confirmed` is untouched: that is an honest answer and it
    tells a reviewer which findings still need the second hop.
    """
    failures: list[Failure] = []
    marks = _finding_marks(report_text)
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(report_text)
        body = report_text[m.start():end]
        st = _STATUS_RE.search(body)
        if not st or not _TRACED_RE.search(st.group(1)):
            continue                      # weaker claim, or none: not our business
        ans = CONSEQUENCE_TRACE_RE.search(body)
        text = ans.group(1) if ans else ""
        if ans and _words(text) >= MIN_CONSEQUENCE_WORDS and CITE_RE.search(text):
            continue
        why = ("no `**Consequence trace:**` field" if not ans
               else ("it cites no file:line" if _words(text) >= MIN_CONSEQUENCE_WORDS
                     else "it is under %d words" % MIN_CONSEQUENCE_WORDS))
        failures.append(Failure(
            "REP-CONSEQUENCE-UNTRACED", "error", "coherence", artifact=artifact,
            artifact_line=report_text[:m.start()].count(chr(10)) + 1,
            subject=m.group(1),
            message=(f"{m.group(1)} claims Status consequence-traced but "
                     f"{why}"),
            remedy=("either cite where the stated outcome is enforced or "
                    "defeated -- the sighash that commits the value, the "
                    "consensus rule that rejects the spend, the screen the "
                    "user approves -- in a `**Consequence trace:**` field, or "
                    "set Status to `code-confirmed`. The weaker label is free "
                    "and honest; it tells a reviewer this finding still needs "
                    "the second hop."),
            spec_ref="FINDING_TEMPLATE"))
    return failures


def check_finding_absence_claims(report_text: str,
                                 artifact: str = "report.md") -> list[Failure]:
    """A Medium+ finding resting on absence must state what the layer below does.

    Scoped to the fields that carry the CLAIM -- title, Root cause, Trace --
    and not to Remediation or Exploit scenario, which describe what should
    happen rather than what the code does. Scanning the whole block made every
    finding match, because "does not" appears in almost any remediation.
    """
    failures: list[Failure] = []
    marks = _finding_marks(report_text)
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(report_text)
        body = report_text[m.start():end]
        sev = (_SEV_RE.search(body) or [None, ""])[1]
        # NOT gated on severity, deliberately. This checks whether a claim is
        # SOUND -- absence of a check in the target is not absence of the
        # check -- and that reason does not weaken because the finding is
        # Low. A Low finding resting on an unread layer is exactly as likely
        # to be WRONG; it is only cheaper if it is right. Gating a
        # correctness check on an impact estimate also gave severity a second
        # job it should not have: dropping a finding to Low silently bought
        # it an exemption, which is a reason to downgrade that has nothing to
        # do with how bad the defect is.
        #
        # Measured before removing: of 16 Low/Info findings across the fleet,
        # 2 were absence-shaped and BOTH already answered the rule
        # voluntarily (7 of 16 carried the field with nothing requiring it).
        # Cost of decoupling: zero new failures.
        #
        # REP-STRENGTH-CONTRADICTS keeps its Medium+ gate on purpose -- that
        # one asks whether a finding CLAIMS the code is wrong at a site, and
        # an Info note mentioning a file genuinely is not such a claim. The
        # gate there is about the meaning of the finding, not its priority.
        claim = m.group(2) + "\n" + _claim_fields(body)
        if not ABSENCE_IN_FINDING_RE.search(claim):
            continue
        answer = LAYER_BELOW_RE.search(body)
        if answer and _words(answer.group(1)) >= MIN_LAYER_BELOW_WORDS:
            continue
        failures.append(Failure(
            "REP-FINDING-ABSENCE-UNANSWERED", "error", "coherence",
            artifact=artifact, artifact_line=report_text[:m.start()].count("\n") + 1,
            subject=m.group(1),
            message=(f"{m.group(1)} is {sev} and rests on absence "
                     f"(\"{_absence_phrase(claim)}\") but never says what the "
                     f"layer below does"
                     if not answer else
                     f"{m.group(1)} answers the layer below in fewer than "
                     f"{MIN_LAYER_BELOW_WORDS} words"),
            remedy=("add `**Layer below:** <what the library, OS, or "
                    "confirmation screen beneath this code does about it, with "
                    "file:line — or 'nothing: <basis>'>`. Absence of a check in "
                    "the target is not absence of the check; read the layer "
                    "that runs on its behalf before scoring the severity."),
            spec_ref="FINDING_TEMPLATE, absence rule"))
    return failures


#: Only the fields that assert what the code DOES. Remediation says what it
#: should do and Exploit scenario says what an attacker does; both are dense
#: with "does not". Evidence is excluded too -- it is a verbatim code quote,
#: and source is full of `is not None` and identifiers containing `check`,
#: which matched a finding on its own pasted snippet.
_CLAIM_FIELD_RE = re.compile(
    r"\*\*(?:Root cause|Trace / execution path)\s*:?\*\*"
    r"\s*(.+?)(?=\n\s*\*\*[A-Z]|\Z)", re.S)


def _claim_fields(body: str) -> str:
    return "\n".join(m.group(1) for m in _CLAIM_FIELD_RE.finditer(body))


def _absence_phrase(claim: str) -> str:
    """The matched phrase plus a little context, so the message is concrete."""
    m = ABSENCE_IN_FINDING_RE.search(claim)
    if not m:
        return ""
    lo = max(0, m.start() - 30)
    return re.sub(r"\s+", " ", claim[lo:m.end() + 40]).strip()

# ------------------------------------------------------ the report's substance ---
#: A template placeholder is one whole line wrapped in angle brackets, which is
#: how FINDING_TEMPLATE writes every "fill this in" slot. Narrow on purpose:
#: `<stdint.h>` and `Vec<u8>` appear inside real prose and code, and only a line
#: that is ENTIRELY a bracketed instruction is unambiguously unfilled.
PLACEHOLDER_LINE_RE = re.compile(r"^\s*<[^>\n]{10,}>\s*$", re.M)

#: `## Findings` holds `### [F-001] ...` blocks. Anything else -- a summary, a
#: pointer at findings.md, a count -- is not the findings.
#:
#: The negative lookahead is load-bearing. _FINDING_RE accepts `#{2,4}`, so
#: every other check in this module reads a `## [F-005]` heading as a finding;
#: only this one disagreed, because a bare `(?=^##\s)` let a finding's own
#: heading close the section that contains it. passport2 wrote its three
#: umbrella findings at `##` and got "the '## Findings' section contains no
#: '### [F-nnn]' finding blocks" against a section holding three of them --
#: an error naming the opposite of what was wrong, which is why the run spent
#: all eight report retries without converging.
#:
#: Search it on mdfence.mask_fences(), never the raw report. seedsigner-
#: shieldsigner's F-007 quoted a README holding `## Why it exists` in its
#: evidence block; that line ended the section, F-008..F-018 read as missing,
#: and the model -- told only "writes up only 9" -- decided the gate read a
#: character prefix and spent the repair compressing the report.
_FINDINGS_SECTION_RE = re.compile(
    rf"^##\s+Findings\s*$(.*?)(?=^##\s+(?!\[{FINDING_ID}\])|\Z)",
    re.M | re.S)


def _where_missing_went(report_text: str, masked: str, section: re.Match,
                        missing: list[str]) -> str:
    """Say where a 'missing' write-up actually is, when the report has one.

    "writes up only 9" with no location sent shieldsigner's repair after a
    character-window theory. A heading that IS in the file is missing for
    one of two reasons, and both have a one-line fix: it sits inside a code
    fence (an unbalanced ``` above it -- a reader sees it as code too), or
    the section ended above it at a `## ` heading that is not a finding.
    """
    doc = mdfence.split_fences(report_text)
    sec_end = section.end(1)
    end_line = (report_text.count("\n", 0, sec_end) + 1
                if sec_end < len(report_text) else None)
    end_head = (masked[sec_end:].split("\n", 1)[0].strip()[:60]
                if end_line else "")
    notes = []
    for hm in _FINDING_RE.finditer(report_text):
        fid = hm.group(1)
        if fid not in missing:
            continue
        ln = report_text.count("\n", 0, hm.start()) + 1
        fence = doc.fence_at(ln)
        if fence:
            notes.append(f"{fid}'s heading (line {ln}) is inside a code fence "
                         f"opened at line {fence.start}: a ``` above it is "
                         f"unbalanced, so it renders as code")
        elif end_line and hm.start() >= sec_end:
            notes.append(f"{fid} (line {ln}) is written below line {end_line} "
                         f"'{end_head}', where the Findings section ends")
        if len(notes) == 3:
            break
    return ("; " + "; ".join(notes)) if notes else ""


def check_report_substance(report_text: str, notes_dir=None,
                           artifact: str = "report.md") -> list[Failure]:
    """The report must carry its findings, not point at the file that has them.

    seedsigner-stock shipped a report whose entire Findings section was the
    template's own placeholder --

        <full findings from audit-notes/findings.md, reproduced verbatim - see
        that file for complete evidence, traces, remediation>

    -- plus a sentence counting them. findings.md held 23 findings over 65 KB;
    the report reproduced none, and passed with 0 errors. Every check that walks
    findings passed vacuously because there were no findings to walk.

    The gate had made that the cheapest path: it fails on citation errors, and a
    report that cites nothing has none.
    """
    failures: list[Failure] = []
    # Every pattern below runs on the fence mask: a `## ` line quoted in an
    # evidence block is code, not a heading (see mdfence.mask_fences).
    masked = mdfence.mask_fences(report_text)
    m = _FINDINGS_SECTION_RE.search(masked)
    if not m:
        failures.append(Failure(
            "REP-FINDINGS-EMPTY", "error", "coherence", artifact=artifact,
            subject="## Findings",
            message="the report has no '## Findings' section",
            remedy="reproduce every confirmed finding from findings.md, in "
                   "severity order, using the finding template",
            spec_ref="FINDING_TEMPLATE"))
        return failures

    body, start = m.group(1), m.start(1)     # masked: headings only
    n_blocks = len(_FINDING_RE.findall(body))
    if n_blocks == 0:
        have = ""
        if notes_dir:
            fp = Path(notes_dir) / "findings.md"
            if fp.is_file():
                txt = fp.read_text(encoding="utf-8", errors="replace")
                n = len(re.findall(rf"^#{{2,4}}\s*\[{FINDING_ID}\]",
                                   mdfence.mask_fences(txt), re.M))
                if n:
                    have = (f" findings.md holds {n} finding(s) over "
                            f"{len(txt):,} chars")
        failures.append(Failure(
            "REP-FINDINGS-EMPTY", "error", "coherence", artifact=artifact,
            artifact_line=report_text[:start].count("\n") + 1,
            subject="## Findings",
            message=("the '## Findings' section contains no '### [F-nnn]' "
                     "finding blocks" + (";" + have if have else "")),
            remedy="reproduce each finding IN the report -- id, severity, "
                   "location, evidence quote, trace, root cause, remediation. "
                   "A pointer at findings.md is not a report; the reader of "
                   "this file has only this file.",
            spec_ref="FINDING_TEMPLATE"))

    #: Delegating SOME findings reads the same to a reader as delegating all
    #: of them: passport2's section carried F-005, F-006 and F-012 in full and
    #: sent the other eleven to findings.md by reference. Whether that is one
    #: finding short or all of them is a matter of degree, and the reader of
    #: report.md still has only report.md.
    if n_blocks:
        listed = {m.group(1) for m in _SUMMARY_ROW_RE.finditer(masked)}
        carried = {m.group(1) for m in _FINDING_RE.finditer(body)}
        # FINDING_ID admits F-U1 and F-UF-3, not only F-007 (ERA-firmware-p's
        # report used F-U1..F-U5 and an int() key crashed phase 5): sort by
        # the digit runs, which re.split puts at the odd positions
        missing = sorted(listed - carried,
                         key=lambda f: [int(p) if i % 2 else p
                                        for i, p in enumerate(re.split(r"(\d+)", f))])
        if missing:
            shown = ", ".join(missing[:8])
            more = f" (+{len(missing) - 8} more)" if len(missing) > 8 else ""
            failures.append(Failure(
                "REP-FINDINGS-PARTIAL", "error", "coherence",
                artifact=artifact,
                artifact_line=report_text[:start].count("\n") + 1,
                subject=f"{len(missing)} of {len(listed)} summarised findings",
                message=(f"the summary table lists {len(listed)} findings but "
                         f"the Findings section writes up only "
                         f"{len(carried)}; missing: {shown}{more}"
                         + _where_missing_went(report_text, masked, m,
                                               missing)),
                remedy="reproduce every finding named in the summary table IN "
                       "this file -- id, severity, location, evidence quote, "
                       "trace, root cause, remediation. A row in a table is a "
                       "title, not a write-up, and a pointer at findings.md is "
                       "not a report.",
                spec_ref="FINDING_TEMPLATE"))

    for ph in PLACEHOLDER_LINE_RE.finditer(masked):
        failures.append(Failure(
            "REP-PLACEHOLDER-UNFILLED", "error", "coherence", artifact=artifact,
            artifact_line=report_text[:ph.start()].count("\n") + 1,
            subject=ph.group(0).strip()[:60],
            message="a template placeholder was left unfilled",
            remedy="replace the bracketed instruction with the content it asks "
                   "for, or delete the line if the section does not apply",
            spec_ref="FINDING_TEMPLATE"))
    return failures
