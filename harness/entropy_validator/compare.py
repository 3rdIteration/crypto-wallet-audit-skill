"""Per-model comparison row: extract, vocab-check, consistency vs derived.

Rows are models, not vendors (FM-X2): the chain can differ per board or build
target, so a vendor-level row is meaningless. The source SET is emitted, not a
count. release_runner aggregates these across worktrees.
"""

from __future__ import annotations

import json
import re

from .mdfence import FencedDoc
from .records import Failure
from .taxonomy import COMBINERS, squash, vocab_token

VISIBILITY = {"open", "partial", "closed"}
SOURCE_SET_RE = re.compile(r"^[MOAT](-[A-Za-z0-9]+)?$")


def json_block_under(doc: FencedDoc, section_prefix: str):
    """The ```json fence under a ## section -> (obj|None, fence_start_line).
    A JSON parse failure yields {"__parse_error__": ...}."""
    p = squash(section_prefix)
    section_at = ""
    for r in doc.regions:
        if r.kind == "text":
            for ln in range(r.start, r.end + 1):
                h = re.match(r"^##\s+(.*)$", doc.lines[ln - 1])
                if h:
                    section_at = h.group(1).strip()
            continue
        if not squash(section_at).startswith(p):
            continue
        body = "\n".join(l for _, l in doc.fence_body(r))
        try:
            return json.loads(body), r.start
        except json.JSONDecodeError as e:
            return {"__parse_error__": str(e)}, r.start
    return None, 0


def extract_comparison_row(doc: FencedDoc):
    """-> (row_dict | None, fence_line)."""
    obj, line = json_block_under(doc, "Comparison row")
    if isinstance(obj, dict) and "__parse_error__" not in obj:
        return obj, line
    return None, line


def extract_and_check(doc: FencedDoc, narrowest: dict | None,
                      artifact: str) -> tuple[dict | None, list[Failure]]:
    failures: list[Failure] = []
    obj, line = json_block_under(doc, "Comparison row")
    if obj is None:
        failures.append(Failure(
            "CMP-PARSE", "warn", "compare", artifact=artifact,
            section="Comparison row",
            message="no parseable comparison-row JSON block found",
            remedy="emit the '## Comparison row' ```json block per §11",
            spec_ref="§11"))
        return None, failures
    if "__parse_error__" in obj:
        failures.append(Failure(
            "CMP-PARSE", "warn", "compare", artifact=artifact,
            artifact_line=line, section="Comparison row",
            message="comparison-row JSON does not parse: "
                    + obj["__parse_error__"][:120],
            remedy="emit valid JSON per §11", spec_ref="§11"))
        return None, failures

    # vocab_token here too — the comparison row is model-written JSON, and a
    # decorated value is the shape that has cost five multi-attempt failures.
    comb = vocab_token(str(obj.get("combiner", "")), upper=True,
                       vocab=COMBINERS)
    if comb and comb not in COMBINERS:
        failures.append(Failure(
            "CMP-VOCAB", "warn", "compare", artifact=artifact,
            artifact_line=line, column="combiner", subject=comb,
            message=f"comparison combiner '{comb}' not in the closed set",
            remedy="combiner ∈ " + "/".join(sorted(COMBINERS)),
            spec_ref="§11"))
    vis = vocab_token(str(obj.get("source_visibility", "")),
                      vocab=VISIBILITY)
    if vis and vis not in VISIBILITY:
        failures.append(Failure(
            "CMP-VOCAB", "warn", "compare", artifact=artifact,
            artifact_line=line, column="source_visibility", subject=vis,
            message=f"source_visibility '{vis}' not in open|partial|closed",
            remedy="fix the vocabulary", spec_ref="§11"))
    for key in ("default_seed_sources", "best_achievable_sources"):
        for s in obj.get(key, []) or []:
            if not SOURCE_SET_RE.match(str(s)):
                failures.append(Failure(
                    "CMP-VOCAB", "warn", "compare", artifact=artifact,
                    artifact_line=line, column=key, subject=str(s),
                    message=f"source id '{s}' is not a layer tag like "
                            "M / M-SE / T",
                    remedy="emit the source SET as layer tags",
                    spec_ref="§11"))
    nh = obj.get("narrowest_hop_bits")
    if narrowest and isinstance(nh, int) and nh != narrowest["bits"]:
        failures.append(Failure(
            "CMP-NARROWEST-DISAGREE", "warn", "compare", artifact=artifact,
            artifact_line=line, column="narrowest_hop_bits",
            subject=f"row {nh} vs derived {narrowest['bits']}",
            message=f"comparison row narrowest_hop_bits={nh} but chain "
                    f"tables derive {narrowest['bits']}",
            remedy="reconcile the comparison row with the chain tables",
            spec_ref="§11"))
    return obj, failures


def write_comparison_artifact(row: dict, path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(row, indent=2), encoding="utf-8")
