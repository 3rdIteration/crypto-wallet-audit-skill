"""Failure / Result / Provenance dataclasses, JSON writer, gate-text renderer.

One record per validation run:
  - audit-notes/entropy-validation.json  (latest, overwritten)
  - audit-notes/harness-log/entropy-validation.jsonl (appended per attempt,
    so convergence of repairs is visible)
  - audit-notes/report-validation.json   (report subset)
  - audit-notes/entropy-comparison.json  (per-model comparison row)

`fingerprint` = sha1(id|artifact|subject|row|column) — stable across attempts
(distinguishes "not repaired" from "new failure introduced by the repair") and
across targets (counts how often a check fires over a device fleet).
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path

VALIDATOR_VERSION = "1.0.0"
SCHEMA = "entropy-validation/1"

# gate_text ranking: parse -> shape -> citation -> coherence -> rest
_CLASS_RANK = {"parse": 0, "shape": 1, "citation": 2, "coherence": 3}
GATE_TEXT_MAX_FAILURES = 12
# Each failure now carries the verbatim line to edit, which roughly doubles its
# length. 2500 would have cut the list to ~6 items and sent the model hunting
# for the rest — the behaviour the anchors exist to remove. This is still far
# cheaper than the document rewrites the repair loop used to perform.
GATE_TEXT_MAX_CHARS = 6000


@dataclass
class Failure:
    id: str
    severity: str                     # "error" | "warn"
    cls: str                          # parse|shape|columns|citation|coherence|width|
                                      # mixing|structure|catalogue|accounting|
                                      # provenance|compare
    artifact: str = "entropy.md"
    artifact_line: int = 0
    section: str = ""
    table: str = ""
    row: int = 0
    column: str = ""
    subject: str = ""
    message: str = ""
    remedy: str = ""
    spec_ref: str = ""
    # Verbatim text of the offending line, filled in centrally by
    # Result.attach_anchors(). Line numbers go stale the moment the model makes
    # its first edit — everything below shifts — so a run spent ~20 shell calls
    # re-reading 'NR==130' to find a row that had already moved. The anchor is
    # something it can paste straight into edit_note as old_string.
    anchor: str = ""
    extra: dict = field(default_factory=dict)
    fingerprint: str = ""

    def __post_init__(self):
        if not self.fingerprint:
            raw = f"{self.id}|{self.artifact}|{self.subject}|{self.row}|{self.column}"
            self.fingerprint = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]

    def to_json(self) -> dict:
        d = {"id": self.id, "severity": self.severity, "class": self.cls,
             "artifact": self.artifact, "artifact_line": self.artifact_line,
             "section": self.section, "table": self.table, "row": self.row,
             "column": self.column, "subject": self.subject,
             "message": self.message, "remedy": self.remedy,
             "spec_ref": self.spec_ref, "anchor": self.anchor,
             "extra": self.extra, "fingerprint": self.fingerprint}
        return d


@dataclass
class Provenance:
    """Resolved once per run by provenance.resolve_provenance and INJECTED into
    validate_* — never resolved inside them (tests construct it literally)."""
    sha: str
    date: str = ""
    origin: str = ""
    dirty: bool = False
    exemptions: list[str] = field(default_factory=list)
    empty_submodules: list[str] = field(default_factory=list)


class ProvenanceError(RuntimeError):
    pass


@dataclass
class Result:
    failures: list[Failure] = field(default_factory=list)
    derived: dict = field(default_factory=dict)
    run: dict = field(default_factory=dict)
    taxonomy_sha256: str = ""
    # Which artifact this result describes. Defaults keep the entropy behaviour
    # byte-identical; the tx-semantics validator passes its own pair.
    schema: str = SCHEMA
    label: str = "entropy validator"
    record_name: str = "entropy-validation.json"

    @property
    def ok(self) -> bool:
        return not any(f.severity == "error" for f in self.failures)

    def counts(self) -> dict:
        return {"error": sum(1 for f in self.failures if f.severity == "error"),
                "warn": sum(1 for f in self.failures if f.severity == "warn")}

    def add(self, failure: Failure):
        self.failures.append(failure)

    ANCHOR_MAX = 220

    def attach_anchors(self, text: str) -> None:
        """Quote each failure's offending line so a repair has a stable handle.

        The gate reports 'L130'; the model's first edit shifts every line after
        it, and the rest of the list is then pointing at the wrong rows. Giving
        it the line's text instead means the remedy can be applied with
        edit_note directly, in any order, with no re-reading.
        """
        lines = text.splitlines()
        for f in self.failures:
            n = f.artifact_line
            if f.anchor or not (1 <= n <= len(lines)):
                continue
            raw = lines[n - 1].rstrip()
            if not raw.strip():
                continue
            f.anchor = (raw if len(raw) <= self.ANCHOR_MAX
                        else raw[:self.ANCHOR_MAX] + " …<line continues; "
                                                     "read_note for the rest>")

    def gate_text(self) -> str:
        """Compact, ranked failure list for the corrective re-prompt."""
        if self.ok and not self.failures:
            return f"{self.label}: clean"
        # Severity outranks class. It used to be the other way round, and on one
        # run a phase's single blocking error sorted 84th behind 83 citation
        # warnings — outside the shown window entirely. The model spent two
        # whole attempts diligently repairing advisory findings while the gate
        # stayed shut on something it had never been shown.
        ranked = sorted(
            self.failures,
            key=lambda f: (0 if f.severity == "error" else 1,
                           _CLASS_RANK.get(f.cls, 4),
                           f.artifact_line, f.id))
        n_err, n_warn = self.counts()["error"], self.counts()["warn"]
        lines = [f"{self.label}: {n_err} error(s), {n_warn} warning(s)"]
        if n_err and n_warn:
            lines.append(f"Only the {n_err} error(s) block this gate; lines "
                         f"marked (warn) are advisory — fix them if the repair "
                         f"is obvious, but never at the cost of an error.")
        shown = 0
        for f in ranked:
            if shown >= GATE_TEXT_MAX_FAILURES:
                left = ranked[shown:]
                n_e = sum(1 for f in left if f.severity == "error")
                lines.append(f"... +{len(left)} more ({n_e} error(s)) "
                             f"(see audit-notes/{self.record_name})")
                break
            loc = f" L{f.artifact_line}" if f.artifact_line else ""
            tag = "" if f.severity == "error" else " (warn)"
            lines.append(f"- [{f.id}]{tag}{loc} {f.message}"
                         + (f" Remedy: {f.remedy}" if f.remedy else ""))
            if f.anchor:
                # Line numbers shift as soon as one edit lands; this does not.
                lines.append(f"  edit this line: {f.anchor}")
            shown += 1
        text = "\n".join(lines)
        if len(text) > GATE_TEXT_MAX_CHARS:
            text = text[:GATE_TEXT_MAX_CHARS - 40] + "\n[... gate text capped]"
        return text

    def to_record(self) -> dict:
        return {"schema": self.schema,
                "run": self.run,
                "ok": self.ok,
                "counts": self.counts(),
                "derived": self.derived,
                "failures": [f.to_json() for f in self.failures]}


def build_run_meta(target: str, repo_path: str, prov: Provenance, module: str = "",
                   model: str = "", phase: str = "", attempt: int = 0,
                   taxonomy_sha256: str = "") -> dict:
    return {"target": target, "repo_path": str(repo_path),
            "commit": prov.sha, "commit_date": prov.date, "origin": prov.origin,
            "dirty": prov.dirty, "module": module, "model": model,
            "phase": phase, "attempt": attempt,
            "validator_version": VALIDATOR_VERSION,
            "taxonomy_sha256": taxonomy_sha256,
            "generated": time.strftime("%Y-%m-%d %H:%M:%S")}


def write_record(res: Result, latest_path: Path, jsonl_path: Path | None = None):
    latest_path.parent.mkdir(parents=True, exist_ok=True)
    latest_path.write_text(json.dumps(res.to_record(), indent=2), encoding="utf-8")
    if jsonl_path is not None:
        jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        with open(jsonl_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(res.to_record()) + "\n")
