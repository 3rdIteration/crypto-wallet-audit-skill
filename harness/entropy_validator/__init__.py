"""entropy_validator — post-processing validator for audit-notes/entropy.md.

Runs after the agent emits entropy.md and before a report is accepted. The
spec (reference/ENTROPY_TAXONOMY.md §9/§11) is parsed as the single source of
truth; Provenance is injected, never resolved inside validate_*.

Public API:
    resolve_provenance(repo) -> Provenance      (raises ProvenanceError)
    validate_entropy(notes, repo, skill_root, prov, cfg) -> Result
    validate_report(report, repo, skill_root, prov, cfg) -> Result
    validate_findings(findings_text) -> Result
    validate_freeform(text, repo, prov, cfg) -> Result
    extract_comparison_row(doc) -> dict | None
"""

from .compare import extract_comparison_row
from .provenance import ProvenanceError, resolve_provenance
from .records import (SCHEMA, VALIDATOR_VERSION, Failure, Provenance, Result,
                      build_run_meta, write_record)
from .structure import (validate_entropy, validate_findings, validate_freeform,
                        validate_report)
from .txsemantics import fill_missing_lead, validate_txsemantics

__all__ = [
    "Failure", "Provenance", "ProvenanceError", "Result", "SCHEMA",
    "VALIDATOR_VERSION", "build_run_meta", "extract_comparison_row",
    "resolve_provenance", "validate_entropy", "validate_findings",
    "validate_freeform", "validate_report",
    "fill_missing_lead", "validate_txsemantics", "write_record",
]
