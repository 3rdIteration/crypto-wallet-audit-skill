"""CLI: python -m entropy_validator --repo … --notes … [--json out]

--notes accepts either the entropy.md file itself or the notes directory that
contains it. Exit 0 = clean (warnings allowed), 1 = errors, 4 = provenance
could not be resolved.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .provenance import ProvenanceError, resolve_provenance
from .records import build_run_meta, write_record
from .structure import validate_entropy, validate_report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="entropy_validator",
                                 description="validate audit-notes/entropy.md "
                                             "against the pinned tree")
    ap.add_argument("--repo", required=True, help="target repo (worktree)")
    ap.add_argument("--notes", required=True,
                    help="entropy.md path, or the audit-notes directory")
    ap.add_argument("--skill-root", default=str(Path(__file__).resolve().parents[2]),
                    help="repo root containing reference/ENTROPY_TAXONOMY.md")
    ap.add_argument("--json", help="record output path (default: alongside notes)")
    ap.add_argument("--allow-dirty", action="store_true")
    ap.add_argument("--allow-no-remote", action="store_true")
    ap.add_argument("--citation-max", type=int, default=400)
    ap.add_argument("--tool-output-unicode", action="store_true",
                    help="the run had tool_output_ascii false: compare quotes against "
                         "unmasked text")
    args = ap.parse_args(argv)
    from .textsafety import set_ascii_only
    set_ascii_only(not args.tool_output_unicode)

    repo = Path(args.repo).resolve()
    notes = Path(args.notes).resolve()
    notes_dir = notes if notes.is_dir() else notes.parent
    entropy_md = notes / "entropy.md" if notes.is_dir() else notes
    if not entropy_md.exists():
        print(f"no entropy.md at {entropy_md}")
        return 1

    try:
        prov = resolve_provenance(repo, allow_dirty=args.allow_dirty,
                                  allow_no_remote=args.allow_no_remote)
    except ProvenanceError as e:
        print(f"[provenance] {e}")
        return 4

    cfg = {"citation_max": args.citation_max, "phase": "cli"}
    run = build_run_meta(target=repo.name, repo_path=str(repo), prov=prov,
                         phase="cli")
    res = validate_entropy(entropy_md, repo, args.skill_root, prov, cfg,
                           run_meta=run)
    out = Path(args.json) if args.json else notes_dir / "entropy-validation.json"
    write_record(res, out)
    print(res.gate_text())
    print(f"record written to {out}")

    report_md = notes_dir / "report.md"
    rc = 0 if res.ok else 1
    if report_md.exists():
        rres = validate_report(report_md, repo, args.skill_root, prov, cfg,
                               run_meta=build_run_meta(target=repo.name,
                                                       repo_path=str(repo),
                                                       prov=prov,
                                                       phase="cli-report"))
        write_record(rres, notes_dir / "report-validation.json")
        print("\nreport.md subset:")
        print(rres.gate_text())
    return rc


if __name__ == "__main__":
    sys.exit(main())
