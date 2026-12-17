#!/usr/bin/env python3
"""Build the defect atlas: every security-relevant commit of the audited
wallets (checkouts in $WALLET_TARGETS_DIR), with a defect class, the rule of this skill that should
catch it, and whether that rule does.

Input is the per-commit verdict dataset ($ATLAS_DATASET_DIR), which
adjudicated all 58,600 commits of the 23 repos. Git is only read.

    python atlas/build.py enrich      # rows + git facts -> atlas/work/enriched.jsonl
    python atlas/build.py batches     # fix/hardening rows -> atlas/work/batches/NNN.jsonl
    python atlas/build.py merge       # labels + keyword rows -> atlas/defects.jsonl
    python atlas/build.py render      # defects.jsonl -> COVERAGE.md, DEFECT_ATLAS.md, WILD_DEFECTS.md

Labels for SECURITY-FIX and HARDENING rows come from atlas/labels/*.jsonl,
written by labelling agents from the batch files (see atlas/README.md).
SUPPLY-CHAIN and POLICY-SECURITY-DOCS rows are labelled here by keyword.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

csv.field_size_limit(10**9)
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
WORK = HERE / "work"
# Local inputs, outside the repo: set these to where your copies live.
DATASET = Path(os.environ.get("ATLAS_DATASET_DIR", "audit-dataset"))
TARGETS = Path(os.environ.get("WALLET_TARGETS_DIR", "targets"))
CODEX = Path(os.environ.get("ATLAS_CODEX_CSV", "codex-review/all-commits.csv"))
SCORECARD = ROOT / "scorecard" / "items.json"
TAXONOMY = json.loads((HERE / "taxonomy.json").read_text(encoding="utf-8"))

LABELLED = {"SECURITY-FIX", "HARDENING"}
BATCH_SIZE = 100

LANG = [(r"\.(c|h|cc|cpp|hpp|s|S)$", "c"), (r"\.rs$", "rust"), (r"\.py$", "python"),
        (r"\.(java|kt)$", "java"), (r"\.(js|ts|tsx|jsx|mjs)$", "js"),
        (r"(Makefile|\.mk|CMakeLists\.txt|\.cmake|Dockerfile|\.ya?ml|\.sh|\.nix|build\.rs|"
         r"Cargo\.toml|package\.json|requirements.*\.txt|pyproject\.toml|poetry\.lock|\.gitmodules)$", "build")]
DOCS = re.compile(r"(^|/)(docs?)/|\.(md|txt|rst|po|pot)$|CHANGELOG", re.I)
TESTS = re.compile(r"(^|/)(tests?|testing|fixtures?|unittests?)/|_test\.|test_", re.I)


def git(repo, *a, stdin=None):
    return subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "protocol.allow=never",
                           "-C", str(repo), *a], capture_output=True, text=True, input=stdin,
                          encoding="utf-8", errors="replace")


def lang_of(path):
    for pat, lang in LANG:
        if re.search(pat, path):
            return lang
    return None


def first_release(repo):
    """Committer date of the oldest version-looking tag: commits before it never shipped."""
    out = git(repo, "for-each-ref", "--sort=creatordate", "--format=%(refname:short)|%(creatordate:short)",
              "refs/tags").stdout.splitlines()
    for line in out:
        name, _, date = line.partition("|")
        if re.search(r"\d+\.\d+", name) and not re.search(r"test|rc|alpha|beta|dev", name, re.I):
            return date
    return None


def git_facts(repo, shorts):
    """short hash -> {sha, subject, files, numstat} for one repo, two git calls."""
    res = git(repo, "cat-file", "--batch-check=%(objectname) %(objecttype)",
              stdin="".join(f"{s}^{{commit}}\n" for s in shorts))
    shas = {}
    for s, line in zip(shorts, res.stdout.splitlines()):
        parts = line.split()
        if len(parts) == 2 and parts[1] == "commit":
            shas[s] = parts[0]
    facts = {}
    want = sorted(set(shas.values()))
    # --first-parent diff for merges keeps a carrier's own changes only
    log = git(repo, "log", "--no-walk=unsorted", "--stdin", "--first-parent", "-m", "--numstat",
              "--format=\x1e%H\x1f%P\x1f%s", stdin="\n".join(want) + "\n").stdout
    for block in log.split("\x1e")[1:]:
        head, _, body = block.partition("\n")
        sha, parents, subject = (head.split("\x1f") + ["", ""])[:3]
        if sha in facts:
            continue
        files, add, dele = [], 0, 0
        for ln in body.splitlines():
            p = ln.split("\t")
            if len(p) == 3:
                files.append(p[2])
                add += int(p[0]) if p[0].isdigit() else 0
                dele += int(p[1]) if p[1].isdigit() else 0
        facts[sha] = {"sha": sha, "parent": (parents.split() or [None])[0], "subject": subject,
                      "files": files, "added": add, "deleted": dele}
    return {s: facts.get(sha) for s, sha in shas.items()}


def enrich(args):
    rows = list(csv.DictReader(open(DATASET / "flagged-commits.csv", encoding="utf-8")))
    sc = json.loads(SCORECARD.read_text(encoding="utf-8"))
    sc_by_sha = {fc["commit"]: it["id"] for it in sc["items"] for fc in it["fix_commits"]}
    signals = {}
    if CODEX.exists():
        for r in csv.DictReader(open(CODEX, encoding="utf-8-sig")):
            if r["security_signals"]:
                signals[r["commit_id"]] = r["security_signals"]
    by_repo = defaultdict(list)
    for r in rows:
        by_repo[r["repo"]].append(r)
    out, missing = [], 0
    for repo, rs in sorted(by_repo.items()):
        path = TARGETS / repo
        release = first_release(path)
        facts = git_facts(path, [r["commit"] for r in rs])
        for r in rs:
            f = facts.get(r["commit"])
            if not f:
                missing += 1
                print(f"unresolved: {repo} {r['commit']}", file=sys.stderr)
                continue
            files = f["files"]
            code = [p for p in files if not DOCS.search(p) and not TESTS.search(p)]
            langs = Counter(filter(None, (lang_of(p) for p in code)))
            out.append({
                "repo": repo, "commit": f["sha"], "short": r["commit"], "date": r["date"],
                "year": int(r["year"]), "verdict": r["category"], "weakening": r["weakening"] == "yes",
                "rationale": r["rationale"], "subject": f["subject"], "parent": f["parent"],
                "files": files[:40], "n_files": len(files), "code_files": code[:40],
                "lang": langs.most_common(1)[0][0] if langs else None,
                "added": f["added"], "deleted": f["deleted"],
                "pre_release": bool(release and r["date"] < release),
                "scorecard_item": sc_by_sha.get(f["sha"]),
                "codex_signals": signals.get(f["sha"]),
                "source_pass": r["source_pass"],
            })
    out.sort(key=lambda d: (d["repo"], d["date"], d["commit"]))
    WORK.mkdir(exist_ok=True)
    with open(WORK / "enriched.jsonl", "w", encoding="utf-8", newline="\n") as fh:
        for d in out:
            fh.write(json.dumps(d, ensure_ascii=True) + "\n")
    print(f"{len(out)} rows enriched, {missing} unresolved;",
          dict(Counter(d["verdict"] for d in out)))


def load(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(ln) for ln in fh if ln.strip()]


def batches(args):
    rows = [d for d in load(WORK / "enriched.jsonl") if d["verdict"] in LABELLED]
    done = set()
    for p in (HERE / "labels").glob("*.jsonl"):
        done |= {d["commit"] for d in load(p)}
    todo = [d for d in rows if d["commit"] not in done]
    if args.sample:
        import random
        random.Random(args.seed).shuffle(todo)
        todo = todo[:args.sample]
    bdir = WORK / "batches"
    bdir.mkdir(parents=True, exist_ok=True)
    for old in bdir.glob("*.jsonl"):
        old.unlink()
    keep = ("repo", "commit", "short", "date", "verdict", "weakening", "rationale", "subject",
            "code_files", "lang", "added", "deleted", "codex_signals")
    n = 0
    for i in range(0, len(todo), args.size):
        n += 1
        with open(bdir / f"{args.prefix}{n:03d}.jsonl", "w", encoding="utf-8", newline="\n") as fh:
            for d in todo[i:i + args.size]:
                d = {k: d[k] for k in keep}
                d["code_files"] = d["code_files"][:12]
                fh.write(json.dumps(d, ensure_ascii=True) + "\n")
    print(f"{len(rows)} fix/hardening rows, {len(done)} already labelled, {len(todo)} in {n} batches")


# SUPPLY-CHAIN rows, first match wins: (shape, rule, coverage)
SUPPLY = [
    (r"secret|gitleaks|credential|private key|signing key", "secret-in-tree", "P-15.secret-in-tree", "covered"),
    (r"submodule|vendor|snapshot import|import of|upstream|fork of", "submodule-or-vendored", "P-02.submodule-fallback", "out-of-scope"),
    (r"reproduc|deterministic build|bit-for-bit", "reproducible-build", "P-15.toolchain", "partial"),
    (r"gpg|signature|signed|signing|verif|attest|checksum|--require-hashes|hash-pin", "release-signing-or-verify", "P-15.release-verify", "covered"),
    (r"docker|toolchain|compiler|rustc|gcc|nix|\bpin(s|ned|ning)?\b|sdk version|esp-idf", "toolchain-or-image-pin", "P-15.toolchain", "covered"),
    (r"permission|workflow|github action|\bci\b|actions/|token", "ci-workflow-permissions", "P-15.unverified-fetch", "partial"),
    (r"#if|macro|config|flag|define|build option|cflags|rustflags", "build-config-guard", "P-01.dead-guard", "partial"),
    (r"release|publish|artifact|binar(y|ies)|changelog", "release-publication", None, "n/a"),
]


def keyword_label(d):
    """Labels for the rows no agent reads: SUPPLY-CHAIN and POLICY-SECURITY-DOCS."""
    t = f"{d['rationale']} {d['subject']}".lower()
    if d["verdict"] == "POLICY-SECURITY-DOCS":
        false_claim = re.search(r"\b(false(ly)?|wrong(ly)?|incorrect(ly)?|mislead\w*|inaccura\w*|stale|outdated)\b",
                                d["rationale"].lower())
        return {"category": "security-claims", "shape": "docs-claim-false" if false_claim else "docs-policy",
                "rule_refs": ["P-18.false-claims"] if false_claim else [],
                "coverage": "partial" if false_claim else "n/a", "detect_via": "phase" if false_claim else "none",
                "sweep": None, "defect": bool(false_claim), "labeller": "keyword"}
    for pat, shape, rule, cov in SUPPLY:
        if re.search(pat, t):
            break
    else:
        shape, rule, cov = "dependency-bump", "P-15.vendor-blackbox", "out-of-scope"
    return {"category": "release-supply-chain", "shape": shape, "rule_refs": [rule] if rule else [], "coverage": cov,
            "detect_via": "sweep" if cov == "covered" else "none", "sweep": "SW-15" if cov == "covered" else None,
            "defect": False, "labeller": "keyword"}


def scope_of(row):
    """'non-bitcoin' for another chain's protocol semantics (taxonomy.json scope), else 'in'."""
    sc = TAXONOMY["scope"]
    if row.get("category") in sc["non_bitcoin_categories"]:
        return "non-bitcoin"
    text = " ".join(str(row.get(k) or "") for k in ("mechanism", "subject", "title"))
    if row.get("category") in sc["semantic_categories"] and re.search(sc["non_bitcoin_pattern"], text, re.I):
        return "non-bitcoin"
    return "in"


def merge(args):
    rows = load(WORK / "enriched.jsonl")
    labels = {}
    for p in sorted((HERE / "labels").glob("*.jsonl")):
        for d in load(p):
            d["labeller"] = d.get("labeller") or f"agent:{p.stem}"
            labels.setdefault(d["commit"], d)  # second-opinion labels live in labels/check/, unread here
    keep = ("repo", "commit", "short", "date", "year", "verdict", "weakening", "rationale", "subject",
            "code_files", "lang", "added", "deleted", "pre_release", "scorecard_item")
    out, unlabelled = [], 0
    for d in rows:
        lab = labels.get(d["commit"]) if d["verdict"] in LABELLED else keyword_label(d)
        if lab is None:
            unlabelled += 1
            continue
        row = {"id": f"{d['repo']}@{d['short']}", "source": "commit", **{k: d[k] for k in keep}}
        row["code_files"] = row["code_files"][:12]
        for k in ("category", "shape", "rule_refs", "coverage", "detect_via", "sweep", "mechanism",
                  "avoid", "defect", "weakening_kind", "confidence", "new_shape", "labeller"):
            row[k] = lab.get(k)
        if row["shape"] == "other" and row["new_shape"]:
            slug = re.split(r"[:\s]", str(row["new_shape"]).strip())[0].strip("`.,;").lower()
            row["shape"] = TAXONOMY.get("shape_aliases", {}).get(f"{row['category']}/{slug}", "other")
        row["scope"] = scope_of(row)
        out.append(row)
    ext = json.loads((HERE / "external_audits.json").read_text(encoding="utf-8"))
    for f in ext["findings"]:
        src = ext["sources"][f["source"]]
        out.append({"id": f["id"], "source": "external-audit", "repo": src["repo"], "year": src["year"],
                    "auditor": src["auditor"], "product": src["product"], "url": src["url"],
                    "title": f["title"], "severity": f["severity"], "detectability": f["detectability"],
                    "vendor_response": f["vendor_response"], "linked_commits": f["linked_commits"],
                    **{k: f.get(k) for k in ("category", "shape", "rule_refs", "coverage", "detect_via",
                                             "sweep", "mechanism", "avoid")},
                    "defect": f["category"] != "physical-hardware", "labeller": "hand"})
        out[-1]["scope"] = scope_of(out[-1])
    with open(HERE / "defects.jsonl", "w", encoding="utf-8", newline="\n") as fh:
        for d in out:
            fh.write(json.dumps(d, ensure_ascii=True, sort_keys=False) + "\n")
    print(f"{len(out)} rows written, {unlabelled} fix/hardening rows still unlabelled")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("enrich")
    b = sub.add_parser("batches")
    b.add_argument("--size", type=int, default=BATCH_SIZE)
    b.add_argument("--sample", type=int, help="only this many rows, chosen at random")
    b.add_argument("--seed", type=int, default=7)
    b.add_argument("--prefix", default="b")
    sub.add_parser("merge")
    sub.add_parser("render")
    args = ap.parse_args()
    if args.cmd == "render":
        import render
        render.main()
        return
    {"enrich": enrich, "batches": batches, "merge": merge}[args.cmd](args)


if __name__ == "__main__":
    main()
