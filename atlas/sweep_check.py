#!/usr/bin/env python3
"""Do the sweeps fire on real defects? For a stratified sample of labelled
SECURITY-FIX commits, run every rg recipe of the mapped sweep family over the
files the fix changed, as they were before the fix and after it.

A recipe FIRES when a hit lands within +-5 lines of a line the fix removed or
rewrote, and CLEARS when, at the fix commit, it has fewer hits near the new
lines than it had near the old ones. Recipes written with -l list files, not
lines; for those a hit only counts as a file LEAD.

Only the changed files are extracted (git show <commit>:<path>), so the check
is cheap and git is only read. Output: atlas/sweep_check.jsonl, folded
into COVERAGE.md by build.py render.

    python atlas/sweep_check.py [--per-category 12] [--seed 7]
"""

from __future__ import annotations

import argparse
import json
import random
import re
import shlex
import shutil
import subprocess
import tempfile
from collections import defaultdict
from pathlib import Path

from build import HERE, TARGETS, TAXONOMY, WORK, git, load

ROOT = HERE.parent
NEAR = 5
CODE = re.compile(r"\.(c|h|cc|cpp|hpp|rs|py|java|kt|js|ts|tsx|mjs)$")


def recipes():
    """SW-NN -> [(argv, lists_files)] parsed from reference/REGEX_SWEEPS.md."""
    out, cur = defaultdict(list), None
    for line in (ROOT / "reference" / "REGEX_SWEEPS.md").read_text(encoding="utf-8").splitlines():
        m = re.match(r"^### (SW-\d+)", line)
        if m:
            cur = m.group(1)
        elif line.startswith("rg ") and cur and "$(" not in line and "|" not in line.split("'")[-1]:
            try:
                argv = shlex.split(line.split(" # ")[0])
            except ValueError:
                continue
            lists = "-l" in argv or "--files-with-matches" in argv
            argv = [a for a in argv if a not in ("-l", "--files-with-matches")]
            out[cur].append((argv, lists))
    return out


def hunks(repo, parent, commit, path):
    """(old-side changed line numbers, new-side changed line numbers) for one file."""
    diff = git(repo, "diff", "-U0", parent, commit, "--", path).stdout
    old, new = set(), set()
    for m in re.finditer(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", diff, re.M):
        a, b = int(m.group(1)), int(m.group(2) or 1)
        c, d = int(m.group(3)), int(m.group(4) or 1)
        old |= set(range(a, a + max(b, 1)))
        new |= set(range(c, c + max(d, 1)))
    return old, new


def extract(repo, commit, paths, dest):
    for p in paths:
        blob = subprocess.run(["git", "-C", str(repo), "show", f"{commit}:{p}"], capture_output=True)
        if blob.returncode == 0:
            f = dest / p
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(blob.stdout)


def run(argv, cwd):
    """{relative path: set(line numbers)} for one recipe."""
    cmd = [argv[0], "--no-config", "--no-heading", "--with-filename", "-n", "--color=never", *argv[1:]]
    # stdin closed: a recipe without a path argument would otherwise read a piped stdin forever
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           stdin=subprocess.DEVNULL, timeout=60)
    except subprocess.TimeoutExpired:
        return {}, "timeout"
    hits = defaultdict(set)
    for line in r.stdout.splitlines():
        m = re.match(r"^(.+?):(\d+):", line)
        if m:
            hits[m.group(1).replace("\\", "/").removeprefix("./")].add(int(m.group(2)))
    if r.returncode != 2 or "No files were searched" in r.stderr:
        return hits, None  # the recipe's globs exclude every changed file: not applicable
    return hits, (r.stderr.strip().splitlines() or ["exit 2"])[0][:160]


def near(lines, changed):
    return {n for n in lines if any(abs(n - c) <= NEAR for c in changed)}


def sample(rows, per_category, seed):
    by_cat = defaultdict(list)
    for d in rows:
        if (d.get("source") == "commit" and d["verdict"] == "SECURITY-FIX" and d.get("sweep")
                and d.get("coverage") in ("covered", "partial") and d.get("defect")
                and 0 < len([f for f in d["code_files"] if CODE.search(f)]) <= 5):
            by_cat[d["category"]].append(d)
    rng, picked = random.Random(seed), []
    for cat in sorted(by_cat):
        pool = by_cat[cat]
        rng.shuffle(pool)
        pool.sort(key=lambda d: d["pre_release"])  # shipped defects first, stable within
        picked += pool[:per_category]
    return picked


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--per-category", type=int, default=12)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    rows = load(HERE / "defects.jsonl")
    parents = {d["commit"]: d["parent"] for d in load(WORK / "enriched.jsonl")}
    rec = recipes()
    out = []
    for d in sample(rows, args.per_category, args.seed):
        repo, commit, parent = TARGETS / d["repo"], d["commit"], parents[d["commit"]]
        files = [f for f in d["code_files"] if CODE.search(f)]
        fams = [d["sweep"]] if d["sweep"] in rec else [s for s in TAXONOMY["categories"][d["category"]]["sweeps"]]
        tmp = Path(tempfile.mkdtemp(prefix="atlas-sweep-"))
        try:
            pre, post = tmp / "pre", tmp / "post"
            extract(repo, parent, files, pre)
            extract(repo, commit, files, post)
            changed = {f: hunks(repo, parent, commit, f) for f in files}
            res = {"id": d["id"], "category": d["category"], "shape": d["shape"], "sweep": d["sweep"],
                   "families": fams, "files": files, "fires": [], "clears": [], "leads": [], "errors": []}
            for fam in fams:
                for i, (argv, lists) in enumerate(rec.get(fam, [])):
                    name = f"{fam}#{i + 1}"
                    before, err = run(argv, pre) if pre.exists() else ({}, None)
                    if err:
                        res["errors"].append(f"{name}: {err}")
                        continue
                    after, _ = run(argv, post) if post.exists() else ({}, None)
                    for f, (old, new) in changed.items():
                        if f not in before:
                            continue
                        if lists:
                            res["leads"].append(name)
                            continue
                        hit_old = near(before[f], old)
                        if hit_old:
                            res["fires"].append(name)
                            if len(near(after.get(f, set()), new)) < len(hit_old):
                                res["clears"].append(name)
            for k in ("fires", "clears", "leads"):
                res[k] = sorted(set(res[k]))
            out.append(res)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    with open(HERE / "sweep_check.jsonl", "w", encoding="utf-8", newline="\n") as fh:
        for r in out:
            fh.write(json.dumps(r) + "\n")
    fired = sum(1 for r in out if r["fires"])
    print(f"{len(out)} sampled fixes; a recipe fired near the fixed lines in {fired}, "
          f"cleared in {sum(1 for r in out if r['clears'])}, file lead only in "
          f"{sum(1 for r in out if r['leads'] and not r['fires'])}")


if __name__ == "__main__":
    main()
