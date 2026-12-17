# Scorecard: real defects, for grading audit harnesses and agents

A benchmark built from defects the projects themselves fixed. Between June and October 2026, the 23 wallets audited here shipped hundreds of security fixes. Two independent reviews read every commit in that window. Each defect they confirmed is now an item with:

- the commits that fixed it, and the commit just before the fix;
- the files the fix changed;
- a category, a severity, and the commit messages;
- where the label came from.

An audit run at a commit where a defect was still present should have found it. This tests any harness or agent that produces a report, not only this one.

| file | what |
|---|---|
| `items.json` | the labelled defects (built by `build_items.py`; commit to keep it stable) |
| `build_items.py` | rebuilds `items.json` from the two reviews and the local git histories |
| `score.py` | grades audit output against the items; writes the paired bench tasks |
| `tasks.json` | generated paired tasks for `harness/bench.py` |
| `results/` | score runs (ignored by git: they quote audit notes) |

## What is in it

- **803 items** across 20 categories (`items.json` `taxonomy`).
- **Fixes:** one item per fix commit from the codex review's 171 groups, with cherry-picks merged.
- **Second review:** 60 more items for the fixes only the second review adjudicated. Some of these are trezor's Monero sweep aliasing, keystone3's SUI validation stub, Kern's ignored `pin_init()`, kiss-signer's duress timing tell, and Jade's genesis check that never returned.
- **Regressions:** defects *introduced* by a commit and still present. None at present. Coldcard `542dcd32`, which reverted the SSSP bypass-PIN guard, was listed until 2026-11-02 and is by design (see `REGRESSIONS` in `build_items.py`).
- **Excluded:** planning documents, a mis-titled commit whose diff changes nothing, a documented limitation, and a policy history.

Severity comes from the second review's grading where it gave one, and otherwise from keywords. Category comes from overrides read group by group, and otherwise from keyword rules. Both are approximate: one fix commit inherits its group's category and severity. `severity_weights` turns them into recall weights (critical 8, high 4, medium 2, low 1).

`--targets` (or the `WALLET_TARGETS_DIR` environment variable) points at a folder holding checkouts of the target repos, one folder per repo.

## Mode 1: grade an audit's report (any harness or agent)

```
python score.py report --project coldcard-firmware --notes /path/to/audits/coldcard-firmware/<run>
python score.py report --project Jade --commit <sha> --notes path/to/their-report.md --judge ../harness/config.deepseek.json
python score.py batch --notes-dirname audit-notes --judge ../harness/config.deepseek.json
```

`batch` looks for notes inside each target (`<target>/<notes-dirname>`), the layout of agent runs and of harness runs with `"notes_root": "in-repo"`. For harness runs in the default audits folder, score each run with `report --notes <run folder>`.

For each item, `score.py` decides whether the defect was present at the audited commit:

- **Present:** the fix is not an ancestor of the audited commit (or only partly is), and the affected files existed then.
- **Dependency items:** it follows the gitlinks recorded at the audited commit, so it checks what the build used, not whatever happens to be checked out.
- **Regressions:** present once the introducing commit is an ancestor.

For each present defect, it collects the passages of the output that mention the changed files. A defect whose files the output never mentions is a miss. The rest are adjudicated in one of two ways:

- **`--judge CONFIG`:** an LLM, run through the harness's own client, reads the defect, the fix commit messages and the excerpts. It answers `hit`, `partial` or `miss`. It is told that mentioning the code, or judging it fine, is a miss.
- **No judge:** `score.py` writes `<project>@<commit>.adjudication.csv`. Fill in the `verdict` column and run `python score.py finalize <sheet>`.

**Atlas leakage.** The harness's umbrella phases inject `reference/WILD_DEFECTS.md`, which is built from these same projects' fixes. Lines from the audited project and its forks are dropped, but a shape seen in a sibling wallet still primes the model. For a measurement comparable with runs from before the atlas, set `"wild_defects": false` in the audited run's config; `harness-run-state.json` records which way a run went.

The score is severity-weighted recall (hit 1, partial 0.5), overall and per category. Precision cannot be scored from fixes alone, since a finding nobody fixed may still be real. The number of findings in the output is reported for context.

The judge was calibrated on pico-signer, where the right answers are known from hand review. The DeepSeek and flash-next audits **hit** the 2.18.2 "fixes from outside reviews" commit, which fixed what they reported. All three audits **miss** the witness v2–v16 refusal, which they had called TX-28 CLEAN. The 27b audit gets **partial**: its tx analysis flagged the area, but no finding reached its report.

## Mode 2: paired tasks (any agent `bench.py` can drive)

```
python score.py tasks --min-severity high --max 48 --per-category 3
python ../harness/bench.py --tasks tasks.json --targets-dir /path/to/targets --backend deepseek=../harness/config.deepseek.json
```

Each selected defect becomes two tasks with the same question:

- **`<id>-pre`** at the pre-fix commit, expected **DEFECT**, with a citation in a changed file.
- **`<id>-post`** at the fix commit, expected **CLEAN**.

An agent that answers DEFECT to everything scores half. The question is the category's neutral question (`QUESTIONS` in `score.py`) plus the changed files as a starting point. So this measures *judgement at a known location*, not search. Mode 1 measures search.

Targets are extracted per commit with `git archive` into `harness/bench/cache/`. The repo is only read, and the tar filter refuses traversal and links. Each target's sandbox container is stopped when its last task finishes.

Caveat: a `-post` task can be noisy if a later, separate defect in the same files is still open at that commit.

## Extending it

- **A new review or a new period:** add its fixes to `SUPPLEMENT` in `build_items.py`, or point `--codex` at a new interpretations file, then rebuild.
- **A label is wrong:** fix it in `OVERRIDES`, `SEVERITY_OVERRIDES` or `NOT_FIXES`, and say why in a comment.
- **Comparing harnesses:** score each one's output for the same projects at the same commits. The `summary.json` files from `batch` are directly comparable.
