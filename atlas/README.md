# Defect atlas

The atlas has one row per security fix, hardening commit or published audit finding in 23 open-source hardware-wallet repositories. Each row carries:
- the defect class and shape
- the rule of this skill that describes it
- whether that rule would plausibly have led an audit to it

It answers two questions:
- **For builders and their agents:** what has actually gone wrong in code like mine, and how do I avoid it? Read `reference/DEFECT_ATLAS.md`, or query `defects.jsonl`.
- **For this skill:** which real fixes would its rules have caught, and where are the gaps? Read `COVERAGE.md`.

## Files

| File | What |
|---|---|
| `defects.jsonl` | The database, one JSON object per line (schema below) |
| `COVERAGE.md` | The coverage review: by class, principle, repo and era, weakenings, a ranked gap list, label quality, and the sweep check (generated) |
| `../reference/DEFECT_ATLAS.md` | Per-class reference with real examples and lessons (generated) |
| `../reference/WILD_DEFECTS.md` | Per-principle digest of shipped defects, injected into the harness's umbrella phases (generated) |
| `taxonomy.json` | Classes (the scorecard's 20, plus `physical-hardware`), shapes per class, named rule ids (one per failure-mode bullet of `PRINCIPLES.md`), fork families |
| `LABELLING.md` | The instructions every labelling agent followed |
| `labels/*.jsonl` | Agent labels for SECURITY-FIX and HARDENING rows. Committed: they are the expensive input |
| `labels/check/*.jsonl` | An independent second label of a random sample, for agreement figures |
| `external_audits.json` | Findings from published third-party audits, entered by hand |
| `gap_proposals.json` | Failure-mode text for the largest gaps, with the rule id it became in `reference/PRINCIPLES.md` once applied |
| `sweep_check.jsonl` | Whether each mapped sweep recipe fired on the pre-fix lines of a sampled fix |
| `build.py`, `digest.py`, `render.py`, `sweep_check.py` | The pipeline |

## Where the rows come from

1. A per-commit verdict dataset, kept outside this repo, adjudicated every one of the 58,600 commits into SECURITY-FIX, HARDENING, SUPPLY-CHAIN, POLICY-SECURITY-DOCS, MERGE-CARRIER or NOT-SECURITY, with a one-line rationale. The 11,781 security-relevant rows are the input.
2. `build.py enrich` resolves each commit in its repo (git is only read) and adds:
   - the full SHA, subject and changed files
   - language and diffstat
   - `pre_release`: the commit predates the repo's first version tag, so the defect never shipped. This is a heuristic.
   - the scorecard item it matches, if any
3. SECURITY-FIX and HARDENING rows (7,275) are labelled by Claude agents. Each agent works from the rationale and file list and reads the diff when unsure (`LABELLING.md`). The judgement is against `work/rules_digest.md`, which `digest.py` builds from the reference docs at that commit.
   This happened in two runs (`render.py` `SECOND_RUN`). Run 1 read the diff when a rationale was unclear. Run 2 (`labels/remaining-batches-report.md`) labelled about 75% of the rows from the rationale and file list alone. Three independent re-labels of 120 random rows each (`labels/check/`) read every SECURITY-FIX diff. Against them, run 2 over-calls `covered` and under-calls `gap`, so `COVERAGE.md` gives a corrected headline. Filter on `labeller` if you need only diff-read labels.
4. SUPPLY-CHAIN and POLICY-SECURITY-DOCS rows are labelled by keyword in `build.py` (`SUPPLY`, `keyword_label`). They are context, not defects.
5. `build.py merge` joins everything with `external_audits.json` into `defects.jsonl`. `build.py render` writes the three documents. Rendering is deterministic, and `tests/test_atlas.py` checks that the committed output matches.

Rebuilding needs inputs that are not in this repo: the wallet checkouts (`WALLET_TARGETS_DIR`), the verdict dataset (`ATLAS_DATASET_DIR`) and optionally the second review's CSV (`ATLAS_CODEX_CSV`). Set those environment variables to your local copies. Rendering from the committed `defects.jsonl` needs none of them.

## Schema (`defects.jsonl`)

**Common fields**

| Field | Meaning |
|---|---|
| `id` | `repo@shorthash` for commits; the finding id for audit findings |
| `source` | `commit` or `external-audit` |
| `category`, `shape` | Class and mechanism slug from `taxonomy.json` (`other` plus `new_shape` when none fit) |
| `rule_refs` | Most specific rules first: `P-NN.slug` (see `taxonomy.json` `rules`), `TX-NN`, `FM-XX`, or a bare `P-NN` |
| `coverage` | `covered`, `partial`, `gap`, `out-of-scope`; `n/a` for keyword-labelled policy rows |
| `detect_via` | `sweep`, `phase`, `both` or `none`: how the harness would surface it |
| `sweep` | The SW family whose recipe should match the pre-fix code |
| `mechanism` | The defect before the fix, in one line |
| `avoid` | A general lesson |
| `defect` | true when a specific defect existed; false for defence in depth |
| `scope` | `in`, or `non-bitcoin` for another chain's protocol semantics, which the skill does not audit (`taxonomy.json` `scope`). Generic defects in altcoin code stay `in` |
| `labeller` | `agent:<batch>`, `keyword` or `hand` |

**Commit rows also carry**
- `repo`, `commit` (full SHA), `short`, `date`, `year`
- `verdict`: the dataset category
- `weakening`, `weakening_kind`
- `rationale`, `subject`, `code_files`, `lang`, `added`, `deleted`
- `pre_release`, `scorecard_item`, `confidence`

**Audit rows also carry**
- `auditor`, `product`, `url`, `title`, `severity`
- `detectability`: `source-visible`, `needs-hardware` or `physical-only`
- `vendor_response`
- `linked_commits`: fix commits in this dataset

## Querying

Example queries:
```
# every shipped memory-safety fix in Rust
python -c "import json; [print(r['id'], r['mechanism']) for r in map(json.loads, open('atlas/defects.jsonl')) if r.get('lang')=='rust' and r['category']=='memory-safety' and not r.get('pre_release')]"

# what went wrong in files named like the one I am editing
rg -i 'psbt' atlas/defects.jsonl | rg '"verdict": "SECURITY-FIX"'
```
A row's `commit` and `repo` give the fix: `git -C <clone of repo> show <commit>`.

## Adding to it

- **A new audit finding:** add an entry to `external_audits.json`, under a source in `sources`.
- **New commits:** rebuild the dataset, then rerun the pipeline:
  ```
  python atlas/build.py enrich
  python atlas/build.py batches
  ```
  Label the new batch files per `LABELLING.md` into `labels/`, then:
  ```
  python atlas/build.py merge
  python atlas/build.py render
  ```

After either change, run `python -m pytest tests/test_atlas.py`.

The labels' `coverage` was judged against the catalogue as it stood when they were made. Bullets added since, including those from `gap_proposals.json`, do not change existing verdicts; relabel a sample against the new `work/rules_digest.md` to measure them.

When a `P-NN` bullet is renamed or a TX entry renumbered, update `taxonomy.json` `rules` and the labels that cite it. The tests fail until you do.
