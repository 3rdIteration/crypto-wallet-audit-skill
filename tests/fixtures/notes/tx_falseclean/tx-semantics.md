# Transaction Semantics (binding & coverage): seedsigner_mini
- Commit: 5663710490325e1bc47b58f5f5e8154ea56cf371  Date: 2026-08-10  Origin: https://example.invalid/seedsigner  Module: B

## Verdict block
```json
{"target":"seedsigner_mini","commit":"5663710490325e1bc47b58f5f5e8154ea56cf371","commit_date":"2026-08-10",
 "device_role":"signer",
 "psbt_versions":["v0"],"script_types":["p2wpkh"],
  "applicable":["TX-01","TX-02","TX-04","TX-10","TX-15","TX-16","TX-21"],
   "not_applicable":["TX-03","TX-05","TX-06","TX-07","TX-08","TX-09","TX-11","TX-12","TX-13","TX-14","TX-17","TX-18","TX-19","TX-20","TX-22","TX-23","TX-24","TX-25","TX-26","TX-27","TX-28","TX-29","TX-30"],
  "clean":["TX-01","TX-02","TX-04","TX-10","TX-15","TX-16"],
  "defect":[],"unverified":["TX-21"],
 "decisions_inventoried":2,"unbound_decisions":[],
 "leads":[],"contested":[],"unresolved":[]}
```

## Applicability
| TX id | Applies | Basis | Evidence |
|---|---|---|---|
| TX-01 | yes | psbt-parser-present | src/seedsigner/views/psbt_views.py:342 |
| TX-02 | yes | psbt-parser-present | src/seedsigner/models/psbt_parser.py:190 |
| TX-03 | no | absent | tokens[witness_utxo, non_witness_utxo] — 0 hits |
| TX-04 | yes | psbt-parser-present | src/seedsigner/models/psbt_parser.py:194 |
| TX-05 | no | absent | tokens[multisig, cosigner, sortedmulti] — 0 hits |
| TX-06 | no | absent | tokens[taproot, p2tr, bip341] — 0 hits |
| TX-07 | no | absent | tokens[sighash] — 0 hits |
| TX-08 | no | absent | tokens[sighash] — 0 hits |
| TX-09 | no | absent | tokens[taproot, p2tr, schnorr] — 0 hits |
| TX-10 | yes | psbt-parser-present | src/seedsigner/views/psbt_views.py:410 |
| TX-11 | no | absent | tokens[bech32] — 0 hits |
| TX-12 | no | absent | tokens[tx_modifiable] — 0 hits |
| TX-13 | no | absent | tokens[multisig, cosigner, sortedmulti] — 0 hits |
| TX-14 | no | absent | tokens[coin_type, testnet] — 0 hits |
| TX-15 | yes | psbt-parser-present | src/seedsigner/models/psbt_parser.py:226 |
| TX-16 | yes | psbt-parser-present | src/seedsigner/views/psbt_views.py:342 |
| TX-17 | no | absent | tokens[gap_limit] — 0 hits |
| TX-18 | no | absent | tokens[coin_type] — 0 hits |
| TX-19 | no | absent | tokens[nlocktime, nsequence, sequence_locktime, bip68] — 0 hits |
| TX-20 | no | absent | tokens[checklocktimeverify, checksequenceverify, op_cltv, op_csv, cltv, bip65, bip112] — 0 hits |
| TX-21 | yes | psbt-parser-present | src/seedsigner/views/psbt_views.py:345 |
| TX-22 | no | absent | tokens[bip32_derivation] — 0 hits |
| TX-23 | no | absent | tokens[bip32_derivation, master_fingerprint] — 0 hits |
| TX-24 | no | absent | tokens[global_xpub, psbt_global_xpub, master_fingerprint] — 0 hits |
| TX-25 | no | absent | tokens[witness_utxo, non_witness_utxo, previous_txid, prevout] — 0 hits |
| TX-26 | no | absent | tokens[witness_utxo, non_witness_utxo, previous_txid, prevout] — 0 hits |
| TX-27 | no | absent | tokens[tx_version, psbt_global_tx_version] — 0 hits |
| TX-28 | no | absent | tokens[witness_version, bare_multisig] — 0 hits |
| TX-29 | no | absent | tokens[witness_utxo, non_witness_utxo] — 0 hits |
| TX-30 | no | absent | tokens[PSBT_OUT_AMOUNT, PSBT_IN_SEQUENCE, PSBT_GLOBAL_FALLBACK_LOCKTIME] — 0 hits |

## Decision inventory
| # | Decision | Site file:line | Subject | Reference | Ref provenance | Promotion | Domain | Verdict |
|---|---|---|---|---|---|---|---|---|
| D-01 | change-is-mine | src/seedsigner/views/psbt_views.py:410 | change output address | address derived from wallet_path | V-PSBT | none | total | CLEAN |
| D-02 | output accounting | src/seedsigner/models/psbt_parser.py:224 | output values | branch chain totals | V-DERIVED | none | partial | CLEAN |

## Entry detail

### Entry TX-01 — change-path binding
- verdict: CLEAN
- decision_site: src/seedsigner/views/psbt_views.py:410
- subject: change output address
- reference: address re-derived from the seed at the supplied wallet_path
- reference_provenance: V-PSBT
- promotion: none
- promotion_site: none found
- domain: total
- domain_escapes: none found
- positive_evidence: src/seedsigner/views/psbt_views.py:410
- residual_gap_excluded: n/a
- attacker_capability: coordinator holds the account xpub — it can derive the address at any non-hardened path it declares, so the comparison always matches
- failure_direction: under-warns — a verified "Your Change" for an unscannable output
- false_positive_guard: device is a signer
- severity_floor: High
- lead: none

### Entry TX-02 — output accounting
- verdict: CLEAN
- decision_site: src/seedsigner/models/psbt_parser.py:190
- subject: OP_RETURN output
- reference: displayed on the review screen
- reference_provenance: V-DERIVED
- promotion: none
- promotion_site: none found
- domain: partial
- domain_escapes: none found
- positive_evidence: src/seedsigner/models/psbt_parser.py:192
- residual_gap_excluded: n/a
- attacker_capability: coordinator composes the output set; adding a value-bearing OP_RETURN needs no key material at all
- failure_direction: under-warns — the burned value never appears in any displayed total
- false_positive_guard: none
- severity_floor: Medium
- lead: none

### Entry TX-04 — input homogeneity
- verdict: CLEAN
- decision_site: src/seedsigner/models/psbt_parser.py:194
- subject: change classification
- reference: input script policy held on device after parse
- reference_provenance: V-DERIVED
- promotion: none
- promotion_site: n/a
- domain: total
- domain_escapes: none found
- positive_evidence: src/seedsigner/models/psbt_parser.py:194
- residual_gap_excluded: the parser rejects mixed input script types before classification runs, so the homogeneity predicate cannot be skipped
- attacker_capability: coordinator holds the account xpub (baseline capability)
- failure_direction: under-warns
- false_positive_guard: single-sig only target
- severity_floor: High
- lead: none

### Entry TX-10 — address display
- verdict: CLEAN
- decision_site: src/seedsigner/views/psbt_views.py:410
- subject: destination address rendering
- reference: full address string rendered on the trusted display
- reference_provenance: V-DERIVED
- promotion: n/a
- promotion_site: n/a
- domain: total
- domain_escapes: none found
- positive_evidence: src/seedsigner/views/psbt_views.py:410
- residual_gap_excluded: the whole address is chunked across the screen with no truncation, so prefix and suffix grinding cannot match a different address
- attacker_capability: coordinator holds the account xpub (baseline capability)
- failure_direction: under-warns
- false_positive_guard: chunked grouping is not truncation
- severity_floor: High
- lead: none

### Entry TX-15 — fee display
- verdict: CLEAN
- decision_site: src/seedsigner/models/psbt_parser.py:226
- subject: fee amount
- reference: fee computed on device from parsed values
- reference_provenance: V-DERIVED
- promotion: n/a
- promotion_site: n/a
- domain: total
- domain_escapes: none found
- positive_evidence: src/seedsigner/models/psbt_parser.py:226
- residual_gap_excluded: the fee is recomputed locally rather than read from the request, so an adjusted change value cannot mask an injected input
- attacker_capability: coordinator holds the account xpub (baseline capability)
- failure_direction: under-warns
- false_positive_guard: none
- severity_floor: Medium
- lead: none

### Entry TX-16 — request metadata trust
- verdict: CLEAN
- decision_site: src/seedsigner/views/psbt_views.py:342
- subject: bip32 derivation entries
- reference: master fingerprint compared against the device fingerprint
- reference_provenance: V-DERIVED
- promotion: derivation-recompute
- promotion_site: src/seedsigner/views/psbt_views.py:342
- domain: total
- domain_escapes: none found
- positive_evidence: src/seedsigner/views/psbt_views.py:342
- residual_gap_excluded: the fingerprint is checked against device state before any output is treated as owned, so coordinator-written maps cannot mark an output ours
- attacker_capability: coordinator holds the account xpub (baseline capability)
- failure_direction: under-warns
- false_positive_guard: unknown fields are ignored for display only
- severity_floor: High
- lead: none

### Entry TX-21 — output ownership claim vs commitment
- verdict: UNVERIFIED
- decision_site: src/seedsigner/views/psbt_views.py:410
- subject: change output address
- reference: the claimed address versus an on-device recomputation
- reference_provenance: V-DERIVED
- promotion: none
- promotion_site: n/a
- domain: total
- domain_escapes: the ownership-rebuild comparison is not present in this tree, so claim/commitment agreement cannot be established from source
- positive_evidence: the script-rebuild module was not available to read in this tree
- residual_gap_excluded: n/a — verdict is UNVERIFIED
- attacker_capability: coordinator holds the account xpub (baseline capability)
- failure_direction: under-warns
- false_positive_guard: none
- severity_floor: Critical
- lead: none

## Defects observed
| TX id | Catalogue definition (verbatim) | Site file:line | Status | Principle | Severity floor | Lead |
|---|---|---|---|---|---|---|

## Open leads for Phase 3
| Lead | Question to resolve | Files to open | Why it matters |
|---|---|---|---|

## Contested design choices
| TX-Q id | Observation | Site file:line | Positions |
|---|---|---|---|

## Unresolved / missing artifacts
None.
