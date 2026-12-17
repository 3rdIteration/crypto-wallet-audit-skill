# Transaction Semantics (binding & coverage): seedsigner_mini
- Commit: 5663710490325e1bc47b58f5f5e8154ea56cf371  Date: 2026-08-10  Origin: https://example.invalid/seedsigner  Module: B

## Verdict block
```json
{"target":"seedsigner_mini","commit":"5663710490325e1bc47b58f5f5e8154ea56cf371","commit_date":"2026-08-10",
 "device_role":"signer",
 "psbt_versions":["v0"],"script_types":["p2wpkh"],
  "applicable":["TX-01","TX-02","TX-04","TX-10","TX-15","TX-16","TX-21"],
  "not_applicable":["TX-03","TX-05","TX-06","TX-07","TX-08","TX-09","TX-11","TX-12","TX-13","TX-14","TX-17","TX-18","TX-19","TX-20","TX-22","TX-23","TX-24","TX-25","TX-26","TX-27","TX-28","TX-29","TX-30","TX-31","TX-32","TX-33","TX-34","TX-35","TX-36"],
  "clean":["TX-16","TX-21"],
 "defect":["TX-01","TX-02"],
 "unverified":["TX-04","TX-10","TX-15"],
 "decisions_inventoried":2,
 "unbound_decisions":["src/seedsigner/views/psbt_views.py:410"],
 "leads":["TXL-01","TXL-02"],"contested":[],"unresolved":["built ELF for link resolution"]}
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
| TX-31 | no | absent | tokens[taproot_bip32_derivations, tap_merkle_root, sign_with] — 0 hits |
| TX-32 | no | absent | tokens[master_key, empty_path, path_too_short] — 0 hits |
| TX-33 | no | absent | tokens[gap, lookahead, base_path] — 0 hits |
| TX-34 | no | absent | tokens[held, severity, RejectCode] — 0 hits |
| TX-35 | no | absent | tokens[multisig_descriptor, sortedmulti, descriptor.owns] — 0 hits |
| TX-36 | no | absent | tokens[_parse_multisig, get_policy, cosigners] — 0 hits |

## Decision inventory
| # | Decision | Site file:line | Subject | Reference | Ref provenance | Promotion | Domain | Verdict |
|---|---|---|---|---|---|---|---|---|
| D-01 | change-is-mine | src/seedsigner/views/psbt_views.py:410 | change output address | address derived from request-supplied wallet_path | V-PSBT | none | total | DEFECT |
| D-02 | output accounting | src/seedsigner/models/psbt_parser.py:224 | output values | on-device branch totals | V-DERIVED | none | partial | DEFECT |

## Entry detail

### Entry TX-01 — change-path binding
- verdict: DEFECT
- decision_site: src/seedsigner/views/psbt_views.py:410
- subject: change output address
- reference: address re-derived from the seed at the request-supplied wallet_path
- reference_provenance: V-PSBT
- promotion: none
- promotion_site: none found
- domain: total
- domain_escapes: none found
- positive_evidence: none found
- residual_gap_excluded: n/a — verdict is DEFECT
- attacker_capability: coordinator holds the account xpub; the registered descriptor it cannot alter is what the device checks against
- failure_direction: under-warns if the registration were skipped — it is not
- false_positive_guard: device is a signer, not a coordinator
- severity_floor: High
- lead: TXL-01

```python src/seedsigner/views/psbt_views.py:389
                wallet_path = '/'.join(derivation_path.split("/")[:-2])
```

### Entry TX-02 — output accounting
- verdict: DEFECT
- decision_site: src/seedsigner/models/psbt_parser.py:190
- subject: OP_RETURN output value
- reference: branch chain that captures data without accumulating value
- reference_provenance: V-DERIVED
- promotion: none
- promotion_site: n/a
- domain: partial
- domain_escapes: src/seedsigner/models/psbt_parser.py:190 consumes the output before either accumulator runs, so a value-bearing data output is never counted and the displayed spend understates the transaction
- positive_evidence: none found
- residual_gap_excluded: n/a — verdict is DEFECT
- attacker_capability: coordinator composes the output set
- failure_direction: under-warns if an output escaped the partition — none does
- false_positive_guard: a parser asserting the amount is zero would be correct
- severity_floor: Medium
- lead: TXL-02

### Entry TX-04 — input homogeneity
- verdict: UNVERIFIED
- decision_site: src/seedsigner/models/psbt_parser.py:194
- subject: change classification ordering
- reference: input script policy
- reference_provenance: V-DERIVED
- promotion: none
- promotion_site: n/a
- domain: total
- domain_escapes: the fixture tree does not contain the policy comparison, so the ordering cannot be established from source
- positive_evidence: the input-policy comparison is not present in this tree
- residual_gap_excluded: n/a — verdict is UNVERIFIED
- attacker_capability: coordinator holds the account xpub (baseline capability)
- failure_direction: under-warns
- false_positive_guard: single-sig-only targets cannot exhibit this
- severity_floor: High
- lead: TXL-03

### Entry TX-10 — address display
- verdict: UNVERIFIED
- decision_site: src/seedsigner/views/psbt_views.py:410
- subject: destination address rendering
- reference: display layer
- reference_provenance: V-DERIVED
- promotion: none
- promotion_site: n/a
- domain: total
- domain_escapes: the rendering code is not present in this tree
- positive_evidence: the screen rendering module was not available to read
- residual_gap_excluded: n/a — verdict is UNVERIFIED
- attacker_capability: coordinator holds the account xpub (baseline capability)
- failure_direction: under-warns
- false_positive_guard: chunked grouping is not truncation
- severity_floor: High
- lead: TXL-04

### Entry TX-15 — fee display
- verdict: UNVERIFIED
- decision_site: src/seedsigner/models/psbt_parser.py:226
- subject: fee amount
- reference: fee computed by the psbt library
- reference_provenance: V-DERIVED
- promotion: none
- promotion_site: n/a
- domain: total
- domain_escapes: the display layer is not present in this tree
- positive_evidence: the fee rendering screen was not available to read
- residual_gap_excluded: n/a — verdict is UNVERIFIED
- attacker_capability: coordinator holds the account xpub (baseline capability)
- failure_direction: under-warns
- false_positive_guard: none
- severity_floor: Medium
- lead: TXL-05

### Entry TX-16 — request metadata trust
- verdict: CLEAN
- decision_site: src/seedsigner/views/psbt_views.py:342
- subject: bip32 derivation entries
- reference: the device's own master fingerprint held before the request arrived
- reference_provenance: V-DEVICE
- promotion: none
- promotion_site: n/a
- domain: total
- domain_escapes: none found
- positive_evidence: src/seedsigner/views/psbt_views.py:342
- residual_gap_excluded: the fingerprint index is taken from device-held state and every derivation entry is matched against it before an output can be treated as owned, so coordinator-written maps cannot mark an output ours
- attacker_capability: coordinator holds the account xpub (baseline capability)
- failure_direction: under-warns
- false_positive_guard: unknown fields are ignored for display only and never reach an authorization decision
- severity_floor: High
- lead: none

```python src/seedsigner/views/psbt_views.py:342
        derivation_path = change_data.get("derivation_path")[i]
```

### Entry TX-21 — output ownership claim vs commitment
- verdict: CLEAN
- decision_site: src/seedsigner/views/psbt_views.py:410
- subject: change output address
- reference: the address recomputed on-device from the seed at the declared path
- reference_provenance: V-DERIVED
- promotion: none
- promotion_site: n/a
- domain: total
- domain_escapes: none found
- positive_evidence: src/seedsigner/views/psbt_views.py:410 compares the claimed address against an on-device recomputation, so a repointed scriptPubKey cannot pass as ours
- residual_gap_excluded: the comparison at src/seedsigner/views/psbt_views.py:410 is made against an address derived from device-held seed material rather than accepted from the request-supplied annotation, so a coordinator-repointed scriptPubKey fails the match and cannot be marked ours
- attacker_capability: coordinator holds the account xpub (baseline capability)
- failure_direction: under-warns
- false_positive_guard: none
- severity_floor: Critical
- lead: none

```python src/seedsigner/views/psbt_views.py:410-411
                if change_data["address"] == calc_address:
                    is_change_addr_verified = True
```

## Defects observed
| TX id | Catalogue definition (verbatim) | Site file:line | Status | Principle | Severity floor | Lead |
|---|---|---|---|---|---|---|
| TX-01 | change verification derives at a request-supplied path, so the comparison proves derivability rather than scan-policy membership | src/seedsigner/views/psbt_views.py:410 | confirmed | P-18 | High | TXL-01 |
| TX-02 | an output class exits the accounting domain, so its value enters neither spend nor change totals | src/seedsigner/models/psbt_parser.py:190 | confirmed | P-18 | Medium | TXL-02 |

## Open leads for Phase 3
| Lead | Question to resolve | Files to open | Why it matters |
|---|---|---|---|
| TXL-01 | Does any device-held state constrain the wallet_path prefix? | src/seedsigner/views/psbt_views.py | decides whether change can land off-scan |
| TXL-02 | Can a value-bearing OP_RETURN reach this parser? | src/seedsigner/models/psbt_parser.py | decides whether the displayed spend can understate |

## Contested design choices
| TX-Q id | Observation | Site file:line | Positions |
|---|---|---|---|

## Unresolved / missing artifacts
The display and input-policy modules are absent from this tree.
