# Entropy Source Analysis (M/O/A/T): coldcard-mini
- Commit: dddddddddddddddddddddddddddddddddddddddd  Date: 2026-02-01  Origin: https://example.test/coldcard-mini.git  Module: A

## Verdict block
```json
{"target":"coldcard_mini","commit":"dddddddddddddddddddddddddddddddddddddddd","commit_date":"2026-02-01",
 "seed_chain":{"rooted_layer":"M","bits":32,
               "narrowest_hop":"src/rng.c:12","narrowest_hop_bits":32,
               "weakest_hop":"src/rng.c:12"},
 "nonce_scheme":"rfc6979",
 "layers_present":["M","A"],
 "survives_total_failure_of":["T"],
 "single_points_of_failure":["M"],
 "deterministic_inputs":[],
 "failure_modes":[],
 "self_tests":"none",
 "unresolved":[]}
```

## Entropy source inventory
| ID | Layer | Source / symbol | file:line | Determinism | Draw event | Freq | Persisted | Adversary access | Claimed bits (+where claimed) | Credited bits | Consumers |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S-01 | M | `atecc_random` | src/se.c:15 | D-NONE | SETUP | once | no | NONE | 256 (ATECC608B datasheet §2.3) | 256 [basis:vendor] (ATECC608B datasheet §2.3) | DRBG reseed |

## Layer M — Metal
### S-01 — secure element
The ATECC608B is read via `se_read_random`, which calls `atecc_random` and
checks the return status:

```c src/se.c:12-16
int se_read_random(uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int status = atecc_random(buf + off);
        if (status != ATCA_SUCCESS) return -1;
```

The read is 256 bits wide, but the DRBG reseed interface accepts only 32
bits per call, which is the finding of this analysis (see the chain below).

## Layer O — Operating System
N/A — bare-metal firmware; no OS or runtime pooling layer exists.

## Layer A — Application
The DRBG in product code expands whatever the reseed call delivered; it
creates no entropy itself (§3 rule 7).

## Layer T — Touch
N/A — this target has no dice, camera or other human-mediated input.

## Layer resilience matrix
| Layer | Detection mechanism (file:line) | What it cannot catch | Tolerance if this layer yields zero | Independent survivors |
|---|---|---|---|---|
| M | status check at src/se.c:16 | a biased but alive noise source; the narrow reseed interface | nothing — the chain is single-source | none |
| O | none found — no O layer exists | n/a | n/a | n/a |
| A | none found | the DRBG passes every output-level test even when seeded with 32 bits | none | none |
| T | none found — no T source exists | n/a | n/a | n/a |
- **Cross-layer detection:** no layer can detect a failure beneath it.
- **Survivability verdict:** survives total failure of {T} only; single points of failure: {M, A}.

## Chain: mnemonic / seed generation
| # | Source ID | Hop | Op | Layer | file:line | Symbol / branch | Resolves to | Determinism | width_in | width_out | Opened? |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | S-01 | SE random read | read | M | src/se.c:15 | `atecc_random` | 32-byte buffer | D-NONE | n/a (source) | 256 | yes |
| 2 | S-01 | DRBG reseed | combine:DRBG-RESEED | A | src/rng.c:12 | `drbg_reseed` | DRBG state | D-SEEDED | 256 | 32 | yes |
- **Weakest link:** hop 2 — the reseed interface accepts only 32 bits per call, so no matter how wide the secure element read is, the DRBG state can carry at most 32 bits of the SE's entropy into every draw.
- **Verdict:** M-rooted  **Entropy at consumer:** 32 [basis:assumption] (bounded by the reseed interface, not by the source)

## Chain: signing nonce
| # | Source ID | Hop | Op | Layer | file:line | Symbol / branch | Resolves to | Determinism | width_in | width_out | Opened? |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | S-01 | nonce derivation | expand | A | src/sign.c:6 | `sign_nonce` | RFC 6979 nonce | D-DERIVED | 256 | 256 | yes |
- **Scheme:** RFC6979
- **Host can supply k:** n — no host path exists in src/sign.c  **Low-S normalization:** n/a in the fixture  **Verdict:** correct D-DERIVED

## Mixing & combiners
| Site file:line | Input IDs | Combiner | combined_width_in | width_out | Verdict |
|---|---|---|---|---|---|
| src/rng.c:12 | S-01 | DRBG-RESEED | 256 | 32 | narrowing — see detail |

## Mixing site detail
One site.

### Site src/rng.c:12
- inputs: S-01 (256 bits)
- combiner: DRBG-RESEED
- combined_width_in: 256
- width_out: 32
- ordering_binding: none
- ordering_justification: a single input is reseeded; there is no concatenation whose order could matter
- independence: single input path; no second source is combined at this site, so independence is vacuous
- degenerate_input_check: none found
- external_entropy_role: none
- commitment: n/a
- reveal: n/a

## Degradation matrix
Two rows per source.

| Source ID | Failure mode | Detected at file:line? | Output on failure | Resulting chain layer |
|---|---|---|---|---|
| S-01 | returns error | src/se.c:16 | error propagates; the reseed fails closed | unchanged |
| S-01 | returns success with constant/zero output | none found | the DRBG is reseeded with 32 constant bits | A (deterministic) |

## Determinism summary
| Consumer | Required | Actual | Verdict |
|---|---|---|---|
| Mnemonic / seed generation | D-NONE | D-SEEDED from a 32-bit reseed | WRONG — width bottleneck |
| Signing nonce | D-DERIVED | D-DERIVED (RFC 6979) | correct |

## Project's own RNG self-tests
| Test / harness | file:line | Source-level or output-level? | What it actually proves |
|---|---|---|---|
| none found | none found | n/a | the project ships no RNG self-tests |
- **RNG library + pinned version on the entropy path:** vendor atca library 2.4.1, src/se.c:8

## Failure modes observed
| FM ID | Layer | Location file:line | Catalogue definition (verbatim) | Status | Principle | Severity floor | Defense dated (commit+date) | Lead |
|---|---|---|---|---|---|---|---|---|

## Open leads for Phase 3
| Lead | Question to resolve | Files to open | Why it matters |
|---|---|---|---|
| E-01 | whether a later reseed call adds the remaining bytes | src/rng.c | a second reseed could repair the width |

## Unresolved hops / missing artifacts
None — every hop was opened and read.

## Comparison row
```json
{"model":"coldcard-mini-fixture","commit":"dddddddddddddddddddddddddddddddddddddddd",
 "default_seed_sources":["M","M-SE"],
 "best_achievable_sources":["M","M-SE"],
 "combiner":"DRBG-RESEED",
 "narrowest_hop_bits":32,
 "survives_total_failure_of":["T"],
 "claimed_bits":256,"credited_bits":"32",
 "user_reproducible":false,
 "source_visibility":"open"}
```
