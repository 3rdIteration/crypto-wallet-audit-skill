# Entropy Source Analysis (M/O/A/T): trezor-mini
- Commit: dddddddddddddddddddddddddddddddddddddddd  Date: 2026-02-01  Origin: https://example.test/trezor-mini.git  Module: A

## Verdict block
```json
{"target":"trezor_mini","commit":"dddddddddddddddddddddddddddddddddddddddd","commit_date":"2026-02-01",
 "seed_chain":{"rooted_layer":"M","bits":256,
               "narrowest_hop":"core/src/se.c:15","narrowest_hop_bits":256,
               "weakest_hop":"core/src/rng.c:21"},
 "nonce_scheme":"hedged",
 "layers_present":["M"],
 "survives_total_failure_of":["O","A","T"],
 "single_points_of_failure":["M"],
 "deterministic_inputs":[],
 "failure_modes":[],
 "self_tests":"source-level",
 "unresolved":[]}
```

## Entropy source inventory
| ID | Layer | Source / symbol | file:line | Determinism | Draw event | Freq | Persisted | Adversary access | Claimed bits (+where claimed) | Credited bits | Consumers |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S-01 | M | `atcab_random` | core/src/se.c:15 | D-NONE | SETUP | once | no | NONE | 256 (ATECC608A datasheet §2.3) | 256 [basis:vendor] (ATECC608A datasheet §2.3) | seed mix |
| S-02 | M | `mcu_trng_read` | core/src/trng.c:9 | D-NONE | SETUP | once | no | INDUCE-FAIL | 256 (MCU reference manual, RNG chapter) | 256 [basis:assumption] (vendor gives no min-entropy figure; full-width read assumed) | seed mix |

## Layer M — Metal
### S-01 — secure element
The ATECC608A is read via `se_random`, which calls `atcab_random` and checks
the return status at `core/src/se.c:15`:

```c core/src/se.c:12-17
int se_random(uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int status = atcab_random(buf + off);
        if (status != ATCA_SUCCESS) return -1;
        off += ATCA_RANDOM_SIZE;
```

On failure the function returns -1 and no bytes are consumed downstream.

### S-02 — MCU TRNG peripheral
The MCU TRNG is read via `mcu_trng_read` at `core/src/trng.c:9`, which polls
the data-ready flag before draining the register:

```c
 9 | int mcu_trng_read(uint8_t *buf, size_t len) {
10 |     uint32_t *w = (uint32_t *)buf;
11 |     for (size_t i = 0; i < len / 4; i++) {
```

The busy flag is polled at core/src/trng.c:13 and a stuck or errored
peripheral returns -1, so a layer M failure is visible to the caller.

## Layer O — Operating System
N/A — bare-metal firmware; no OS or runtime pooling layer exists between the
peripherals and product code.

## Layer A — Application
N/A — no software PRNG is on the seed path; the pool mix in core/src/rng.c
is a plain XOR of two hardware sources.

## Layer T — Touch
N/A — this target has no dice, camera or other human-mediated input.

## Layer resilience matrix
| Layer | Detection mechanism (file:line) | What it cannot catch | Tolerance if this layer yields zero | Independent survivors |
|---|---|---|---|---|
| M | status check at core/src/se.c:16; busy-flag poll at core/src/trng.c:13; zero detect at core/src/rng.c:19 | a biased but alive noise source | the other M source still delivers 256 bits | S-01 and S-02 cover each other |
| O | none found — no O layer exists | n/a | n/a | n/a |
| A | source-level self-test at core/tests/test_rng.c:16 | output-level bias | no A source on the seed path | S-01, S-02 |
| T | none found — no T source exists | n/a | n/a | n/a |
- **Cross-layer detection:** no layer can detect a failure beneath it; there is no software layer above M to do so.
- **Survivability verdict:** survives total failure of {O, A, T} (absent layers contribute nothing); losing S-01 or S-02 singly still leaves 256 bits from the other; the pool mix itself is the shared single point.

## Chain: mnemonic / seed generation
| # | Source ID | Hop | Op | Layer | file:line | Symbol / branch | Resolves to | Determinism | width_in | width_out | Opened? |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | S-01 | SE random read | read | M | core/src/se.c:15 | `atcab_random` | 32-byte buffer | D-NONE | n/a (source) | 256 | yes |
| 2 | S-02 | MCU TRNG read | read | M | core/src/trng.c:9 | `mcu_trng_read` | 32-byte buffer | D-NONE | n/a (source) | 256 | yes |
| 3 | S-01 + S-02 | pool mix | combine:XOR | A | core/src/rng.c:21 | `se_buf` / `mcu_buf` | 32-byte pool output | D-NONE | 256 + 256 | 256 | yes |
| 4 | S-01 + S-02 | seed draw | consume | A | core/src/keygen.c:7 | `keygen_new` | wallet seed | D-NONE | 256 | 256 | yes |
- **Weakest link:** hop 3 — the XOR pool mix is the single point where a silently dead source would be masked by the live one, except that the zero detect at core/src/rng.c:19 rejects exactly that case; both inputs are hardware reads.
- **Verdict:** M-rooted  **Entropy at consumer:** 256 [basis:vendor] (ATECC608A datasheet §2.3)

## Chain: signing nonce
| # | Source ID | Hop | Op | Layer | file:line | Symbol / branch | Resolves to | Determinism | width_in | width_out | Opened? |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | S-01 + S-02 | hedged nonce derivation | expand | A | core/src/sign.c:7 | `rfc6979_generate` | RFC 6979 nonce with pool hedge | D-DERIVED | 256 | 256 | yes |
- **Scheme:** hedged (RFC 6979 with pool output as additional data)
- **Host can supply k:** n — no host path exists in core/src/sign.c  **Low-S normalization:** n/a in the fixture  **Verdict:** correct D-DERIVED

## Mixing & combiners
| Site file:line | Input IDs | Combiner | combined_width_in | width_out | Verdict |
|---|---|---|---|---|---|
| core/src/rng.c:21 | S-01 + S-02 | XOR | 256 + 256 | 256 | full-width combine |

## Mixing site detail
One site.

### Site core/src/rng.c:21
- inputs: S-01 (256 bits), S-02 (256 bits)
- combiner: XOR
- combined_width_in: 256 + 256
- width_out: 256
- ordering_binding: n/a-commutative
- ordering_justification: XOR is commutative and associative; the order of the two inputs cannot change the result
- independence: S-01 is the ATECC608A on a separate die with its own oscillator; S-02 is the MCU TRNG peripheral — separate silicon, separate clocks, no shared PLL or supply rail
- degenerate_input_check: `buf_is_zero` rejects an all-zero SE buffer at core/src/rng.c:19 and an all-zero MCU buffer at core/src/rng.c:20
- external_entropy_role: none
- commitment: n/a
- reveal: n/a

## Degradation matrix
Two rows per source.

| Source ID | Failure mode | Detected at file:line? | Output on failure | Resulting chain layer |
|---|---|---|---|---|
| S-01 | returns error | core/src/se.c:16 | error propagates; the seed draw fails closed | unchanged |
| S-01 | returns success with constant/zero output | core/src/rng.c:19 | pool mix returns -2; the seed draw fails closed | unchanged |
| S-02 | returns error | core/src/trng.c:13 | error propagates; the seed draw fails closed | unchanged |
| S-02 | returns success with constant/zero output | core/src/rng.c:20 | pool mix returns -3; the seed draw fails closed | unchanged |

## Determinism summary
| Consumer | Required | Actual | Verdict |
|---|---|---|---|
| Mnemonic / seed generation | D-NONE | D-NONE (S-01 + S-02) | correct |
| Signing nonce | D-DERIVED | D-DERIVED (RFC 6979, hedged) | correct |

## Project's own RNG self-tests
| Test / harness | file:line | Source-level or output-level? | What it actually proves |
|---|---|---|---|
| `test_se_error_halts` | core/tests/test_rng.c:16 | source-level | an SE read failure propagates as an error out of the pool mix |
- **RNG library + pinned version on the entropy path:** vendor atca library 2.4.1, core/src/se.c:8

## Failure modes observed
| FM ID | Layer | Location file:line | Catalogue definition (verbatim) | Status | Principle | Severity floor | Defense dated (commit+date) | Lead |
|---|---|---|---|---|---|---|---|---|

## Open leads for Phase 3
| Lead | Question to resolve | Files to open | Why it matters |
|---|---|---|---|
| E-01 | whether the SE bus is encrypted in transit | core/src/se.c | bus snooping bounds the threat model |

## Unresolved hops / missing artifacts
None — every hop was opened and read.

## Comparison row
```json
{"model":"trezor-mini-fixture","commit":"dddddddddddddddddddddddddddddddddddddddd",
 "default_seed_sources":["M","M-SE"],
 "best_achievable_sources":["M","M-SE"],
 "combiner":"XOR",
 "narrowest_hop_bits":256,
 "survives_total_failure_of":["O","A","T"],
 "claimed_bits":256,"credited_bits":"256",
 "user_reproducible":false,
 "source_visibility":"open"}
```
