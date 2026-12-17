# Entropy Source Taxonomy & Analysis Procedure (M/O/A/T)

How to use: this file supplies the **vocabulary and procedure** for Phase 2b (`audit-notes/entropy.md`) and for the report's `## Entropy source analysis (M/O/A/T)` section. It is **module-independent** — it applies to MCU firmware, Android/Linux devices, Java Card applets, companion software and software wallets alike. Module files supply platform specifics (`MODULE_A §A.4`, `MODULE_B §B.4`, `MODULE_C §C.4`, `MODULE_D §D.4`, `MODULE_E §E.4`); this file supplies the classification.

**This file introduces NO new principle and NO new sweep family.** Every finding produced under it maps to existing **P-03, P-04, P-05, P-16, P-17** and is hunted with existing **SW-02, SW-03, SW-04, SW-05, SW-16, SW-17**. Do not invent a `P-27`.

**Scope boundary:** this analysis runs from the physical noise process to the moment generated key material reaches its consumer. Protection of that material *at rest* — storage encryption, wipe-on-lock, anti-bruteforce — is P-07/P-19/P-26 and belongs in the normal deep dives, not here.

---

## §1 Why layers

An entropy chain crosses trust boundaries that fail independently and are usually maintained by different people. Naming the layer a failure occurs at is what makes the failure *actionable*, and — more importantly — the layer model answers the two design questions that a linear chain trace cannot:

1. **Detection:** would a failure at this layer be noticed, and by what?
2. **Tolerance:** if this layer produced no entropy at all, would the chain still deliver?

A chain can be fully resolved, every hop documented, and still be one build-flag away from catastrophe if the answer to both questions is "no". See §8.

---

## §2 The four layers

### M — Metal (hardware)

Bits produced by a physical noise process in silicon or an attached device; product code only reads a register or issues a command.

**Identity test:** strip away all software state and the bits still differ across identical devices given identical inputs. If you can predict the output from software state alone, it is not M.

| Platform | Symbols to resolve | Caveat |
|---|---|---|
| STM32 | `RNG->DR`, `HAL_RNG_GenerateRandomNumber`, `RNG_SR` (`SECS`/`CECS`), `__HAL_RCC_RNG_CLK_ENABLE` | F0/F1 families have no RNG peripheral; error flags must be read; the clock gate must be enabled or reads return stale data |
| nRF52 | `NRF_RNG`, `nrf_drv_rng_*`, `sd_rand_application_vector_get`, `nrf_crypto_rng` | `DERCEN` (bias correction) off ⇒ biased output; SoftDevice arbitrates access |
| ESP32 / -S3 / -P4 | `esp_random`, `esp_fill_random`, `bootloader_random_enable`, `RNG_DATA_REG`, `WDEV_RND_REG` | **Only a true source when RF (WiFi/BT) is active or the SAR-ADC noise source is enabled.** Otherwise the register is fed from a deterministic clock-derived source — reclassify as A / `D-PUBLIC` (FM-M6). Key generation in the bootloader or before RF init is the classic trap |
| ATSAMD51 / SAM | `TRNG` peripheral registers | absent on several parts in the family — confirm against the datasheet for the exact part, not the family |
| Kendryte K210 (MaixPy/Krux-class) | — | **No conventional TRNG.** Any code or documentation claiming a hardware source on K210 is a false claim (FM-M5); a sound chain here must be T-rooted with conditioning |
| Secure elements | ATECC608 `atcab_random`, Optiga `GetRandom`, STSAFE, NXP JCOP | **A secure element is layer M, always** — it is a physical noise source in silicon that product code reads over a bus. It is never `T`: no human mediates it. Response status **and** length must be checked (FM-M7); the SE's internal DRBG is closed silicon — state it as a scope boundary, never assume it good |
| Java Card | `RandomData.ALG_TRNG` (JC 3.0.5+) | `ALG_SECURE_RANDOM` is **not** M — see layer O |

**M can guarantee:** unpredictability, if and only if the noise source is healthy and continuously tested.
**M cannot guarantee:** that it is actually being used. Whether the product reaches this layer at all is an O-layer question.

### O — Operating system / runtime / port layer

A kernel, RTOS, language runtime, or port shim that **pools, conditions and delivers** entropy, with its own policy for where it sources from and what it does on failure.

**Identity test:** product code asks a platform API for bytes and does not itself compute them.

| Platform | Symbols to resolve | Note |
|---|---|---|
| Linux / POSIX | `getrandom(2)`, `/dev/urandom`, `/dev/random`, `arc4random_buf` | early-boot CRNG-not-ready; seed files baked into golden images clone across devices |
| Android / Java | `SecureRandom`, `SecureRandom.getInstanceStrong()`, `KeyGenParameterSpec`, `setIsStrongBoxBacked`, `PRNGFixes` | `new SecureRandom(seed)` and `setSeed` are provider-dependent — on some providers they **replace** rather than supplement; an explicitly requested `"SHA1PRNG"` is a lead |
| Java Card | `RandomData.getInstance(ALG_SECURE_RANDOM)`, `ALG_PRESEEDED_DRBG` | the card OS DRBG is **O, not M**. `ALG_PSEUDO_RANDOM` is **A** and forbidden for key material |
| MicroPython | `machine.rng`, `pyb.rng`, `os.urandom`/`uos.urandom`, `ports/*/rng.c`, `MICROPY_HW_ENABLE_RNG`, `MICROPY_PY_UOS_URANDOM` | **where FM-O1 lives** — the port decides M-or-A from a build macro |
| ESP-IDF | `esp_fill_random`, `esp_random` as an API | delivery layer sitting over the M caveat above |
| Zephyr | `sys_csrand_get`, `entropy_get_entropy`, `CONFIG_ENTROPY_GENERATOR`, `CONFIG_CSPRNG_ENABLED`, **`CONFIG_TEST_RANDOM_GENERATOR`** | the last is a test PRNG selectable from `prj.conf` — the Zephyr shape of FM-O1 |
| Python | `os.urandom`, `secrets` | |
| Node / browser | `crypto.randomBytes`, `crypto.getRandomValues`, `crypto.randomFillSync` | React Native: a missing `react-native-get-random-values` polyfill silently degrades library RNG |
| Rust | `getrandom`, `OsRng`, `rand::thread_rng` | `StdRng::seed_from_u64`, `SmallRng` are **A** |
| Go | `crypto/rand` (O) vs `math/rand` (A) | |
| Windows / macOS | `BCryptGenRandom`, `RtlGenRandom`, `SecRandomCopyBytes` | |

**The canonical O-layer failure.** A build or port configuration causes the OS/port layer to bind its RNG entry point to a *software PRNG* instead of the hardware peripheral, while the application layer's mapping macro still calls the result a TRNG and mixes it with predictable device state. **The application cannot detect the substitution:** the API name, signature, return length and output distribution are all indistinguishable from the healthy case. See `ex-c-01b` for the worked chain and `ex-c-05` for the mixing half. This shape is FM-O1, and it is the reason §8 exists.

**O can guarantee:** consistent delivery, pooling, and (on a general-purpose OS) conditioning across many sources.
**O cannot guarantee:** that the underlying source is physical. That is decided by configuration, which is why configuration is in scope.

### A — Application

Bits computed by code that ships in the product — **including vendored libraries and submodules** — from a state variable.

**Identity test:** given the state, the bits are reproducible. **Everything in layer A is deterministic**; the only question is where the state came from, and that is an M/O/T question.

Symbols: `rand`/`srand`, Python `random.*`, `Math.random`, `java.util.Random`, `yasmarang`/`pyb_rng_yasmarang`, xorshift/LCG/Mersenne Twister, mbedTLS `mbedtls_ctr_drbg_*`/`mbedtls_entropy_func`/**`MBEDTLS_TEST_NULL_ENTROPY`**, wolfSSL `WC_RNG`/`CUSTOM_RAND_GENERATE`/**`WOLFSSL_GENSEED_FORTEST`**, trezor-crypto `random32`/`random_buffer`/`RAND_PLATFORM_INDEPENDENT`, libsecp256k1 `secp256k1_nonce_function_rfc6979`/`ndata`/`secp256k1_context_randomize`/`aux_rand32`, BIP32 CKD, BIP85, HKDF, `SHA256(seed||counter)` expanders, Java Card `RandomData.ALG_PSEUDO_RANDOM`.

**A can guarantee:** cryptographic expansion and mixing quality — a good DRBG over a good seed is correct and normal.
**A cannot guarantee:** entropy. A layer-A construct never creates entropy; it only spends what it was seeded with (§3 rule 7).

### T — Touch (human and human-mediated input)

Entropy supplied by a person, or by a sensor whose signal a person sets up, at wallet-setup time.

Shapes: dice-roll entry, coin flips, camera frame capture (`sensor`, `ov2640`, `dvp` — SeedSigner/Krux class), microphone, touchscreen/keypad inter-keystroke timing, accelerometer/shake, floating-pin ADC sampling, user-supplied hex or passphrase, "roll your own entropy" menus.

**T can guarantee:** independence from the device's silicon and firmware — the one source an attacker who owns the supply chain cannot precompute.
**T cannot guarantee:** the bit count claimed for it. T entropy is almost always over-credited (§7).

---

## §3 Classification rules

Apply these mechanically.

1. **Label the hop, not the call.** A chain is a sequence of hops; each hop carries exactly one layer. `esp_random()` called from product code is an **O** hop whose upstream is an **M** hop *conditional on RF being enabled*. Record both hops.
2. **Deepest-resolved-source rule.** The chain's layer is that of the deepest hop you actually **opened and read**. If you stopped at `os.urandom`, the chain is **O** and everything below is `UNRESOLVED` — never assumed M.
3. **Naming is not a layer.** `CHIP_TRNG_32()`, `hw_random()`, `getTrueRandom()`, `SecureRandom` are names. Only the definition decides. Canonical traps: `ALG_SECURE_RANDOM` is O; `ALG_PSEUDO_RANDOM` is A.
4. **Branch hops.** Where the layer is chosen by a macro value, weak-symbol resolution, an `#else` path, a runtime platform check, or a `try`/`catch` fallback, record a **branch hop** listing *every* candidate definition and which one links **per production target** (`MODULE_A §A.4` step 3; RUNBOOK "build-behavior questions are answered from build files"). A branch that *can* resolve to A while the code claims M is reportable regardless of which one currently links — severity floor High per `SKILL.md`.
5. **Weakest-link rule.** A chain's quality is the weakest hop that **replaces** rather than **adds to** its input. `REPLACE` and `SELECT` inherit the replacement's layer; only genuine mixing (§7) can take the maximum.
6. **Vendored code that ships is layer A of this product.** `external/`, `third_party/`, submodules — in scope, per RUNBOOK Phase 1.
7. **Expansion is not generation.** Hash, KDF, CKD, DRBG and stretch functions preserve entropy; they never create it. Always report the **input min-entropy in bits**, never the output width. 128 bits hashed to 512 bits is 128 bits.

---

## §4 Draw-event lifecycle

*When* entropy is drawn changes the attack model, so every source carries a draw class.

| Class | Meaning | Why it matters |
|---|---|---|
| `PROVISION` | drawn at factory/manufacture — SE pairing secrets, attestation keys, device identity | weak here means every unit is identically weak, permanently; **no field update can fix already-minted material** |
| `SETUP` | one-shot wallet creation — seed/mnemonic | weak here is permanent and unrecoverable for that wallet, and invisible afterwards |
| `PER-TX` | every signature — ECDSA `k`, Schnorr nonce | weak here leaks the private key after 1–2 signatures; volume makes even small bias exploitable |
| `PER-SESSION` | channel/pairing/ECDH keys, blinding factors | reuse ⇒ replay, MITM, side-channel |
| `BOOT` | pool initialisation, reseed at startup | determines whether `SETUP` draws are safe at all on first boot |

Also record, per source: **frequency** (once / per-operation / periodic) and **persistence** (is the output stored, or ephemeral?).

**Rule:** a source's severity floor is set by its **earliest and most persistent** consumer. The same weak PRNG is Critical at `PROVISION`/`SETUP` (permanent, unfixable) and Critical for a different reason at `PER-TX` (key extraction). Cross-ref FM-X4.

---

## §5 Adversary access

Orthogonal to determinism — a value the attacker can **set** is far worse than one they can merely **read**. Record an access label per source, with the `file:line` of the interface that grants it.

| Label | Meaning | Examples |
|---|---|---|
| `OBSERVE` | attacker can learn the value | device UID printed on the case, MAC broadcast, timestamps, boot counter, public block data |
| `INFLUENCE` | attacker can steer or set the value | host-supplied bytes reaching the pool, camera pointed at an attacker-chosen scene, network-derived values, user-visible dice |
| `INDUCE-FAIL` | attacker can force the source to degrade | voltage/EM/temperature glitching of the noise source, clock manipulation, brownout timed to the draw |
| `NONE` | no reachable interface | |

Rules:
- **XOR-mixing with an `INFLUENCE` source is strictly worse than not mixing at all** — an adaptive attacker cancels the other input (§7 rule 2).
- An `INDUCE-FAIL` source with no health test is an **undetectable** downgrade — this is the detection question of §8 in its sharpest form.
- `D-PUBLIC` + `OBSERVE` is the classic "device UID as entropy" defect (FM-M10).

### `INFLUENCE` is not the whole story: commitment inverts it

The `INFLUENCE` label above captures only the *hostile external party* reading. **Where external entropy is bound by a device-side commitment, it functions as a user-side verification mechanism against a compromised or entropy-crippled device, and must be credited as such** — not dismissed as "adding no security margin."

The shape: the device HMACs or hashes its own contribution into a commitment and sends that to the host **before** the host supplies its own; the prior round's device contribution is then revealed so the host can check it against the commitment. The device cannot choose its contribution after seeing the host's, so it cannot steer the result — which is exactly the protection a user needs against a backdoored RNG in silicon they cannot inspect. Grading such a protocol as a neutral or negative `INFLUENCE` input **inverts the threat model**.

Record per mixing site: `external_entropy_role ∈ {adversarial, user-verification, both, none}`, with the `file:line` of the commitment and of the reveal, or `none found` (§7 rule 8). `both` is common and correct: a hostile host can still bias the result within its own contribution, while an honest user gains verifiability.

---

## §6 Determinism labels

| Label | Meaning | Verdict |
|---|---|---|
| `D-NONE` | non-deterministic physical source | required for seed generation |
| `D-SEEDED` | deterministic function of a seed that is itself `D-NONE` | acceptable **iff** the seed is ≥128 bits from a healthy source, the algorithm is a CSPRNG, and state is not persisted, cloned or fork-inherited |
| `D-DERIVED` | deterministic function of long-lived secret key material — RFC 6979 `k`, BIP32 CKD, BIP85 | **correct and required for signing nonces; catastrophic for seed generation** |
| `D-PUBLIC` | deterministic function of observable or guessable values — `HAL_GetTick`, `SysTick->VAL`, RTC, `UID_BASE`/MAC/eFuse serial, boot counter, `time(NULL)`, fixed constants, uninitialised RAM | always a finding on any key or nonce path |

### Determinism by consumer

| Consumer | Required | Wrong choice ⇒ |
|---|---|---|
| Mnemonic / seed generation | `D-NONE` (optionally plus T) | `D-DERIVED` or `D-PUBLIC` ⇒ every wallet reproducible — Critical |
| ECDSA `k` / Schnorr nonce | `D-DERIVED` (RFC 6979 / BIP 340) **or** `D-NONE` with hedging | weak `D-SEEDED`/`D-PUBLIC` ⇒ key extraction from 1–2 signatures |
| Symmetric IV / nonce (GCM, CTR, ChaCha) | `D-NONE`, or a counter with proven per-key uniqueness | repeat ⇒ keystream reuse, forgery |
| KDF salt | uniqueness is the requirement; `D-NONE` preferred | fixed salt ⇒ precomputation |
| Blinding factors, anti-exfil nonces, SE pairing secrets, ephemeral ECDH | `D-NONE` | reuse ⇒ side channel, replay, MITM |

**Hedging.** `RFC 6979 + ndata` extra entropy, or BIP 340 `aux_rand`, is `D-DERIVED` with a `D-NONE` component and is the recommended hardware-wallet posture: deterministic nonces are immune to RNG failure but exposed to differential fault attacks (two signatures over the same message, one glitched, recovers the key). **Absence of hedging is at most Low/Info with that rationale stated.** See `ex-c-16`, `ex-rs-16`.

---

## §7 Mixing and combiner analysis

Combiner taxonomy: `XOR` · `HASH` (SHA-2/3, BLAKE2 over a length-prefixed concatenation) · `DRBG-RESEED` (HMAC/CTR-DRBG additional input) · `CONCAT-TRUNCATE` · `ARITHMETIC` (add/multiply/modulo) · `REPLACE` (one source overwrites another) · `SELECT` (a branch picks one).

1. **`REPLACE` and `SELECT` are not mixing.** Reading them as mixing is the single most common misclassification. Label them and apply the weakest-link rule (§3 rule 5).
2. **XOR versus hash.** XOR of genuinely independent sources is entropy-preserving in theory but performs **no conditioning** — biased ⊕ biased stays biased and structure survives. `HASH` over the length-prefixed concatenation of all inputs is the required posture; `ex-c-05` is exactly this BAD/GOOD contrast. XOR with an `INFLUENCE` source (§5) is worse than not mixing.
3. **`ARITHMETIC` combiners are broken by default** — modular addition of a biased source preserves the bias; multiplication can collapse toward zero.
4. **Mixing never repairs a dead source.** For every combiner build the **degradation matrix**: for each input, if this source returns zero / a constant / an error, what is the output's entropy and layer? A chain that degrades to `A`/`D-PUBLIC` when one source fails is the FM-O1 shape.
5. **Independence must be asserted, not assumed.** Min-entropy is additive only across *independent* sources. Two sources derived from the same clock, or an ADC and a timer sharing a PLL, are **not** independent and credit only once. State the independence claim per mixing site and justify it.
6. **Entropy accounting is min-entropy**, capped at the output width and at the DRBG state width. **A continuous health test is never a basis for a min-entropy claim** — repetition-count and adaptive-proportion tests detect a source that has *died*, not one that was always weak; they bound nothing from below. A credited-bits figure must rest on a vendor or standards min-entropy assessment, an explicitly stated conservative assumption, or be recorded as `UNKNOWN`. Credit conservatively:
   - **dice:** `log2(6) = 2.585` bits per roll for a *fair* die; real dice are biased, so implementations commonly credit 2.5 or 2.0. **99 rolls ≈ 256 bits; 50 rolls ≈ 129 bits.** Any UI or documentation claiming 256-bit security from 50 rolls is FM-T1.
   - **coin:** 1 bit per flip; 256 flips for 256 bits.
   - **camera frame:** credit **sensor-noise** bits, never pixel count. A static scene, covered lens or bright even lighting approaches zero. Requires conditioning (hash the whole frame) *and* a stated noise assumption. Note the dual trust role: on SeedSigner/Krux-class devices the camera is both an entropy source and an untrusted QR input path — audit both.
   - **floating-pin ADC:** LSB only, typically well under 1 bit per sample, strongly autocorrelated at high sample rates and coupled to mains hum — require decimation, conditioning and a health test.
   - **keystroke / touch timing:** bounded by the tick resolution actually used. `HAL_GetTick()` at 1 kHz yields near-zero usable bits if the attacker knows the session length.
7. **Order and domain separation.** Fix the source order and use length prefixes or domain tags before hashing, or two different source sets collide. Record an `ordering_binding` per mixing site from the closed set `commitment` · `fixed-width-first` · `length-prefixed` · `domain-tagged` · `none` · `n/a-commutative`.
   - **For any `HASH` combiner you must state why the concatenation is injective.** `SHA256(a[32] || b[len])` is injective because the *first* field is fixed-width — say so; that reasoning is the finding, not the hash choice.
   - `n/a-commutative` is legal **only** for `XOR`, and must be justified.
8. **External-party inputs: open the protocol, not just the call.** Where a mixing site accepts input from an external party (host, companion app, QR), open the surrounding function **and the protocol state machine**. Record whether the device **commits** to its own contribution before receiving the external one, and whether the prior contribution is later **revealed** for verification. Cite `file:line` for the commitment and the reveal, or state `none found` explicitly. A commitment changes what the external input *is* — see §5.
9. **Degenerate input detection.** For every mixing site, state whether a syntactically successful but semantically empty contribution — an all-zero buffer, a short read, a caller-supplied buffer left unmodified — is detected. **A boolean success return is not sufficient**: a secure element that returns "OK" with a zeroed buffer turns an XOR into a no-op and silently drops the chain to single-source, undetected (FM-M7). Record the check's `file:line` or `none found`.
10. **Two-stage conditioning (what the standards actually require).** The standards do **not** say "mix only at the end." SP 800-90B requires **per-source** conditioning and health testing before entropy may be credited at all; SP 800-90C then combines the already-conditioned sources at the construction level. A design that skips source conditioning and hashes once at the end fails 90B regardless of how good the final hash is. **Correct posture: condition early, combine full-width at delivery.**
11. **User entropy must be additive, never substitutive.** A "dice-only" or "use my own hex" mode that *discards* the hardware source moves the entire chain to T and must be flagged as a design decision with its bit accounting stated (FM-T3).
12. **State hygiene.** Where does DRBG state live? Persisted to flash (clone risk)? Inherited across fork/task/deep-sleep? Restored from a seed file baked into a golden image? Reseeded after wake?
13. **Check the consumer's call site**, not the RNG module's docstring, and confirm the consumer fails closed on error.

---

## §8 Detection and tolerance by layer — the design lens

This is what makes M/O/A/T a design framework rather than a filing system. For each layer, answer two questions **separately**.

### Detection — would a failure at this layer be noticed, and by what?

Record the mechanism with `file:line`, and state what it can and cannot catch.

| Layer | Detection mechanisms to look for | Typical gap |
|---|---|---|
| M | peripheral status/error flags (`SECS`/`CECS`), busy-flag polling before read, continuous health tests (repetition count, adaptive proportion), start-up tests | flags read but not acted on; no continuous test at all |
| O | are the API's error returns actually checked, or swallowed (`unwrap_or`, `catch {}`, ignored `errno`, short `read()` unhandled)? | silent fallback instead of a hard failure |
| A | self-tests, sanity checks, known-answer tests — and whether they test the **source** or merely the **output** | output-level tests that a PRNG passes trivially |
| T | enforced roll counts, entered-value validation, user re-confirmation; **an independently reproducible derivation path** — can the user recompute the resulting seed from their own dice rolls on separate hardware? | "skip" path, or no count enforcement; a derivation the user cannot reproduce, so the device's use of their input is unverifiable (FM-T9) |

**Cross-layer detection — can layer N detect a failure in layer N−1?** Usually **no**, and stating that explicitly is the point. The FM-O1 case is exactly this: the application cannot detect that the port layer substituted a software PRNG, because name, signature, return size and output distribution are all indistinguishable. **Any design whose only entropy assurance lives above the layer that can fail has no detection at all.**

Corollary already in the skill: a repeat-value check (`chip == last`) detects a *stuck* source, never a *predictable* one — that is output-level detection masquerading as source-level detection (`ex-py-03`). **Entropy quality is established at the source, not at the output.**

### Tolerance — if this layer yielded zero entropy, what would the chain still deliver?

This is the degradation matrix (§7 rule 4) read per layer rather than per source. **Tolerance exists only where a genuinely independent layer contributes through a real combiner.** Mixing M+O+A+T through a hash means any single layer collapsing to a constant still leaves the others' min-entropy intact. Mixing a healthy source with `D-PUBLIC` values adds nothing — that is the *appearance* of tolerance without tolerance, and it is the second half of the FM-O1 failure.

Output a **layer resilience matrix** (per layer: detection mechanism / what it misses / tolerance if zeroed / independent survivors) and a **survivability verdict** — which single-layer total failures does this chain survive? — expressed as a set, e.g. `survives {M} only if T enrolled; does NOT survive {O} — single point of failure`.

### What good looks like, per layer

- **M** — multiple independent noise sources; status flags checked; continuous health tests; **fail-closed** (halt, never substitute).
- **O** — *no fallback path at all*: a missing hardware source should be a **compile-time error**, not a runtime substitution. Error returns checked. Versions pinned.
- **A** — CSPRNG seeded from a hashed multi-source pool with domain separation; no test/debug path reachable in production; output length never confused with entropy.
- **T** — additive (never substitutive) user entropy, with enforced bit accounting and hash conditioning. **Reproducibility is the strongest assurance available at this layer**, because it is the only one that requires *no trust in the device*: if the vendor documents the derivation so a user can recompute the seed from their own dice rolls on separate hardware, the user can prove their entropy was actually used. Everything else at layer T asks the user to trust the very device they are hedging against. Absence of a reproduction path is FM-T9.

**The design conclusion this framework produces:** cross-layer mixing through a proper extractor is the *only* mechanism that provides tolerance, precisely because no layer can validate the one beneath it.

---

## §9 Failure-mode catalogue

Reference these IDs from `entropy.md`, findings and the report.

**Layer M**
- `FM-M1` peripheral or its clock never enabled
- `FM-M2` status/error flags ignored (`SECS`/`CECS`; bias correction left off)
- `FM-M3` warmup samples not discarded
- `FM-M4` data register read faster than generation (busy flag unpolled) ⇒ repeats
- `FM-M5` platform has no TRNG but code or docs claim one (K210 class)
- `FM-M6` **ESP32 `esp_random()` used without RF or SAR-ADC noise enabled**
- `FM-M7` SE response status/length unchecked ⇒ a zeroed buffer accepted as entropy
- `FM-M8` no on-line health test ⇒ EM/voltage biasing of the noise source is undetectable
- `FM-M9` single boot-time read cached and reused as "hardware entropy"
- `FM-M10` static device-unique values (UID/MAC/eFuse serial) treated as entropy
- `FM-M11` degenerate fail-closed: source failure produces an unbounded spin or hang with no timeout, watchdog escape, or user-visible error

**Layer O**
- `FM-O1` **config-driven downgrade** — port/OS layer binds its RNG entry point to a software PRNG from a build macro while the app layer still calls it a TRNG (`ex-c-01b`)
- `FM-O2` weak-symbol or `#else` fallback in the port or a vendored runtime (`ex-c-02`)
- `FM-O3` silent error swallowing — `getrandom` `EAGAIN`, short `read()`, `unwrap_or`, `catch { fallback }` (`ex-rs-03`)
- `FM-O4` early-boot / not-yet-seeded pool; seed files in golden images cloned across devices
- `FM-O5` Android `SecureRandom` seeded or provider-pinned (`setSeed` replacing, `"SHA1PRNG"`, missing `PRNGFixes`); userspace keygen instead of Keystore/StrongBox
- `FM-O6` simulator/emulator/SDK build stubs the RNG — **Critical floor if any shipping path reaches it**
- `FM-O7` platform RNG interface compiled out and the app layer falls back to a language `random` module
- `FM-O8` platform CSPRNG re-seeded by app code with weak material
- `FM-O9` Java Card `ALG_PSEUDO_RANDOM` for key material, or `ALG_SECURE_RANDOM` requested inside a `CryptoException.NO_SUCH_ALGORITHM` catch that substitutes
- `FM-O10` fork/thread/task inherits an unreseeded pool

**Layer A**
- `FM-A1` non-CSPRNG for key material — `rand`, `random.randrange` (`ex-py-04`), `Math.random` (`ex-js-12`), `java.util.Random`, yasmarang/xorshift/MT
- `FM-A2` CSPRNG seeded from `D-PUBLIC` — `srand(HAL_GetTick())` (`ex-c-04`)
- `FM-A3` fake health test — `len(set(data)) > 8` (`ex-py-03`); `chip == last` detects *stuck*, never *predictable*
- `FM-A4` truncation, low-bits-only, or modulo bias
- `FM-A5` expansion mistaken for generation
- `FM-A6` broken mixing per §7 (`ex-c-05`)
- `FM-A7` deterministic test/debug/simulator seed reachable in production
- `FM-A8` nonce sins — weak-PRNG `k`, `k` reuse, host-supplied `k` (`ex-java-16`), missing RFC 6979 (`ex-c-16`), unbound BIP 340 nonce, MuSig2 reuse
- `FM-A9` entropy function return code ignored / uninitialised buffer used on error
- `FM-A10` key generation before the pool is ready
- `FM-A11` raw entropy or DRBG state persisted to flash, logs, screen or QR (see also P-07)
- `FM-A12` modulo bias mapping entropy to a wordlist index or dice to seed bytes

**Layer T**
- `FM-T1` bit accounting absent or wrong (e.g. 3 bits credited per roll; "256-bit" from 50 rolls)
- `FM-T2` no conditioning — roll digits mapped directly to seed bytes or word indices instead of hashing the sequence
- `FM-T3` substitutive user entropy ("dice-only" mode, verbatim user hex)
- `FM-T4` human-chosen words or passphrase credited as full entropy
- `FM-T5` sensor entropy with no noise estimate (covered lens, static scene, silent room, correlated ADC)
- `FM-T6` roll/entropy state displayed, logged, or recoverable after generation
- `FM-T7` mapping bias when folding 1–6 into bits
- `FM-T8` required roll count unenforced, or a "skip" path exists
- `FM-T9` user-supplied entropy with no independently reproducible derivation path
- `FM-T10` a health or fairness test exists but is never called on the generation path
- `FM-T11` final-word completion fills the last word's fresh bits by default, cursor or free choice instead of a fair draw

**Cross-layer**
- `FM-X1` **layer-claim mismatch** — docs, UI or API name assert a hardware TRNG while the resolved chain is A. Reportable in its own right: it defeats the user's risk assessment
- `FM-X2` the chain differs per board or build target
- `FM-X3` the chain differs between bootloader and application
- `FM-X4` the chain at factory provisioning or first boot differs from runtime — keys minted once under a weak chain stay weak forever

**Escape hatch**
- `FM-GAP` no catalogue entry fits this shape; described in prose

### Notes on specific entries

**Imported seeds are not a failure mode.** A seed the user imports (SeedQR, typed
mnemonic, file) cannot be verified by any device: it has whatever entropy its creator
gave it. List the import path in the source inventory with credited bits `UNKNOWN`
and no `FM-*` id. Do not report it as `FM-T4` (that entry is for human-*chosen*
words credited as full entropy) or as a finding of any kind; it is a limitation of
seed import itself.

**`FM-M11` vs. correct fail-closed behaviour.** §8 says fail-closed — halt, never substitute — is the *recommended* M-layer posture. `FM-M11` therefore covers **only the unbounded or silent variant**: an infinite retry loop with no timeout, no watchdog escape, and nothing shown to the user. A clean halt with a visible error is the correct design and must not be reported under this ID. Note also that `FM-M4` is specifically *"data register read faster than generation (busy flag unpolled)"* — a target that polls the busy flag correctly but then spins forever on failure is `FM-M11`, not `FM-M4`.

**`FM-GAP` is the pressure valve.** When a real defect has no matching catalogue entry, use `FM-GAP` and describe the shape in one line — do **not** repurpose the nearest-looking ID. Silent repurposing corrupts every downstream aggregation that counts FM frequencies. The cell must open with the literal text `no catalogue entry fits this shape` followed by a one-line shape description. Repeated `FM-GAP` shapes are a signal that the catalogue needs a new entry.

**Defense dating.** Where you credit a defense, `git log --follow` the defending file, record the introducing commit and date, and note which released versions contain it. An inherent design and a next-day hotfix produce completely different affected-version tables (RUNBOOK "Mitigation archaeology").

---

## §10 The project's own RNG self-tests

Record whether the project ships entropy tests at all (`test_rng*`, NIST/CAVP vectors, dieharder/PractRand harnesses, CI jobs), and classify each:

- **Source-level** — exercises the physical/OS source, the health-test logic, or the failure paths (e.g. simulates a TRNG error and asserts the code halts).
- **Output-level** — statistical tests over generated bytes.

**Output-level tests on a PRNG always pass and prove nothing.** A project whose only entropy assurance is output-level has an assurance gap worth stating even when the current chain is healthy — it is the testing analogue of `chip == last`.

Also record the **RNG/crypto library and pinned version** on the entropy path, so a vendored library with a known RNG CVE surfaces (cross-ref P-15/SW-15).

---

## §11 Required output format (`audit-notes/entropy.md`)

> **This skeleton is parsed by a machine validator.** Section headings and table column names below are the schema — the validator reads them from *this file*. Whoever edits §11 must keep every table valid GFM (header row, then a `|---|` delimiter row) or the validator cannot read the agent's output at all.

Follow this skeleton. **All four `## Layer` headings must be present** — `N/A — <reason>` is a valid body; silence is not a result. **Both mandatory chain headings must be present**; if the target does not generate seeds, say so explicitly rather than inventing a chain. **Phase 2b writes no findings** — unresolved items become `E-01…E-nn` leads for Phase 3.

### Rules the validator enforces

**Provenance.** The commit is supplied to you by the harness. Use it verbatim. Never write `UNVERIFIED`, `TODO`, `XXXX`, `YYYY-MM-DD` or an unfilled `<placeholder>` in any field — a run that cannot be pinned to a commit is aborted rather than reported.

**Citations.** Every quote is checked against the pinned tree, byte for byte after whitespace normalisation.
- Prefer the fence-info form so the quote binds unambiguously to its citation:
  ````
  ```c core/embed/sys/rng/build.rs:5-14
  <exact lines from the file>
  ```
  ````
- `read_file` prefixes lines with `NN | `. You may leave those in; the validator strips them.
- Use `...` alone on a line to elide; any *other* token difference is a mismatch.
- **Build-system guards must cite the file the build actually uses at the pinned commit**, discovered by reading the build files present in the tree — never from prior knowledge of how the project used to be built. The cited lines must contain the guard construct itself (`#error`, `static_assert`, `bail`, `compile_error!`, `panic!`, `cfg!`, …). Citing a build file that merely exists is not evidence.

**Tables.** One row per line. A literal `|` inside a cell must be inside backticks or written `\|`. Every table needs its `|---|` delimiter row.

**Widths** are in bits. A bare integer means bits; `32 bytes` means 256. Use `n/a` only for a hop that is a pure passthrough of an unchanged buffer, and say so.

**Credited bits** must carry a machine-checkable basis: `<bits> [basis:vendor|standard|assumption|UNKNOWN] (<where>)`, e.g. `128 [basis:vendor] (ATECC608B datasheet §2.3, quoted docs/se.md:14)`. **Never derive credited bits from output width** (`32 bytes × 8`) — that is §3 rule 7, and a continuous health test is not a basis either (§7 rule 6).

**Severity gating.** If a finding's severity depends on an open `E-*` lead, cap it at `Info` and write `severity-pending: E-nn` in the severity cell.

**`default_seed_sources`** (comparison row) means the sources on the path a user takes **accepting every default, entering no optional menus** — not the best achievable configuration. Optional dice/camera entropy belongs in `best_achievable_sources`.

````markdown
# Entropy Source Analysis (M/O/A/T): <target>
- Commit: <40-char sha>  Date: <YYYY-MM-DD>  Origin: <remote url>  Module: <A-E>

## Entropy source inventory
| ID | Layer | Source / symbol | file:line | Determinism | Draw event | Freq | Persisted | Adversary access | Claimed bits (+where claimed) | Credited bits | Consumers |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S-01 | M | `atcab_random` | src/se.c:120 | D-NONE | SETUP | once | no | NONE | 256 (datasheet §2.3) | 128 [basis:vendor] (ATECC608B §2.3) | seed mix |

## Layer M — Metal
## Layer O — Operating System
## Layer A — Application
## Layer T — Touch
<One subsection per source, or "N/A — <reason>". Each: how it is read, error/health
handling with file:line, output on failure, verbatim quote. Branch hops MUST list every
candidate definition and which one links per target.
For every T source additionally state: enforced count · skip path present/absent ·
conditioning function · mapping method and whether it is bias-free · whether an
independent reproduction path is documented by the vendor (else FM-T9).>

## Layer resilience matrix
| Layer | Detection mechanism (file:line) | What it cannot catch | Tolerance if this layer yields zero | Independent survivors |
|---|---|---|---|---|
- **Cross-layer detection:** <can any layer detect a failure beneath it? usually no — state it>
- **Survivability verdict:** survives total failure of {<set>}; single point(s) of failure: {<set>}

## Chain: mnemonic / seed generation
| # | Source ID | Hop | Op | Layer | file:line | Symbol / branch | Resolves to | Determinism | width_in | width_out | Opened? |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | S-01 | SE random read | read | M | src/se.c:120 | `atcab_random` | 32-byte buffer | D-NONE | n/a (source) | 256 | yes |
- **Weakest link:** <hop + why it is the weakest — this is a judgement and must be justified here>
- **Verdict:** <M/O/A/T-rooted | UNVERIFIED>  **Entropy at consumer:** <bits, with basis — never output width>
<or "N/A — this target does not generate seeds; it receives them from <X> (file:line)">

## Chain: signing nonce
| # | Source ID | Hop | Op | Layer | file:line | Symbol / branch | Resolves to | Determinism | width_in | width_out | Opened? |
|---|---|---|---|---|---|---|---|---|---|---|---|
- **Scheme:** RFC6979 | hedged | BIP340 (+aux_rand?) | random | host-supplied | UNVERIFIED
- **Host can supply k:** <y/n + file:line>  **Low-S normalization:** <file:line>  **Verdict:**

## Chain: <other consumer>     (repeat for IV/salt/session/pairing/blinding as present)

`Op` vocabulary: `read` · `combine:<COMBINER>` · `expand` · `transport` · `consume`.
Every hop with `Op = combine:*` MUST have a matching site below.

`concat` is for a loop that repeats the hop(s) above it with a **fresh draw each time** and concatenates the results — e.g. a 32-bit TRNG word read 8 times for a 32-byte buffer. Put it after the per-iteration hop: `width_in` is the per-iteration width, `width_out` the total (`256`), and `file:line` the loop. The per-iteration hop is then not the chain's width. Use it only when each iteration draws new entropy; re-hashing or expanding the same input is `expand`, and combining *different* sources is `combine:<COMBINER>`.

## Mixing & combiners
| Site file:line | Input IDs | Combiner | combined_width_in | width_out | Verdict |
|---|---|---|---|---|---|
| src/rng.c:88 | S-01 + S-02 | XOR | 256 + 32 | 32 | narrowing — see detail |

## Mixing site detail
<One block per site listed above. Every key is required; use `none found` where nothing exists.>

### Site src/rng.c:88
- inputs: S-01 (256 bits), S-02 (32 bits)
- combiner: XOR
- combined_width_in: 256 + 32
- width_out: 32
- ordering_binding: n/a-commutative
- ordering_justification: XOR is commutative; order cannot change the result
- independence: S-01 is SE silicon noise, S-02 is the MCU TRNG peripheral — separate dies, separate clocks, no shared PLL
- degenerate_input_check: none found — only the boolean return of `atcab_random` is tested at src/se.c:124
- external_entropy_role: none
- commitment: n/a
- reveal: n/a

## Degradation matrix
<Two rows per source: one for "returns error", one for "returns success with constant/zero output".>

| Source ID | Failure mode | Detected at file:line? | Output on failure | Resulting chain layer |
|---|---|---|---|---|
| S-01 | returns error | src/se.c:124 | halt | — |
| S-01 | returns success with constant/zero output | none found | XOR becomes a no-op; chain silently single-source | M (S-02 only) |

## Determinism summary
| Consumer | Required | Actual | Verdict |
|---|---|---|---|

## Project's own RNG self-tests
| Test / harness | file:line | Source-level or output-level? | What it actually proves |
|---|---|---|---|
- **RNG library + pinned version on the entropy path:** <name @ version, file:line>

## Failure modes observed
| FM ID | Layer | Location file:line | Catalogue definition (verbatim) | Status | Principle | Severity floor | Defense dated (commit+date) | Lead |
|---|---|---|---|---|---|---|---|---|
| FM-M7 | M | src/se.c:124 | SE response status/length unchecked ⇒ a zeroed buffer accepted as entropy | confirmed | P-03 | High | none | E-02 |

## Open leads for Phase 3
| Lead | Question to resolve | Files to open | Why it matters |
|---|---|---|---|
| E-01 | … | … | … |

## Unresolved hops / missing artifacts

## Verdict block
```json
{"target":"<repo>","commit":"<40-char sha>","commit_date":"<YYYY-MM-DD>",
 "seed_chain":{"rooted_layer":"M|O|A|T|UNVERIFIED","bits":0,
               "narrowest_hop":"<file:line>","narrowest_hop_bits":0,
               "weakest_hop":"<file:line>"},
 "nonce_scheme":"rfc6979|hedged|bip340|random|host-supplied|UNVERIFIED",
 "layers_present":["M","O","A","T"],
 "survives_total_failure_of":["M","T"],
 "single_points_of_failure":["O"],
 "deterministic_inputs":[{"id":"S-03","label":"D-PUBLIC","source":"UID_BASE"}],
 "failure_modes":["FM-O1","FM-A6"],
 "self_tests":"source-level|output-level|none",
 "unresolved":["<missing artifact>"]}
```

## Comparison row
```json
{"model":"<vendor model id>","commit":"<sha>",
 "default_seed_sources":["M","M-SE"],
 "best_achievable_sources":["M","M-SE","T"],
 "combiner":"XOR|HASH|DRBG-RESEED|CONCAT-TRUNCATE|ARITHMETIC|REPLACE|SELECT",
 "narrowest_hop_bits":256,
 "survives_total_failure_of":[],
 "claimed_bits":256,"credited_bits":"UNKNOWN",
 "user_reproducible":false,
 "source_visibility":"open|partial|closed"}
```
````

**Comparison-row notes.** Rows are **models, not vendors** — per `FM-X2` the chain can differ per board or build target, so a vendor-level row is meaningless. Emit the source **set**, not a count: `{M,M}` and `{M,T}` both have two entries but are materially different, because two silicon sources share a supply chain and a T source does not. `source_visibility` distinguishes a verified claim (`open`) from a marketing claim (`closed`).

---

## §12 Mitigating factors — downgrade and annotate, never silently drop

**This audit is read by a human or a more capable agent, so a false positive is cheap and a miss is not.** These are not instructions to stay silent: each names a factor that, where you have confirmed it applies here, reduces a finding to `Info` — stated, with the evidence that it holds. Over-reporting is fine; mis-describing is not.

Downgrade to `Info` with the mitigation cited (do not drop):

- **RFC 6979 deterministic `k` is correct**, not a bug (§6). Report only the *absence of hedging*, and only as Low/Info with the fault-attack rationale.
- **BIP32 / BIP85 determinism is correct** — derived child keys are supposed to be reproducible from the master secret.
- **A CSPRNG in layer A over a healthy M/O seed is normal.** The finding, if any, is in the seed or the fallback branch, not in the DRBG.
- **`os.urandom` / `getrandom` on a general-purpose OS is an acceptable terminal hop.** Record it as `O` with `UNRESOLVED below`, not as a finding — unless early-boot, golden-image or container-clone conditions apply.
- **Test-only RNG stubs are Info**, unless a shipping, SDK or simulator build path reaches them — then the Critical floor applies (FM-O6).

---

## §13 Principle and sweep mapping

| Failure modes | Principle | Sweeps |
|---|---|---|
| `FM-M1`–`FM-M4`, `FM-M7`, `FM-M8`, `FM-M11`, `FM-O3`–`FM-O6`, `FM-A9`, `FM-T10` | **P-03** fail-safe defaults & silent degradation | SW-03 |
| `FM-A1`, `FM-A2`, `FM-A4`, `FM-A5`, `FM-A12`, `FM-T1`, `FM-T4`, `FM-T7`, `FM-T9`, `FM-T11` | **P-04** key derivation & mnemonic generation | SW-04 |
| `FM-A6`, `FM-A10`, `FM-M9`, `FM-M10`, `FM-O8`, `FM-O10`, `FM-T2`, `FM-T3`, `FM-T5` | **P-05** PRNG state & entropy mixing | SW-05 |
| `FM-A8`, `FM-O9` | **P-16** cryptographic primitive misuse | SW-16 |
| `FM-T8`, seed length/checksum issues | **P-17** HD & seed standards | SW-17 |
| `FM-O1`, `FM-O2`, `FM-O7`, `FM-X1`–`FM-X4`, `FM-M5`, `FM-M6` | **P-01**/**P-02** (macro hygiene, submodule fallbacks) with entropy impact scored under P-03/P-04 | SW-01, SW-02, SW-03 |
| `FM-A3`, `FM-A7`, `FM-A11`, `FM-T6` | P-03 (fake tests), P-12 (debug seeds), P-07 (residue) as applicable | SW-03, SW-12, SW-07 |
| `FM-GAP` | whichever principle the described shape violates — **state it explicitly in the row**; `FM-GAP` never maps by default | the sweep for that principle |

**No new principle or sweep family is introduced by this file.** Every `FM-*` id above, including `FM-M11`, `FM-T9` and `FM-GAP`, maps onto the existing P-01…P-26 / SW-01…SW-26 sets.

---

## §14 Standards alignment & further reading

M/O/A/T is not itself a published named standard, but each layer and the detect/tolerate lens correspond to established work. Use these to give findings **normative weight** — "no continuous health tests (NIST SP 800-90B repetition-count / adaptive-proportion)" is materially stronger than "no health tests".

| MOAT element | Corresponds to | Further reading |
|---|---|---|
| **M** — noise source, conditioning, health tests | NIST **SP 800-90B** entropy-source model (noise source → conditioning → health tests → min-entropy estimate); BSI **AIS 20/31** physical class **PTG.3** (physical source plus cryptographic post-processing) — and the BSI requirement that **post-processing must not extend the input data**, which is the width principle stated as a certification requirement | SP 800-90B; AIS 20/31 v3.0; NIST **IR 8446** (NIST/BSI comparison of the two regimes) |
| **O** — pooling and delivery layer with its own sourcing/failure policy | NIST **SP 800-90C** (final, September 2025) RBG constructions: **RBG3(XOR) §6.4** — full-width combine at the point of output — and **RBG3(RS) §6.5** — reseed immediately before generate. **The width of an RBG3(RS)-shaped design is bounded by its reseed interface**: a 256-bit source funnelled through a 32-bit reseed call delivers 32 bits, and that narrow reseed interface is the canonical real-world defect this framework exists to catch | SP 800-90C; NIST IR 8446; BSI-commissioned Linux RNG analyses (Müller); Gutterman, Pinkas & Reinman (2006) |
| **A** — DRBG and expansion in product code | NIST **SP 800-90A** (HMAC/CTR/Hash_DRBG); AIS 31 deterministic classes **DRG.1–DRG.4** | SP 800-90A |
| **T** — human and sensor entropy | **RFC 4086** (BCP 106) on hardware, human and other sources, incl. keystroke timing; AIS 31 **NTG.1** non-physical true RNG | RFC 4086 |
| **Cross-layer mixing for tolerance** (§8) | **RFC 4086** mixing functions — combine several imperfect sources so no single one must be trusted; **Fortuna**/**Yarrow** multi-pool design; AIS 31 **hybrid** classes PTG.3 / DRG.4 | RFC 4086; Ferguson, Schneier & Kohno, *Cryptography Engineering* (Fortuna) |
| **Two-stage conditioning** (§7 rule 10) | SP 800-90B requires **per-source** conditioning and health testing before entropy may be credited; SP 800-90C then combines the conditioned sources at construction level. Hashing once at the end without source conditioning **fails 90B**. Correct posture: condition early, combine full-width at delivery | SP 800-90B + SP 800-90C read together |
| **Fail-closed on source failure** (§8 detection) | AIS 31 total-failure test of the noise source; SP 800-90B continuous health tests | as above |
| **Documenting the entropy source at all** | FIPS 140-3 via the **ESV** (Entropy Source Validation) program — requires noise-source description, min-entropy justification, health tests | FIPS 140-3 / ESV |
| **`D-DERIVED` nonces are correct** | **RFC 6979** (deterministic ECDSA), **RFC 8032** (EdDSA), **BIP 340** (`aux_rand` hedging) | the RFCs / BIP directly |
| **…but hedging beats pure determinism** | fault attacks on deterministic signatures | Aranha, Orlandi, Takahashi & Zaverucha, *Security of Hedged Fiat-Shamir Signatures under Fault Attacks* (EUROCRYPT 2020) |
| **Why `PER-TX` bias is catastrophic** | lattice / hidden-number-problem attacks from minimal nonce leakage | *LadderLeak* (CCS 2020) |
| **Boot-time entropy starvation at scale** (`FM-O4`) | the canonical field study of embedded entropy failure | Heninger, Durumeric, Wustrow & Halderman, *Mining Your Ps and Qs* (USENIX Security 2012); Lenstra et al., *Ron was wrong, Whit is right* (2012) |
| **Layer-specific real-world precedents** | O-layer: Debian OpenSSL (CVE-2008-0166), Android `SecureRandom` Bitcoin thefts (2013). A-layer: **Milk Sad** (CVE-2023-39910) — libbitcoin `bx seed` using Mersenne Twister seeded from 32-bit system time | cited per failure mode |

**Fortuna scope caveat.** Fortuna's defining property is *recovery*: once any source resumes supplying real entropy, the pool heals. **That property requires ongoing output over time and does not apply to a one-shot `SETUP` draw**, where a bad seed is permanent and there is no later round to recover into. On seed-generation chains, cite Fortuna for its **multi-pool tolerance architecture only** — never for recovery. Recovery arguments are legitimate on `PER-TX` and `PER-SESSION` chains, which do keep drawing.

**Citation discipline:** verify exact clause numbers against the current revision before quoting them in a report. Cite the document plus the named mechanism ("SP 800-90B continuous health tests") rather than an unverified section number.

**Where this framework goes beyond the standards:** none of the above treats human/sensor entropy as a co-equal architectural layer with its own failure catalogue — RFC 4086 and NTG.1 acknowledge it but do not develop it. In hardware wallets it is a first-class feature (dice, camera, "roll your own"), and it is exactly where bit-accounting inflation appears. Layer T carries real analytical weight here.
