# Finding & Report Templates

## Finding template (one per finding in `audit-notes/findings.md`)

```markdown
## [F-001] <short title — the defect, not the symptom>
- **Severity:** Critical | High | Medium | Low | Info
- **Attacker:** remote | input | supply-chain | physical | lab | user-error | code-exec | build-change   <one word — see "Severity ceiling">
- **Impact:** theft | key-exposure | forgery | misdirect | dos | info-leak | hardening   <one word — see "Severity ceiling">
- **Confidence:** Confirmed | High | Medium | Low
- **Status:** code-confirmed | consequence-traced | UNVERIFIED  <`Confirmed` alone is read as code-confirmed>
- **Principle:** P-XX <name>
- **Component:** <module / file area>
- **Location:** <path>:<start_line>-<end_line>
- **Affected versions:** <released versions/tags where the bug is LIVE vs mitigated. If a defense defuses the bug in the current tree, cite the mitigation commit hash + date (see RUNBOOK "Mitigation archaeology") — and state plainly that earlier releases remain affected.>

**Evidence** (verbatim quote of the code you read):
```c
<exact snippet>
```

**Trace / execution path:** <step-by-step from attacker-controlled input or failed
control to impact, citing file:line at each hop. For macro/config failures, state
explicitly which fallback the build/linker will resolve.>

**Root cause:** <the mechanical failure — e.g., defined-but-zero macro trap, optimized-away
memset, missing bounds check, non-atomic counter, silent PRNG fallback>

**Exploit scenario:** <who is the attacker (remote host software? physical access? malicious
app?), what they do, what they gain. Be concrete and realistic.
If the outcome is fund loss through a signed transaction, say why that transaction is
VALID: what the signature commits to, and why consensus accepts it. A value the
sighash commits to cannot be lied about — BIP-143 covers the input amount for segwit
v0 and BIP-341 covers every input amount for taproot — so lying about it yields an
invalid signature and a transaction that never confirms, which is a failure to sign,
not a theft. Trace it before claiming the loss.>

**Remediation:** <corrected code or precise change, not just "add bounds checking">

**Layer below:** <REQUIRED when this finding is Medium or higher AND its claim is
that the target never performs some check — "no validation of X", "never verifies
Y", "0 hits for Z". State what the library, OS, or confirmation screen beneath
this code does about it, with `file:line`. "Nothing: <basis>" is a valid answer;
an unread layer is not. Omit the field entirely for findings that are not
absence claims.>

**Follow-through:** <REQUIRED when this finding is Medium or higher AND claims a
check is absent. Write `callers: <file:line of each caller, from grep> ; consumer:
<file:line of the code that uses the value next>`, and for a claim about build
configuration, flags, `#if`, read protection, secure boot or fuses add `; release
build: <file:line in the script or config the RELEASE is actually built with>`.
`callers: none (grep <pattern> — 0 hits)` is a valid answer. See "Follow the value
one hop" below.>

**Why it still lands:** <REQUIRED only when your own Layer below or Consequence
trace names a defence that stops the attack ("rejects", "invalid signature",
"aborts", "prevents") and the severity is Medium or higher: the path AROUND that
defence, with file:line. If there is no path around it, lower the severity
instead.>

**Severity override:** <OPTIONAL. Only when the ceiling below genuinely under-rates
this case: why, with file:line, at least 12 words. Buys one level above the
ceiling, never more.>

**Consequence trace:** <REQUIRED when Status is `consequence-traced`. Where the stated
outcome is enforced or defeated, with `file:line` — the sighash that commits the
value, the consensus rule that rejects the spend, the screen the user must approve.
Following it to a layer that DEFEATS the outcome is a complete answer and the reason
to lower the severity; say so and say what remains. Omit the field and leave Status at
`code-confirmed` if you did not do this — that is an honest, useful answer and it tells
a reviewer exactly where to look.>

**If UNVERIFIED — missing evidence:** <exactly what could not be read/determined>
```

## Severity rubric (wallet context)

| Severity | Definition | Examples |
|---|---|---|
| **Critical** | Direct theft of keys/seeds/funds, signature forgery, or full auth bypass, exploitable in a realistic configuration | Seed transmitted plaintext over SE bus; nonce reuse in signing; bootloader accepts unsigned firmware |
| **High** | Key/seed exposure or control bypass requiring conditions: physical access, malicious host app, or a specific non-default config | USB vendor request reading arbitrary memory; downgrade to known-vulnerable signed firmware; PIN counter reset by power-cycle |
| **Medium** | Weakened security with a plausible exploit path | Software-PRNG entropy mixing; weak KDF on wallet file; stored PIN hash compared byte-wise against attacker input with no attempt limit |
| **Low** | Defense-in-depth gaps | Missing `volatile` on MMIO; struct padding leak of non-secret data; overly permissive udev rule |
| **Info** | Observations with security relevance | Unusual design choice; hardening suggestion |

## Severity ceiling — the harness enforces it

Pick **Attacker** and **Impact** first, each as one word. The table gives the
highest severity those two can support; the validator rejects anything above it
(`REP-SEVERITY-CEILING`). Choose freely *at or below* the ceiling.

**Attacker** — the first that fits:

| Word | Means |
|---|---|
| `remote` | malicious coordinator, host software or companion app talking to the device over its normal interface |
| `input` | a malicious QR code, SD-card file, NFC tag or other data the user loads |
| `supply-chain` | a compromised dependency, toolchain or upstream repo used to **build** the firmware |
| `physical` | holds the device, with ordinary tools (USB, SD slot, opening the case, a probe on exposed pins) |
| `lab` | fault injection, power/EM side-channel or chip-level probing equipment |
| `user-error` | no attacker — the user's own choice or mistake |
| `code-exec` | **already** runs arbitrary code on the device |
| `build-change` | only if the project's own build configuration is changed in the future |

**Impact**:

| Word | Means |
|---|---|
| `theft` | funds end up where the attacker controls them, or are burned as fee — **including a fee the user was not shown** (the segwit input-amount attack is always `theft`; the harness enforces it) |
| `key-exposure` | the seed, a private key or a PIN-equivalent secret is learned |
| `forgery` | the device accepts a forged signature or runs unsigned firmware |
| `misdirect` | funds go where the user did not intend but the attacker does not control — locked, delayed, or at a path the wallet never scans |
| `dos` | the device crashes, hangs or refuses to work |
| `info-leak` | non-secret metadata is revealed |
| `hardening` | no attack is demonstrated — a missing defence in depth |

**Ceiling:**

| Attacker ↓ / Impact → | theft · key-exposure · forgery | misdirect | dos · info-leak · hardening |
|---|---|---|---|
| remote, input | Critical | Medium | Low |
| supply-chain | High | Medium | Low |
| physical | High | Low | Low |
| lab | Low | Low | Low |
| user-error | Low | Low | Low |
| code-exec, build-change | Info | Info | Info |

Why `lab` is Low: an attack that needs fault injection or chip probing is real
but rare, and in two runs every lab-only finding rated Medium turned out to be
hardening on review. If yours genuinely reaches keys on this exact part, a
Severity override with the citation buys Medium.

**Status `UNVERIFIED` is capped at Low.** An unchecked claim belongs in scope
gaps; finish the trace if you think it is worse.

**One root cause, one finding.** Two findings whose Location is the same code
(same file, lines within 5) are rejected (`REP-DUPLICATE-ROOT`) unless the
later one says `- **Distinct from:** F-nnn — <what differs>`. Merge instead:
keep the higher severity and list every symptom in the one finding.

Why `code-exec` and `build-change` are Info: the precondition already *is* the
impact. "If someone can run Python on the device, they can call `breakpoint()`"
and "if the build stops passing `-DRAND_PLATFORM_INDEPENDENT=0`, the PRNG links"
describe what a compromised device or a different firmware would do, not a
weakness in this one. Write them as hardening notes (`hardening`, Info) if the
missing guard is worth adding.

**Severity floors still apply inside the ceiling.** Anything that can make
generated keys or seeds predictable in a build that **ships today** — a weak
source a shipping, SDK or simulator build actually links — is never below High,
and Critical if `remote`/`input` can reach it. A dead guard masked only by build
rules is `build-change`: name it, rate it Info as `hardening`, and say which
build artifact (`nm` on the built ELF) would prove the shipped binary is fine.
**When impact hinges on an unverified build/link resolution**, read the release
build script before scoring (see "Follow the value one hop"); a resolution you
did not check is UNVERIFIED, not High.

### Side channels need two operands

A timing / constant-time claim about a comparison (`memcmp`, `strcmp`, `==`)
must add three lines, and the harness caps the finding at Info when they show
nothing can be learned (`REP-SIDECHANNEL-UNSTATED`, `REP-SEVERITY-CEILING`):

- **Secret operand:** the value the attacker does **not** know — or `none`
- **Attacker operand:** the value the attacker chooses and can resubmit — or `none`
- **Adaptive:** `yes` only if each attempt reveals more of the secret itself
  (raw secret compared byte by byte); `no` if the secret is hashed or keyed with
  the attacker's input first, or attempts are capped below a byte-wise search

Fourteen findings in one batch, five of them High, compared a new PIN with its
own confirmation, a wipe code with a PIN entered seconds earlier, or a private
key with zero. The person typing both values already knows both: secret operand
`none`. A MAC compared against `HMAC(key, attacker_guess)` leaks how many leading
bytes of a pseudorandom value matched, which says nothing about the next guess:
adaptive `no`. The textbook leak is a stored secret or MAC compared byte by byte
against bytes the attacker sends, repeatedly — U2F key-handle MACs are one.

### Follow the value one hop

Thirteen findings in one batch claimed a check was missing that sat one hop
away. Before writing "no check", open these and cite them in **Follow-through:**

| Look at | Missed in the batch |
|---|---|
| **every caller** (`grep` the function name) | the RNG wrapper was only ever called behind `hardware_rng_is_healthy` |
| **the next consumer** of the value | multisig "change" is derived from `address_n`, and the derivation aborts unless the device key is in the set |
| **the line right before** a copy or compare | each `strcpy` was preceded by `JADE_ASSERT(len < buflen)` |
| **the release build script** for any config claim | `build_firmware.sh` passes `READ_PROTECTION=1` that the bootloader's `#ifdef` reads |
| **the vendored library function** you call | embit's `Descriptor.owns()` rejects a derivation path with an extra level |
| **the confirmation screen** | the change screen prints the full derivation path |

## Confidence rubric

| Confidence | Meaning |
|---|---|
| **Confirmed** | Full trace from input/control-failure to impact, all code read |
| **High** | Trace complete except trivial assumptions (e.g., standard compiler behavior) |
| **Medium** | Strong lead; one hop of the chain not fully verified |
| **Low** | Pattern match only; needs manual review |

**Status `code-confirmed` versus `consequence-traced`.** These answer two different questions and one word was being made to carry both. `code-confirmed` says the cited lines say what this finding says they say — the gates can check that. `consequence-traced` says the stated outcome was followed to where it is enforced or defeated, and it requires a `**Consequence trace:**` field citing that site. A gate cannot judge whether a consequence follows, so it asks for the citation instead and leaves the judgement to the reader. Claim the weaker status freely: a report whose findings are honestly marked `code-confirmed` is more useful than one that claims more than it checked, because it tells a reviewer which findings still need the second hop.

**Status `UNVERIFIED`** applies whenever the trace could not be completed (closed-source blob, missing source, generated code, context limits). An UNVERIFIED finding keeps its severity *estimate* but must never be presented as confirmed.

### Nothing is run: trace by reading

The harness runs no code. `run_shell` takes search and read commands only, with no interpreter, no script and no probe of a library. A finding about runtime behaviour rests on the code read and traced, call by call. Where you cannot trace it, because of a language you can't read reliably, generated or minified code, or a binary without source, the claim is **UNVERIFIED**. That code goes in the report's **Untraced code** list.

Running things was never a shortcut to certainty anyway. One real miss shows why. An umbrella pass probed `embit` and reported *"BIP39 checksum NOT validated — verified empirically"*, having watched `mnemonic_to_seed()` accept a mnemonic it believed had a bad checksum. The mnemonic (`abandon ×11 actual`) in fact carries a **valid** checksum; the library was validating correctly the whole time. One line of control — trying `abandon ×12`, which raises `ValueError: Checksum verification failed` — would have caught it. Instead the result was labelled Confirmed, **overturned a correct Critical-10 answer**, and shipped as a High finding.

Absence claims are the dangerous direction: *"the code never checks X"* is disproved by a single counter-example, so hunt for one before writing it down. Without a control, state the claim as `UNVERIFIED` and say what would settle it.

### A defect claimed from absence must say what the layer below does

Wallet code delegates almost everything that matters — sighash selection, nonce generation, signature encoding, PSBT parsing, address derivation — to a library. **Absence of a check in the target is not absence of the check.** Before writing a finding whose evidence is that the target never performs some check, read the layer that performs it on the target's behalf, and cite what you found.

> A grep over the target is a lead. It becomes a finding only once you have read the code that actually runs.

Three findings in one audit shared a single shape, and all three were false:

| Claimed | Actually |
|---|---|
| "no sighash validation — 0 hits for `SIGHASH`" | `embit`'s `sign_with()` defaults to `SIGHASH.DEFAULT` and **skips** any input asking for something else; the caller then routes to a signing-error screen |
| "`TX_MODIFIABLE` never checked" | the field is PSBTv2 metadata the library does not parse, and is advisory to the *coordinator* — the sighash commitment is what binds the outputs |
| "low-S not enforced" | both backends enforce it; the C library always emits canonical low-S, and the pure-Python fallback normalises explicitly |

Each was written from a zero-hit grep. Each protection sat one layer down, unread.

**Resolve it one of three ways, and say which:**

1. **The layer below does perform the check** → there is no finding. At most a note that the target relies on the library, naming the version that makes it true — a dependency bump can take it away.
2. **The layer below does not perform it either** → now you have a finding. Cite the library source (`file:line` in the dependency, its documented contract, or an executed test with its negative control).
3. **You could not reach the library** → `UNVERIFIED`, naming the artifact you would need. Never a Confirmed finding.

Whichever way it resolves, **record the answer in the finding's `**Layer below:**` field**, so a reader can calibrate the severity without repeating your search. The validator requires that field on any Medium-or-higher finding whose claim is that a named check is absent (`REP-FINDING-ABSENCE-UNANSWERED`).

The layer below is not always a library. A confirmation screen is one: a real report raised a **Critical** for a multisig descriptor never bound to the device's own key, which was mechanically true, but never mentioned that the device displays the policy and every cosigner fingerprint for the user to approve before the descriptor is used. That omission is the difference between Critical and Medium, and the reader had no way to see it.

**Getting at the dependency's source.** The pinned version comes from the target's own manifest — `requirements.txt`, `pyproject.toml`, a lockfile, or for a buildroot-based OS image the package's `.mk` (`NAME_VERSION`, `NAME_SITE`) and `.hash` files. If a matching copy is installed on the audit host, read it directly:

```
grep: pattern "def sign_with", path "vendor/embit-0.8.0/"
```

Two cautions. Check that the version you read matches the version the manifest pins, and say so in the finding — reading a different release than the target ships proves nothing. Cite it under `vendor/<pkg>-<version>/…`; a path into an installed copy on the audit host proves nothing about the device and is rejected as `CIT-UNPINNED`.

**Never interpret the bytes of an opaque handle.** A cryptographic library returns structs whose internal layout is not the wire format — `libsecp256k1`'s signature objects store scalars in internal limb order, *not* big-endian `r‖s`. Read them only through the library's own serializer (`ecdsa_signature_serialize_compact`, `serialize()`, `to_der()`, `.sec()`).

This has now produced a false Confirmed finding twice, in the same place. Both times the claim was "~50% of signatures are high-S", and both times it came from slicing `sig[32:64]` off an opaque struct:

| how the same 400 signatures were read | result |
|---|---|
| `bytes(sig)[32:64]` — the opaque struct | 195/400 "high-S" (49%) |
| `ecdsa_signature_serialize_compact(sig)[32:64]` | **0/400** |

`libsecp256k1` guarantees low-S on every signing path, and embit's pure-Python fallback normalises explicitly. A 50/50 split is what random bytes look like — if a cryptographic property measures at ~50%, suspect the measurement before the library.

### A strength needs evidence exactly as a defect does

The report is not finished when it has listed what is wrong. A reader cannot tell
a well-built device from a shallowly-audited one if both produce only a list of
problems, and the audit already holds the evidence for the other half: every
`CLEAN` verdict in `tx-semantics.md` has been made to prove itself against the
`TXV-CLEAN-*` conjunction — cited positive evidence, a reference that is device-
held or promoted, and a domain that covers its whole set. That is a higher bar
than most findings clear.

**Every entry names what would be worse without it.** Not "well-structured code"
— that is unfalsifiable and belongs nowhere near a security report. Instead:
*constant-time compare at `pin.c:88`, so a wrong PIN does not leak the position
of the first mismatched digit through timing*.

**Design and implementation strengths are not the same claim**, which is why they
are listed separately:

| | what it is | how durable |
|---|---|---|
| **Design** | an architectural choice that removes a class of attack, so the implementation never has to get it right | survives a careless implementer — an air-gapped device with no USB stack cannot have a USB parser bug |
| **Implementation** | a site where the code does the right thing and getting it wrong is the usual failure | can regress in a single commit |

Someone deciding whether to trust the *next* release needs to know which kind
they are relying on.

Two rules the validator enforces. An implementation strength without a
`file:line` is rejected — the same rule findings live under. And nothing may be
claimed as a strength that a Medium-or-higher finding contradicts: if the code is
right at that site, the finding is wrong, and one of them has to change.

## Report header template (`audit-notes/report.md`)

```markdown
# Security Audit Report: <target>
- **Target:** <name / repo URL>
- **Commit:** <hash>  **Date:** <date>
- **Scope:** <modules/components audited> — bound by: <closed components>
- **Method:** agent-assisted static analysis using the crypto-wallet-security-audit
  skill. **All findings require human verification before disclosure or action.**

## Summary
| ID | Severity | Confidence | Principle | Title |
|----|----------|------------|-----------|-------|

## Critical 10 (mandatory — one evidence line each, see SKILL.md)
| # | Question | Answer + file:line evidence |
|---|----------|------------------------------|
| 1 | Entropy source chain (macro→function→branch→source; fallback; what blocks it) | |
| 2 | Dead-guard verdicts (one per guard) | |
| 3 | Signing nonce (RFC6979/hedged; low-S; host never supplies k) | |
| 4 | Seed/mnemonic (length, source, checksum-on-restore) | |
| 5 | PIN/auth (counter location, power-cycle, timing) | |
| 6 | Bootloader (verify-every-boot, anti-rollback) | |
| 7 | WYSIWYS (signed fields → display; change is-mine) | |
| 8 | Input parsers (one bounds trace per interface) | |
| 9 | Zeroization (exit paths wiped) | |
| 10 | Trust boundary (cleartext crossings; host trust vs verify) | |

## Entropy source analysis (M/O/A/T)
| Layer | Sources (symbol + file:line) | Determinism | Draw event | Adversary access | Detection mechanism | Tolerance if this layer yields zero | Verdict |
|-------|------------------------------|-------------|------------|------------------|---------------------|-------------------------------------|---------|
| M — Metal (hardware) | | | | | | | |
| O — Operating system / runtime / port | | | | | | | |
| A — Application | | | | | | | |
| T — Touch (human / sensor) | | | | | | | |

**Survivability:** survives total failure of {<layers>}; single point(s) of failure: {<layers>}; cross-layer detection: <which layer can detect a failure beneath it — usually none, say so>
**Mnemonic/seed chain:** <hop → hop → hop, file:line each> — weakest link: <hop>; **narrowest hop: <file:line> (<bits> bits)**; rooted layer: <M/O/A/T | UNVERIFIED>; entropy at consumer: <bits with basis — never output width>
**Signing-nonce chain:** <hops> — scheme: <RFC6979 | hedged | BIP340 | random | host-supplied | UNVERIFIED>; host can supply k: <y/n + file:line>; low-S: <file:line>
**Mixing:** <combiner sites, function (XOR/HASH/DRBG-RESEED/CONCAT-TRUNCATE/ARITHMETIC/REPLACE/SELECT), **width_in → width_out per site**, independence claim, min-entropy accounting, degradation on single-source failure, **external-entropy role per site (adversarial / user-verification / both / none) with commitment + reveal file:line or "none found"**>
**Deterministic sources:** <ID — D-label — why it is or is not acceptable for its consumer (RFC6979/BIP32 determinism is correct — do not report it as a defect)>
**Self-test posture:** <source-level | output-level | none> — <what the project's own RNG tests actually prove>
**Umbrella cross-check (U-B):** <agrees / contradicts + what was investigated>

Full detail, per-source evidence quotes, resilience matrix and degradation matrix: `audit-notes/entropy.md`.

## Transaction semantics
<Present when `audit-notes/tx-semantics.md` exists. The class where every cryptographic check passes and the user still loses funds.>

| TX id | Verdict | Decision site (file:line) | Reference provenance | Promotion | Domain | Evidence / lead |
|-------|---------|---------------------------|----------------------|-----------|--------|-----------------|

**Unbound decisions:** <sites where the value a check compares against is request-supplied (V-PSBT/V-HOST) and unpromoted — such a check constrains nothing, however it is written>
**Coverage gaps:** <output/input classes that leave the accounting domain, with the economic effect: what the user is not shown>
**Not applicable:** <entries ruled out, each with the citation or refuted-absence basis>
**Contested design choices:** <TX-Qn observations — severity ceiling Info; a contested choice is never reported as a defect>

Full per-entry detail, decision inventory and verbatim quotes: `audit-notes/tx-semantics.md`.

## Findings
<full findings, severity order>

## Strengths
<What this design and this code get right. Same evidentiary bar as a finding: if
it cannot be cited, it does not go here. Seed it from the `CLEAN` verdicts in
`tx-semantics.md` — those have already been made to prove themselves — and from
any finding you resolved as DENIED / MITIGATED / BY DESIGN.>

### Design
<Architectural choices that remove a class of attack, so the implementation never
has to get it right. Evidence may be a refuted absence, written as the
applicability tables require it — `tokens[usb, tinyusb, CDC] — 0 hits` — which
the validator re-runs.>
| Strength | Evidence | What it prevents |
|----------|----------|------------------|

### Implementation
<Sites where the code does the right thing and getting it wrong is the usual
failure. `file:line` required.>
| Strength | file:line | What it prevents |
|----------|-----------|------------------|

## Coverage statement
| Principle | Status | Evidence & notes |
|-----------|--------|------------------|
| P-01 … P-26 | applied / N/A / could not verify | "applied" REQUIRES evidence: sweeps.md section ID, or files+lines reviewed |

### Untraced code
Every file or component the audit could not trace by reading: a language the model cannot read reliably, generated or minified code, a binary or native extension without source, or behaviour that depends on a build step that isn't visible. Give each one its path and the reason. Write `None.` if there are none.

## Appendix
- Stack profile, sweep log: see `stack-profile.md`, `sweeps.md`
```

## Worked example (format reference)

```markdown
## [F-001] TRNG disabled by defined-but-zero macro; linker resolves software PRNG fallback
- **Severity:** Critical
- **Confidence:** High
- **Status:** Confirmed
- **Principle:** P-01 (Preprocessor Macro Hygiene & Linker Resolution Trap)
- **Component:** rng / board config
- **Location:** ports/boards/foo/mpconfigboard.h:41, rng_wrapper.c:12, third_party/micropython/extmod/machine_rng.c:88

**Evidence:**
```c
// mpconfigboard.h:41
#define MICROPY_HW_ENABLE_RNG (0)
// rng_wrapper.c:12
#ifndef MICROPY_HW_ENABLE_RNG
#error "Hardware RNG must be enabled"
#endif
```

**Trace:** `MICROPY_HW_ENABLE_RNG` is *defined* as `(0)` (mpconfigboard.h:41), so the
`#ifndef` guard at rng_wrapper.c:12 evaluates false and the `#error` is bypassed.
The board's `rng_get()` wrapper is compiled out; searching the tree shows
third_party/micropython/extmod/machine_rng.c:88 provides a weak-symbol fallback
implementing a software PRNG. The linker resolves `rng_get()` to that fallback.
All downstream callers (mnemonic.c:207) therefore receive deterministic PRNG output.

**Root cause:** defined-but-zero macro tested with `#ifndef`; silent submodule fallback.

**Exploit scenario:** Anyone who can predict/reproduce the PRNG seed (fixed or
timer-based per ex-c-05 patterns) can regenerate every wallet this firmware
creates ⇒ total key compromise for all users of affected builds.

**Remediation:** Replace the guard with `#if MICROPY_HW_ENABLE_RNG != 1` + `#error`,
delete or `#if 0`-guard the submodule fallback, and add a build-time assertion that
the TRNG symbol resolves to the hardware driver.
```
