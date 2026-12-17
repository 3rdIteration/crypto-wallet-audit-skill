# Audit Runbook

This runbook is the mandatory workflow for every audit. It is designed so the audit's state lives **on disk**, not in conversation memory — any interruption (context compaction, session restart) can resume from the notes files.

## Audit-notes directory

Create this layout at the start of every audit:

```
audit-notes/
├── stack-profile.md   # Phase 0 output — what the target is
├── sweeps.md          # Phase 1 output — raw grep hit log
├── entropy.md         # Phase 2b output — M/O/A/T entropy source analysis
├── tx-semantics.md    # Phase 2c output — transaction semantics (binding & coverage)
├── findings.md        # Phase 3 output — findings, one section each (FINDING_TEMPLATE.md format)
└── report.md          # Phase 4 output — final report
```

Default location: `<target-repo-root>/audit-notes/`, unless the operator specifies another path or requires the target tree to stay pristine (then place it alongside the repo).

---

## Phase 0 — Recon & scoping

**Goal: know exactly what you are looking at before judging any code.**

1. **Map the tree.** List the top level and one level down. Note `src/`, `core/`, `crypto/`, `bootloader/`, `drivers/`, `apps/`, `tests/`, `third_party/` / `vendor/` / submodules.
2. **Identify the build system(s).** Look for: `Makefile`, `CMakeLists.txt`, `Cargo.toml`, `sdkconfig*` (ESP-IDF), `west.yml` (Zephyr), `package.json`, `build.gradle` / `AndroidManifest.xml`, `setup.py` / `pyproject.toml`, linker scripts (`*.ld`, `*.lds`, `*.icf`), board config headers (`mpconfigboard.h`, `sdkconfig.h`, `boards/*.h`).
3. **Identify the platform.** Search for MCU/SoC part numbers (STM32F4/L4/U5/H7, nRF52, ESP32/-S3, SAMD51, i.MX, STM32MP1), RTOS/OS (bare metal, FreeRTOS, Zephyr, MicroPython, embedded Linux, Android), secure element(s) (ATECC608, Optiga Trust M, ST31/ST33, Infineon SLE, NXP JCOP), and comms interfaces (USB HID/CCID/vendor, BLE, NFC, QR/camera, microSD).
4. **Identify the crypto implementation.** Vendored libsecp256k1, trezor-crypto, monocypher, mbedTLS, libsodium, Rust `k256`/`secp256k1`, Python `embit`, Arduino `uBitcoin`, Blockstream `libwally-core`, on-card Java Card `ALG_*` primitives. Note: auditing the *math inside* a widely-used unmodified crypto library is out of scope — focus on **integration**: parameters, nonce handling, validation, zeroization, and any local modifications (diff vendored copies against upstream when feasible).
5. **Locate the critical modules** and record their file paths in the profile: **ALL** RNG/TRNG code (bootloader driver, board-level driver, AND the port/submodule fallback — e.g., `ports/stm32/rng.c` inside a vendored MicroPython tree — each plays a different role), entropy mixing, mnemonic/seed generation, key storage & flash layout, signing path, display/confirmation UI, PIN/auth, bootloader/updater, comms parsers — **plus the board/port config headers** (`mpconfigboard.h`, `mpconfigboard_common.h`, `sdkconfig.h`) **and the build files** (`*.mk`, `CMakeLists.txt`) that govern security symbols. The fallback you must rule out usually lives in the vendored submodule, not in the project's own directories — if your entropy file list contains no submodule path, it is incomplete.
6. **Check `reference/DEVICE_PROFILES.md`.** If the target is listed, load its profile, **verify its claims against the actual tree** (profiles may be stale — the tree wins), and note scope boundaries (e.g., closed SE OS, closed bootloader).
7. **Select module(s)** per the table in `SKILL.md` and mark every principle P-01…P-26 as `applicable`, `N/A`, or `TBD`.

**Output — `audit-notes/stack-profile.md`:**

```markdown
# Stack Profile: <target name>
- Repo / commit: <url> @ <git rev-parse HEAD>
- Date: <date>
## Platform
- MCU/SoC: ... | SE: ... | OS/RTOS: ... | Languages: ...
- Comms: [ ] USB  [ ] BLE  [ ] NFC  [ ] QR  [ ] microSD  [ ] other: ...
## Build system(s)
- ...
## Crypto libraries (and whether vendored/modified)
- ...
## Critical module locations
- RNG/entropy: <paths — ALL of them: bootloader driver, board driver, port/submodule fallback>  | Seed/mnemonic: <paths>  | Derivation: <paths>
- Signing: <paths>  | Display/confirm: <paths>  | PIN/auth: <paths>
- Bootloader/update: <paths>  | Comms parsers: <paths>  | SE channel: <paths>
## Config & build files governing security symbols (MANDATORY)
- Board/port config headers: <paths + the security-macro VALUES found in each>
- Build rules affecting security objects: <*.mk / CMake skip/replace/omit rules, nm/objcopy post-build checks>
- OS image build profiles, when the target ships them: <profile dirs + which one the release build selects>
  An OS-image target (buildroot and similar) carries one profile per board and
  variant — e.g. `opt/pi0`, `opt/pi0-dev`, `opt/pi0-smartcard` — and each governs
  security symbols as directly as a board header: `configs/<board>_defconfig`
  decides which packages exist in the image, `board/kernel.config` which drivers,
  `board/busybox.config` whether a shell is present at all, `board/boot_cmdline.txt`
  what console the kernel opens, `rootfs-overlay/etc/init.d/S*` what starts at boot,
  and `rootfs-overlay/etc/fstab` whether the rootfs is read-only.
  **Read the production/`-dev` pair as a pair.** That a `-dev` profile enables a
  console, a getty, dropbear or `/dev/mem` is expected and is not by itself a
  finding. The question is WHICH PROFILE SHIPS — resolve it from the release build
  script or CI workflow and cite the line that selects it. A debug surface present
  only in `-dev` is a documented convenience; the same surface in the profile the
  release builds is P-21. If you cannot determine which profile ships, that is
  UNVERIFIED with the build script named as the missing artifact — not an
  assumption in either direction.
- Generated config tracked next to its defaults: <which file the build actually reads>
  Where a repo tracks a GENERATED config beside the source-controlled one the build
  instructions name — ESP-IDF `sdkconfig` beside `sdkconfig.defaults`, Zephyr
  `.config` beside `prj.conf`, buildroot `.config` beside a `defconfig` — the
  generated file WINS: those frameworks seed it from the defaults only when it is
  absent. So the documented file is what a reviewer reads and the tracked file is
  what a developer builds. **Diff them and report any difference**, not only ones on
  security symbols: the difference itself is the defect, because the instructions
  describe a build nobody gets. Report at the severity of what diverges — a changed
  stack-canary, secure-boot, flash-encryption or memory-protection setting is a
  security finding; a changed board or peripheral selection means anyone who follows
  the README builds firmware for the wrong hardware. Settings present in the
  generated file and absent from the defaults count as a difference: that is where a
  capability nobody documented hides. Sub-options sitting at framework defaults with
  no gating symbol set are not a difference.
- Radio must be disabled by assertion, not by absence (ESP32 and any part with an
  optional or companion radio): <the symbol that disables it, or UNVERIFIED>
  An air-gapped signer must say in its configuration that it has no radio. Cite the
  symbol that disables it. Two surfaces, and both need citing: the ON-CHIP radio
  (`CONFIG_ESP_WIFI_ENABLED`, `CONFIG_BT_ENABLED` and friends) and any SLAVE or
  COMPANION radio reached over SDIO/SPI/UART — on ESP32-P4 the latter appears as a
  `CONFIG_SLAVE_*` block naming a second chip, and it is easy to miss because the
  host SoC genuinely has no radio of its own. `CONFIG_SOC_WIFI_SUPPORTED` being
  absent is the SoC saying it cannot, which is NOT the project saying it will not:
  one added component and a companion chip turns a configured capability into a live
  one, and nothing in the build refuses it. Report an undeclared radio capability as
  a latent fallback, at the severity its reachability earns.
  **And trace the entropy consequence in the same breath.** On ESP32 parts
  `esp_random()` is a true source only while RF is active or the SAR-ADC noise
  source is enabled (`bootloader_random_enable()`), so disabling radio — right for
  attack surface — can quietly demote the TRNG to a PRNG. A finding that recommends
  disabling radio without saying what then feeds the entropy chain is incomplete,
  and a chain that credits `esp_random()` on a radio-less build without citing the
  SAR-ADC path is UNRESOLVED, not M.
- Script-orchestrated profiles: <the real driver + each build-time assertion and what it constrains>
  Some profiles are not declarative. Instead of a defconfig they carry shell that
  builds and then asserts — `assert-*.sh`, `verify-*.sh`, post-build hooks — and three
  things change:
  **Find the real driver.** The script you find first may be a wrapper. A `build.sh`
  that builds a container delegates to the image's `ENTRYPOINT`, and that entrypoint
  is what runs the gates; grepping only the wrapper reports zero invocations and
  reads as 'the release path checks nothing', which is the opposite of the truth.
  Cite the driver you established, and say how you established it.
  **An assertion is a guard only if the shipped driver invokes it.** One present in
  the tree but called only from a local/developer script is a dead guard, the same
  class as a preprocessor guard that can never fire — report it as such.
  **Read what it asserts at the values it is given, not at its name.** These
  assertions are usually parameterised by environment variables that encode the
  INTENDED configuration, and a well-written one is bidirectional: passed
  `read-only = off` it verifies the rootfs is writable and fails if it is not. It is
  then confirming the image matches what was asked for, which is not the same as the
  security property being on. So resolve the values the release build passes and
  state what each assertion constrains AT THOSE VALUES. A green assertion whose
  parameter disabled the property it is named after is a coverage gap, not a
  strength, and belongs in the report as one.
## Entropy chain resolution (MANDATORY — fill during Phase 2 step 1, per Module A §A.4)
- macro → function → branch → source: <file:line per hop, or UNVERIFIED + missing artifact>
## Module(s) loaded
- [ ] A  [ ] B  [ ] C  [ ] D  [ ] E
## Principle applicability
| P-01 … P-26 | applicable / N/A / TBD | reason |
## Scope boundaries (closed components, blobs)
- ...
```

**Recon rules:** derive everything from files you actually found — never from memory or marketing. If `DEVICE_PROFILES.md` conflicts with the tree, trust the tree and note the correction. Keep the profile to one page.

---

## Phase 1 — Automated sweeps

**Goal: build a lead inventory cheaply, without judgment.**

1. Open `reference/REGEX_SWEEPS.md`. Select the sweep families matching principles marked `applicable`.
2. Run each recipe **as written**, from the target root, over the **whole tree** — never narrow a pattern by name and never exclude vendored code that ships in the product. A vendored library linked into the firmware (e.g., `external/libngu`) is first-party attack surface, not third-party noise; exclusions are allowed only for code never built into the product, and every exclusion must be recorded.
3. Trim obvious noise (docs, tests, comments) — but record that you trimmed and from which family. Test code can still reveal production behavior; when in doubt, keep the hit.
4. **Do NOT analyze during sweeps.** Judgment happens in Phase 3, with full context.
5. Tally leads per family when done.

**Phase 1 exit gate (do NOT proceed to Phase 2 until all true):**
- [ ] `sweeps.md` contains a section for **every** SW family whose principle is marked `applicable` in `stack-profile.md` — including zero-hit families. "0 hits" is a result; a missing section is a skipped check.
- [ ] Every skipped family has an explicit recorded reason (e.g., "SW-24: no Android components found").
- [ ] SW-01 step 3 (dead-guard test) and step 4 (symbol resolution) were executed for every security-relevant macro found — **and their outputs are written in `sweeps.md`**: the valued inventory, the guard list, and a dead-guard verdict per guard (`fires` / `CAN NEVER FIRE — defined at file:line, value X`). Every `CAN NEVER FIRE` verdict proceeds to Phase 3 as a lead — it is never silently dropped, even when the current link is defended by build rules.

**`sweeps.md` format:**

```markdown
# Sweep Log: <target>
## SW-06 (timing-unsafe compare) — `rg -n '\b(memcmp|strcmp|strncmp)\s*\(' --type c`
Hits: 14 (trimmed 3 test files)
- src/auth/pin.c:88: if (memcmp(pin_hash, stored, 32) == 0) {
- ...
## Leads tally
| family | raw hits | trimmed | to investigate |
```

---

## Phase 2 — Critical-path review

**Goal: guarantee the highest-impact code gets human-quality attention, in priority order.**

**Phase 2 BEGINS with the Critical 10 fast pass (from `SKILL.md`):** answer all ten lines, each with `file:line` evidence from an opened file, and write the answers into `stack-profile.md`. This is mandatory and comes before everything else in this phase — it exists so that even a degraded or time-boxed run cannot finish without touching the ten highest-impact paths.

Then walk this checklist top to bottom. For each step, your module file gives stack-specific cues and the `EXAMPLES_*.md` files show what BAD looks like. Log every lead into `sweeps.md`.

1. **Entropy & RNG** — TRNG init, health tests, failure handling, fallback behavior (P-03, P-04, P-05). **Mandatory:** resolve the production entropy chain end-to-end (macro → function → branch → source, one `file:line` per hop) and record it in the stack profile — see Module A §A.4. **Open-file rule:** every hop must cite a file you actually opened and read end-to-end. When the chain crosses a library boundary (e.g., Python `ngu.random.bytes` → C), open the library's implementing file (e.g., `external/libngu/ngu/random.c`) — mapping indirections (`CHIP_TRNG_32()`-style macros), dead guards, and after-`#error` fallbacks live in exactly these middle files. A hop asserted without an opened file behind it is a process violation. Read `ex-c-01b` before judging the entropy path. Once the chain is resolved, **execute Phase 2b before moving past this checklist** — the layer analysis builds directly on this chain.
2. **Seed & mnemonic generation** — entropy source, length, checksum validation on restore (P-04, P-17).
3. **Key derivation & storage** — BIP32/SLIP39 paths, KDF parameters, at-rest encryption (P-16, P-17, P-26).
4. **Signing & nonce handling** — RFC6979/deterministic k, nonce reuse, low-S, pubkey/point validation (P-16, P-18).
5. **Display & user confirmation** — WYSIWYS: does what the user sees match what gets signed? (P-18).
6. **PIN & authentication** — attempt counters, KDF stretching, constant-time compare, lockout/wipe (P-19, P-10).
7. **Bootloader & update** — signature verification before boot/flash, anti-rollback, debug lock (P-20, P-21).
8. **Comms parsers** — USB/BLE/NFC/QR/SD input handling, length checks, serialization (P-09, P-10, P-23).
9. **SE channel** — bus confidentiality/integrity, pairing, trust boundary (P-22).
10. **Host boundary** — Python/JS/Java layers, IPC, permissions, update delivery (P-12, P-13, P-24, P-25, P-26).

For each step: locate the code (Phase 0 profile tells you where), **read it fully**, compare against the examples, log leads.

---

## Phase 2b — Entropy source analysis (M/O/A/T)

**Goal: know not just *what* the entropy chain is, but *which layer* it is rooted in, whether a failure at each layer would be detected, and whether the chain survives one.**

Load `reference/ENTROPY_TAXONOMY.md` — it is module-independent and supplies all vocabulary (layers, determinism labels, failure-mode IDs, combiners, bit accounting). Your module file supplies platform specifics (`§A.4`/`§B.4`/`§C.4`/`§D.4`/`§E.4`). This phase adds **no new principle**: everything maps to P-03, P-04, P-05, P-16, P-17.

Procedure:

1. **Inventory every entropy source** reachable in the shipped product, including vendored submodules. Record symbol, `file:line`, claimed bits (and *where* the claim is made — docs, UI, comment), and credited bits.
2. **Assign a layer to every hop** — M (metal/hardware), O (operating system, runtime, port shim), A (application), T (touch: human or human-mediated sensor). Apply the taxonomy's classification rules: label the hop not the call; the chain's layer is the deepest hop you actually opened; naming is not a layer; branch hops list every candidate and which links per production target.
3. **Resolve the two mandatory chains** hop by hop, one `file:line` per hop, open-file rule enforced: **(a) mnemonic/seed generation**, **(b) signing nonce**. Add further chains (IV/salt, session keys, SE pairing, blinding) where present. If the target does not generate seeds, say so explicitly with evidence — never invent a chain to fill the section.
4. **Label determinism** per source (`D-NONE` / `D-SEEDED` / `D-DERIVED` / `D-PUBLIC`) and check it against the required label for its consumer. RFC 6979 and BIP32 determinism are **correct** — do not report them as defects.
5. **Record draw-event lifecycle and adversary access** per source: `PROVISION` / `SETUP` / `PER-TX` / `PER-SESSION` / `BOOT`, and `OBSERVE` / `INFLUENCE` / `INDUCE-FAIL` / `NONE` with the `file:line` of the interface granting it.
6. **Analyse mixing** — combiner type at each site, the independence claim and its justification, min-entropy accounting, and the **degradation matrix**: for each input, what does the chain produce if that source returns zero, a constant, or an error?
7. **Answer detection and tolerance per layer** and write the resilience matrix plus the survivability verdict — which single-layer total failures does this chain survive, and what are the single points of failure? State explicitly whether any layer can detect a failure in the layer beneath it (usually none can, and that is the finding).
8. **Record the project's own RNG self-tests** and whether they are source-level or output-level.

Write `audit-notes/entropy.md` per the template in the taxonomy (§11).

**This phase writes no findings.** Confirmed defects and unresolved questions become numbered leads `E-01…E-nn`; Phase 3 turns them into findings with severity floors applied. Also append a short `## Entropy-layer leads (from entropy.md)` section to `sweeps.md` so the Phase 3 lead contract picks them up.

**Phase 2b exit gate:**
- All four `## Layer` headings present (`N/A — <reason>` is a valid body; a missing heading is a skipped check).
- Both mandatory chains resolved, or explicitly `UNVERIFIED` with the missing artifact named.
- Every hop cites a file actually opened.
- Resilience matrix and survivability verdict written.
- Leads mirrored into `sweeps.md`.

---

## Phase 2c — Transaction semantics (binding & coverage)

**Goal: catch the class where every cryptographic check passes and the user still loses funds.** Valid signature, sound derivation, genuinely-owned address — and the *meaning* of the transaction still differs from what was verified and displayed.

Load `reference/TX_SEMANTICS.md` (catalogue `TX-01`…`TX-36`, module-independent). This phase adds **no new principle**: everything maps to P-16, P-17, P-18, P-23.

Two axes, applied to every point where the device asserts something:

1. **Binding — what does this check constrain?** Trace where the value the check compares *against* came from. A reference read out of the signing request (`V-PSBT`/`V-HOST`) makes the comparison tautological: the attacker chose both sides. It is only sound if the reference is device-held (`V-DEVICE`/`V-DERIVED`/`V-USER`) or was **promoted** — hash-binding, derivation-recompute, registered-policy-match, chain-validation, user-confirmation — with the promotion cited. **Trace the variable's origin, not the comparison.**
2. **Coverage — what does this check not reach?** Where a branch chain classifies items, confirm it *partitions* the set. Any branch that removes an item from the accounting must be cited with its economic effect.

Procedure: fill the Applicability table for all 30 entries (an N/A needs a citation or a refutable `tokens[a, b] — 0 hits` claim); build the Decision inventory; write one `### Entry TX-nn` block per applicable entry.

**A `CLEAN` verdict is a claim you must pay for** — a resolving `positive_evidence` citation, a bound reference or a cited promotion, a stated domain, and where §8 lists a residual gap for that entry, a statement of how the evidence excludes it. `UNVERIFIED` is not an escape hatch: it must name the missing artifact. Contested design choices (§15) are `OBSERVATION`, ceiling Info — never defects.

Output `audit-notes/tx-semantics.md`. **This phase writes no findings**; unresolved items become `TXL-01…TXL-nn` leads (never `E-xx` — that namespace belongs to Phase 2b), mirrored into `sweeps.md`.

---

## Phase 3 — Deep dives

For **every** lead from Phases 1–2, **every open `E-xx` lead in `entropy.md`**, and **every open `TXL-xx` lead in `tx-semantics.md`**:

1. Open the file; read the whole function (and callers/callees as needed).
2. Trace: where does the input/state come from? Where does it go? Cross files freely.
3. Confirm or deny. Ask: *what exactly does the attacker control, and what exactly do they gain?*
4. **Write the result down immediately:**
   - Confirmed → append a full finding to `findings.md` (use `reference/FINDING_TEMPLATE.md`).
   - Denied → one line in `sweeps.md`: `lead SW-06#3 denied: length checked at foo.c:123`.
   - Can't complete the trace → finding with status `UNVERIFIED` + what's missing.
5. Assign severity and confidence honestly. Severity is about **impact on keys/funds**; confidence is about **how much of the chain you proved**.

**Deep-dive rules:**

- One root cause = one finding (list all affected locations inside it). Don't split one bug into many; don't merge distinct bugs into one.
- If the same class appears >20 times, report the class once with a location table.
- A denied lead is a successful audit step — record it and move on.
- **Build-behavior questions are answered from build files, never supposition.** If exploitability depends on what the build produces (which object links, which flags apply, which target ships), enumerate EVERY build entry point — top-level and board makefiles, build scripts, Dockerfiles, CI workflows, `docs/` build instructions — and state the behavior *per production target*. "Could happen" is prohibited where the build system can say "does happen". If a toolchain exists, attempt the build and inspect symbols (`nm`/`readelf`); otherwise mark UNVERIFIED and name the artifact.
- **Mitigation archaeology (defense dating).** When a finding is defused by a defense (build rule, guard, nm check, sanity assertion), date the defense: `git log --follow -- <defending files>`, record the introducing commit hash + date, and enumerate which released versions/targets lack it (tags, release notes, changelogs). A defense without an introduction date is an unfinished trace. If the defense postdates most production history (a hotfix), the deployed base is vulnerable — severity applies to the pre-defense releases, not just the current tree, and the finding must say so explicitly. (Real-world anchor: COLDCARD `rng-code-check` + board `rng_get` = commit ca724637, 2026-07-31, a next-day hotfix — the current tree is defended, all earlier production was not.)

---

## Phase 3b — Subagent verification sweep (OPTIONAL, thorough)

> **Harness mapping:** under `harness/audit_runner.py` this pass is named `phase4_umbrella_U-A…U-G` and Phase 4 (report) is `phase5_report`. When a harness message or `--start-at` value names those phases, they are the phases of this runbook.

**Cost warning:** this phase fans full-file reads out to parallel subagents and can consume several times more tokens than Phases 1–3 combined. It is **optional but thorough** — use it for final passes on high-value targets, when sweep-only coverage is thin, or when the operator asks for maximum rigor. Phases 1–3 remain the required baseline.

**What gets subagent-verified (priority order = Phase 2 order):**
1. Every file in `stack-profile.md` "Critical module locations" (full read, end to end).
2. Every file with unresolved leads in `sweeps.md`.
3. Every build file governing security symbols (`*.mk`, `CMakeLists.txt`, board configs) — the SW-01 step 4 objects.
4. If budget is limited: only the entropy chain, signing path, and PIN/auth files.

**Orchestration rules:**
- One principle family per subagent; 1–5 files per subagent; parallelize independent briefs.
- Briefs must be **self-contained** — the subagent does not see your conversation. Include: repo root, the file list, the exact verification question(s), the relevant principle text (copied from `PRINCIPLES.md`), the BAD/GOOD example(s) to compare against, and the output format below.
- **Output contract (per file/question):** `VERDICT: confirmed-issue | clean | unverifiable` + `file:line` + verbatim quote + one paragraph of reasoning. No verdict without a quote; `unverifiable` must name the missing artifact.
- **Merge:** confirmed issues → full finding in `findings.md`; clean → one-line denial in `sweeps.md`; unverifiable → UNVERIFIED finding.
- **Trust but verify.** After each batch, the orchestrator re-reads at least one file and spot-checks one verdict against the actual code. A failed spot-check discredits the whole batch — re-run it with narrower briefs (fewer files, fewer questions each).
- **Harness mapping:** use your harness's subagent/task mechanism if it has one (opencode `task`, Claude Code `Task`, Cline subtasks). If not: run the briefs as separate fresh sessions and paste results back — the format is harness-neutral.
- Record which files were subagent-verified in the report's appendix (Phase 4) — it is part of the coverage evidence.
- **Maximum-redundancy option (umbrella check):** when token cost is acceptable (local agents), extend this phase into a full umbrella sweep — one independent subagent per principle family (U-A…U-G) re-hunting the whole repo without trusting your conclusions. Families, briefs, and merge rules: see `SINGLE_PROMPT.md` Step 5. Contradictions between the umbrella pass and your findings are a signal — investigate them.

**Brief template:**

```markdown
You are verifying security properties in the repository at <ABSOLUTE ROOT PATH>.
Read these files COMPLETELY, end to end: <file list>

For each file, answer with file:line + a verbatim quote:
1. <precise question — e.g., "What does CHIP_TRNG_32() expand to in the production
   (stm32) build? Enumerate every #define across ALL platform branches in the file.">
2. <precise question — e.g., "Apply the dead-guard test to every #ifdef/#ifndef on
   macros defined in <config header>: can the guard ever fire? Cite where the macro
   is defined and its value.">

Reference principle (from the audit skill): <paste P-XX text>
Compare against these examples: <paste ex-YY BAD/GOOD pair>

Rules: no verdict without a verbatim quote; if a question cannot be resolved from
what you can read, answer UNVERIFIABLE and name the missing file/artifact;
do not modify any files; do not invent paths, symbols, or values.

Output format (per file):
## <path>
- Q1: VERDICT <confirmed-issue|clean|unverifiable> — evidence: <file:line + quote> — <reasoning>
```

---

## Phase 4 — Report

Produce `audit-notes/report.md`:

1. **Header** — target, repo URL, commit hash, date, scope (modules/components audited), and a note that the audit was agent-assisted and requires human verification.
2. **Summary table** — `ID | Severity | Confidence | Principle | Title`, sorted by severity.
3. **Transaction semantics** — reproduced from `tx-semantics.md`: per-entry verdicts, unbound decisions, coverage gaps, contested choices as OBSERVATIONs. A `CLEAN` carried into the report must still cite its positive evidence.
4. **Entropy source analysis (M/O/A/T)** — reproduced from `entropy.md` per the `FINDING_TEMPLATE.md` block: the four-layer table (determinism, draw event, adversary access, detection, tolerance), the survivability verdict, both resolved chains, mixing summary, deterministic sources, and self-test posture. **Reconcile it against `umbrella-U-B.md`** where an umbrella pass ran — the umbrella re-derived the entropy chain independently, so any contradiction must be investigated and stated, never silently resolved.
5. **Findings in full** — severity order, template format.
6. **Coverage statement** — for every principle P-01…P-26: `applied` / `not applicable` / `could not verify` + reason. List closed components that bound the audit, and under **Untraced code** every component that could not be traced by reading, with the reason. Nothing is run, so reading is the only evidence.
7. **Appendix** — sweep log and stack profile.

**Final self-check (answer every item before finishing):**

- [ ] Every finding cites file:line with a verbatim quote?
- [ ] Every finding has a completed trace **or** status `UNVERIFIED`?
- [ ] All 26 principles accounted for (applied / N/A / could-not-verify)?
- [ ] Duplicates merged, classes consolidated?
- [ ] Coverage statement honestly reflects limitations?
- [ ] Every principle marked `applicable` in the stack profile has a matching SW-XX section in `sweeps.md` (Phase 1 exit gate held)?
- [ ] Every coverage entry marked `applied` cites its evidence (SW section ID, or files+lines reviewed)? "Applied" without evidence is a process violation — downgrade to `could not verify`.
- [ ] Severity floors applied (FINDING_TEMPLATE.md): predictable-key-material risks in a build that ships today ≥ High; dead guards masked only by build rules are `build-change` hardening notes (ceiling Info); unverified build/link resolutions are UNVERIFIED (capped at Low) — never High on an unread build?
- [ ] No contradictions between the summary/positives and the findings? (A dead entropy guard cannot coexist with "entropy chain verified strong".) Positive claims ("verified", "robust", "confirmed") must meet the same evidence bar as findings — if the link was not checked on a built artifact, the positive claim is downgraded to "source-inferred".
- [ ] The Critical 10 appear in the report, verbatim, each with `file:line` evidence?
- [ ] The `## Entropy source analysis (M/O/A/T)` section is present with all four layers accounted for, both chains stated, the survivability verdict given, and no contradiction with the umbrella pass or the findings list?
- [ ] The `## Transaction semantics` section is present, with no `CLEAN` verdict resting on a request-supplied reference or a partial domain?
- [ ] The audit-notes structure matches the runbook (`stack-profile.md`, `sweeps.md`, `entropy.md`, `tx-semantics.md`, `findings.md`, `report.md`)? If you renamed/split artifacts or skipped phases, the audit is not done — go back.

---

## Context & state management

- **The notes files ARE the audit.** If interrupted, re-read `stack-profile.md`, `sweeps.md`, and `findings.md`, then resume from the first unchecked item.
- Work one principle family per pass; update `sweeps.md` after each family.
- Never hold more than one lead's worth of detail in memory — write it down first, analyze second.
