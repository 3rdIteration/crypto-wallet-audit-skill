# Vulnerability Principle Catalog (P-01 … P-26)

How to use: each principle lists its **objective** and **target failure modes**. During Phase 1, run the referenced sweeps; during Phases 2–3, compare code against the referenced BAD/GOOD examples. A failure mode is only reportable with a completed trace (see `SKILL.md` Prime Directives).

Legend — *Applies to*: `A`=MCU firmware, `B`=Android/Linux device, `C`=Java Card/SE applet, `D`=companion software, `E`=software wallet.

**Scope: Bitcoin.** Protocol semantics of other chains are out of scope: which fields of an Ethereum, Solana or Cardano transaction are signed or shown, their units and decimals, their hash and address parameters. Record such code as attack surface in the coverage section and do not audit its semantics. Generic defects inside that code stay in scope. A buffer overflow, a fail-open check, an ignored return or a missing PIN gate in an altcoin app is reported like any other.

---

## Build, configuration & supply chain

### P-01 Preprocessor Macro Hygiene & the Linker Resolution Trap
**Applies to:** A (C/C++), anywhere C preprocessor guards security controls.
**Objective:** Prevent compilation-logic failures that silently disable security controls, and trace the consequences across library boundaries.
**Failure modes:**
- `#ifdef` / `#ifndef` used on boolean/numeric config macros. Cross-reference every such check against board config headers (e.g., `mpconfigboard.h`, `sdkconfig.h`). If a macro is **defined as `(0)`**, an `#ifndef` check **passes**, bypassing intended `#error` guards. Require explicit value tests: `#if CONFIG_FEATURE == 1`.
- **Cross-module linker simulation:** when a macro bypass disables a hardware feature (e.g., a TRNG wrapper), do NOT assume a linker error. Search the whole tree, including third-party submodules, for the missing symbol (e.g., `rng_get()`) and identify exactly which fallback the linker will resolve — determined **per production target from the build files** (all make entry points, scripts, Docker/CI definitions, build docs), never by supposition. "Could happen" is prohibited where the build system can answer "does happen".
- Deterministic fallback definitions placed immediately after an `#error` directive (e.g., `#define CHIP_TRNG_32() 0x5a5a5a5a`) — compilers may continue past `#error`.
- **Dead guards:** a guard that cannot fire in ANY build configuration (macro defined everywhere, including via common-default headers) is a finding even when a build-system defense currently produces the correct link — the dead C-level control is the defect; the build rule is only the mitigation. (Real-world case: `EXAMPLES_C.md` ex-c-01b.)
**Examples:** `EXAMPLES_C.md` ex-c-01, ex-c-01b · **Sweeps:** SW-01

### P-02 Dependency Boundary Auditing & Submodule Fallbacks
**Applies to:** A, C, E (anything with vendored submodules).
**Objective:** Prevent third-party libraries from silently supplying insecure fallbacks when core configuration is mismatched.
**Failure modes:**
- Integration points between core firmware and submodules (e.g., a `libngu`-style crypto lib interfacing with MicroPython): when core config sets a feature flag to `0` (e.g., `MICROPY_HW_ENABLE_RNG (0)`), trace how the submodule responds to that flag.
- Submodule-internal `#else` paths compiling software PRNGs or generic entropy sources to replace disabled hardware functions. Core firmware must explicitly disable these so they cannot be accidentally linked.
**Examples:** `EXAMPLES_C.md` ex-c-02 · **Sweeps:** SW-02

### P-15 Supply Chain & Opaque External Dependencies
**Applies to:** all.
**Objective:** Identify risk from code/toolchains/frameworks not statically analyzable in the primary repo but pulled in at build time or provided by the hardware ecosystem.
**Failure modes:**
- **Unverified build-time fetches:** `curl`, `wget`, `git clone`, package managers in build scripts (Makefiles, CMake, CI YAML, `build.rs`, `postinstall`) without strict version pinning **and** hash verification.
- **Pinned by name, not by content:** a tag or branch (`git clone --branch v0.8.0`) can be re-pointed upstream, and a commit hash written only in a comment or README pins nothing. Pin by commit hash or archive SHA-256 **and** have the build check it.
- **Black-box vendor stacks:** opaque blobs, ROM functions, or complex external stacks (ESP-IDF Wi-Fi/USB, STM32 HAL middleware, vendor SE libraries) used for security-critical boundaries without application-layer sanitization/bounds checks.
- **Toolchain hazards:** outdated/custom compilers lacking modern mitigations (stack canaries, NX, PIE) or with known codegen bugs.
- **Dynamic linking risks (Linux):** runtime dependence on system `.so`s without integrity guarantees (`LD_PRELOAD` / library hijacking).
- **Release verification that checks the wrong thing:** the release, update, or installer pipeline runs a verifier, but not on the bytes or the signer that matter:
  - **Signature validity is not signer identity.** `gpg --verify` exiting 0 says *some* key signed the file. Trust needs the signer's fingerprint checked against a pinned list, with subkeys resolved to their primary.
  - **Clearsigned files carry unsigned text.** Only the signed block is authenticated, so hashing or parsing the whole file lets unsigned lines around it pass as signed.
  - **A sums file `sha256sum -c` cannot parse fails open.** An annotated `SHA256SUMS` makes every check silently pass.
  - **A lane can ship images it never signed or never verified back,** while the device already enforces signatures.
  - **Signing keys live in the tree,** or are handed to an unpinned tool downloaded at release time.
  - **Untrusted names reach shell tools as options.** Filenames from removable media passed to `gpg` or `sha256sum` without `--` are option injection.
  - **Build input from removable media gets executed.** An Ant XML or Makefile read off an SD card is code.
**Examples:** `EXAMPLES_C.md` ex-c-15, `EXAMPLES_PYTHON.md` ex-py-15, `EXAMPLES_RUST.md` ex-rs-15, `EXAMPLES_JS_TS.md` ex-js-15 · **Sweeps:** SW-15

---

## Entropy, keys & derivation

### P-03 Fail-Safe Defaults & Silent Degradation
**Applies to:** all.
**Objective:** Cryptographic operations must draw from validated hardware sources and **halt** on hardware failure — never degrade silently.
**Failure modes:**
- Hardware peripheral timeouts, I2C/SPI errors, or missing secure elements triggering fallback to software PRNGs or deterministic outputs instead of a fatal exception.
- TRNG drivers that skip discarding warmup samples or ignore hardware status flags (clock/seed errors).
- Trivial entropy assertions (e.g., `len(set(data)) > n`) instead of real health tests (NIST SP 800-90B repetition/adaptive proportion).
- **Fail-open control flow on any security check, not just entropy.** These six shapes recur across vendors, and each one turns a check that exists into a check that decides nothing:
  1. **The check is an `assert`.** `assert()` under `NDEBUG`, Rust `debug_assert!`, Python `assert` under `-O` or `mpy-cross -O`, and project macros (`JADE_ASSERT`, `configASSERT`, `DEBUG_ASSERT`) vanish or change meaning in release builds. A bound on host- or attacker-supplied data whose only enforcement is one of these is unenforced in the shipped build. An assert that does survive turns that data into a remote abort (DoS). Seen in a serializer bound (KeepKey Ripple) and Solana account counts (trezor), both compiled out of release. Panics are the same abort: `unwrap`, `expect`, and slice or index operations on host-supplied data in Rust, and uncaught exceptions in MicroPython, halt a device whose only recovery may be a power cycle. Host-reachable code returns an error instead.
  2. **An error is recorded and execution continues.** An error message or status is set, and there is no `return`, `goto`, or `break`, so the next lines run anyway: the genesis-hash mismatch that let signing continue, OTP registration persisted without a seed, a signer-path validation result written and then ignored (all Jade).
  3. **The return value of a security function is ignored.** `pin_init()` failing made `pin_is_configured()` report false, so the device booted past its PIN gate (Kern). A formatter returning `void` displayed "too large to display" while the real amount was signed (KeepKey). Look for `warn_unused_result`, `#[must_use]` and `-Werror=unused-result`: they show whether the build enforces this at all.
  4. **The validator is a stub that always succeeds.** A `validate`, `check` or `verify` function whose body returns success unconditionally, or is `TODO`, `unimplemented!()` or `pass`. All of keystone3's SUI request checks went through one.
  5. **The comparator's convention is inverted.** `memcmp`, `sodium_memcmp` and `strcmp` return 0 on *equal*, and `consteq`-style helpers return true on equal. `if (sodium_memcmp(a, b, n))` without `!` takes the "match" branch on a mismatch (Jade's Green-multisig signer check). The same inversion hides beyond `memcmp`: an integer status returned as `bool` (0 means success but reads as false), `||` where `&&` was meant in a rejection condition, and a check that tests the wrong variable, such as a copy-pasted bound that validates `gas_limit` twice and `max_fee` never.
  6. **The default allows.** A result variable initialised to success, a `switch` `default` or unknown enum value that accepts, or a validation skipped when its policy setting is off. The check exists, but a path that reaches it without deciding anything allows.
- A health or fairness test that **exists but is never called on the generation path** (e.g. a dice-bias check only the test suite uses). It protects nothing; credit a test only where it gates generation.
**Examples:** `EXAMPLES_C.md` ex-c-03, `EXAMPLES_PYTHON.md` ex-py-03, `EXAMPLES_RUST.md` ex-rs-03 · **Sweeps:** SW-03

### P-04 Key Derivation & Mnemonic Generation
**Applies to:** all.
**Objective:** Prevent predictable mnemonics and weak encryption keys.
**Failure modes:**
- BIP39/SLIP39 mnemonics from truncated entropy, non-cryptographic PRNGs, or predictable deterministic states.
- Keys derived via weak/unsalted KDFs (single-pass SHA-256) instead of PBKDF2/Argon2/scrypt with appropriate work factors.
- Static, predictable, or repeating nonces/IVs for symmetric encryption.
**Examples:** `EXAMPLES_C.md` ex-c-04, `EXAMPLES_PYTHON.md` ex-py-04 · **Sweeps:** SW-04

### P-05 PRNG State & Entropy Mixing
**Applies to:** A, B, C.
**Objective:** Prevent predictable output when mixing hardware entropy with software PRNGs.
**Failure modes:**
- XORing/hashing TRNG output with a software PRNG seeded from fixed constants or predictable sources (SysTick, RTC, device UID).
- Unreseeded PRNG state persisting across sensitive operations; forks/tasks inheriting identical PRNG state.
**Examples:** `EXAMPLES_C.md` ex-c-05 · **Sweeps:** SW-05

### P-16 Cryptographic Primitive Misuse
**Applies to:** all.
**Objective:** Correct use of signature and encryption primitives — the #1 direct key-theft class.
**Failure modes:**
- **ECDSA nonce sins:** random `k` from a weak/unseeded RNG instead of RFC 6979 deterministic generation; nonce reuse across signatures (same `r` ⇒ private key extraction); biased/partially-known nonces (HNP/lattice attacks).
- **Malleability/verification gaps:** missing low-S normalization; accepting signatures/pubkeys without secp256k1 curve-point validation (invalid-curve attacks); missing infinity/small-order checks.
- **Schnorr/Taproot:** BIP340 nonce not bound to pubkey+message; MuSig2 nonce reuse (catastrophic); missing anti-exfil nonce commitments where supported.
- **Homebrew crypto:** custom hash/encryption constructions, ECB mode, reusing a key across purposes without domain separation, truncating MACs below safe length.
- **Spec conformance:** Bitcoin's parameters (BIP340 tagged hashes, Taproot key negation for odd-Y keys, bech32 versus bech32m and base58check checksums, compact-size and length-field widths) and the cipher minimums (AES-GCM IV and tag lengths, RSA and key sizes) are checked against the spec's test vectors, including empty and boundary inputs.
- **No verify-after-sign:** with deterministic (RFC 6979) nonces, one faulted signature plus the correct signature of the same message lets an attacker solve for the private key (a glitch, a miscomputation, a bit flip). Verify every signature against the device-derived public key before releasing it, and release nothing if it fails.
**Examples:** `EXAMPLES_C.md` ex-c-16, `EXAMPLES_RUST.md` ex-rs-16, `EXAMPLES_JAVA.md` ex-java-16 · **Sweeps:** SW-16

### P-17 HD Wallet & Seed Standard Correctness (BIP32/39/44/85, SLIP39)
**Applies to:** all.
**Objective:** Interoperable, spec-correct derivation — implementation bugs here lose or expose funds.
**Failure modes:**
- BIP39 restore that **skips checksum validation** (accepts typos silently ⇒ funds sent to wrong wallet) or wrong wordlist/encoding.
- BIP32: hardened vs non-hardened confusion; exposing parent xpub + parent chain code alongside any non-hardened child private key (⇒ parent key compromise); no derivation-path validation (absurd depths/indices); fingerprint computation errors.
- BIP39 passphrase ("25th word") handled without PBKDF2-HMAC-SHA512, 2048 iterations, salt `"mnemonic"+passphrase`; passphrase cached in plaintext.
- SLIP39: homebrew Shamir, wrong iteration/ Feistel parameters, shares handled without encryption step.
- BIP85 child-entropy derived from the wrong key or without the required path.
- **Seed import cannot be verified, by any wallet.** An imported seed (SeedQR, typed mnemonic, file) has whatever entropy its creator gave it, and anyone who kept a copy holds the wallet. That is a limitation of all seed import, **not a finding**: credit the import path as unknown entropy and do not report it.
- **Final-word calculators** (the user brings 23 or 11 words, the device completes the checksum): the last word carries only *k* fresh bits (3 for 24 words, 7 for 12) and they must come from a fair draw. A default selection or a cursor that starts on candidate #1 quietly takes those bits away.
- **Compact SeedQR has no checksum of its own** (it encodes the raw entropy, and the BIP39 checksum is recomputed from it), so a misread scan loads a *different, valid* wallet with no error. Require repeated identical reads, and show the master fingerprint or the words for the user to confirm.
**Examples:** `EXAMPLES_PYTHON.md` ex-py-17 · **Sweeps:** SW-17

### P-18 Transaction Signing & Display Integrity (WYSIWYS)
**Applies to:** all signing-capable targets.
**Objective:** What the user sees and approves must be exactly what gets signed — and the signature must commit to every economic term.
**Failure modes:**
- **Unverified input amounts (segwit/taproot):** sighash commits to input amounts (BIP-143); if the signer accepts host-claimed amounts without verifying them against the UTXO set (PSBT `witness_utxo` validation, or full prevtx verification for legacy inputs), a malicious host can inflate "inputs" and burn the difference as a massive miner fee.
- **Change redirection — two separate obligations, and proving only the first is the common defect:**
  1. *Derivable from the seed* — the output's key comes from this wallet's master secret.
  2. *Recoverable within the wallet's scan policy* — the derivation path lies inside the registered account/descriptor and within the gap limit, so normal wallet software will actually find the funds.
  A device that re-derives at **the path the PSBT supplied** and compares the result to the output proves (1) and nothing else: the comparison is tautological because the attacker chose the path. `m/84h/1h/7777h/1/0` then displays as verified change while the user's wallet scans only account `0h` — funds owned but unfindable, and the attacker knows the path. **Testing only that the second-to-last path element is `1` is not a policy check.** Ask where the wallet-path prefix came from, not whether the addresses matched. (`TX_SEMANTICS.md` TX-01, TX-06, TX-17.)
- **Classification ordering:** an output labelled change *before* the verification that would justify the label has completed — e.g. quorum matched but input-set homogeneity never checked, so one injected foreign input yields an accepted attacker change output (`TX_SEMANTICS.md` TX-04).
- **Accounting partition:** every output class must accumulate its value. A branch chain that captures one class (OP_RETURN, unknown scripts) without adding `.value` to a total silently understates the spend — presence in a branch is not accounting (`TX_SEMANTICS.md` TX-02).
- **Display gaps:** signed fields never rendered on the trusted display (address shown truncated with no full-view, missing fee, missing multisig/cosigner config); or display rendering host-supplied "display copy" strings instead of values parsed from the actual transaction being signed.
- **PSBT/parser flaws:** unknown/duplicate fields mishandled, non-witness-utxo vs witness-utxo confusion, oversized maps (DoS), sighash flags (`SIGHASH_NONE`, `ANYONECANPAY`) accepted and applied without enforcement or display.
- **Blind signing:** opaque hashes signed without parse + policy check; must be gated behind an explicit, warned user setting.
- **Security claims that are false.** A screen, locale string or document asserts a security property that the code does not deliver at that point. The user makes a security decision on it, so a false claim works like a display-integrity defect. Seen in the field:
  - "Signature: checked" shown on a firmware-update screen, in 21 locales, before any check ran.
  - A backup screen telling passphrase users their keys were in the backup, when the envelope provably excludes the passphrase.
  - A published security plan with the duress gestures backwards. Following it under coercion opens the real wallet.
  - "No OTA ever" stated while signed OTA slots exist.
  - "Encrypted" or "secure boot" claimed in docs while the build or eFuse state says otherwise.

  For each claim, find the code that displays it. Confirm the check has *completed*, and its result is used, before the string can render.

  Missing warnings are claims too. A risky choice (blind signing, a non-standard path, a high fee, a foreign input, unverified change, export of secrets) must carry a warning that is shown before the user commits, and the warning must name the actual risk.
- **Amount rendering.** Satoshi-to-BTC conversion is exact integer arithmetic, never floating point. Overflow and truncation are never silent, and the fee is shown in the same unit as the amount.
- **Identity on screen.** The account, path, address index and network shown must be the ones used to derive the signing key or address. Re-derive from the displayed path rather than showing a label carried alongside it.
**Examples:** `EXAMPLES_JS_TS.md` ex-js-18 · **Sweeps:** SW-18

---

## Memory safety & side channels

### P-06 Side-Channel Resistance & Constant-Time Execution
**Applies to:** all (weight highest in A, C).
**Objective:** No leakage of secret material via execution time, branches, or memory access patterns.
**Failure modes:**
- Secret-dependent branching (`if` on secret key bits / MAC bytes).
- Secret-dependent memory indexing (lookup tables at key-derived offsets).
- `memcmp`/`strcmp`/`==` on hashes, signatures, PINs, or keys instead of constant-time comparison.
**Examples:** `EXAMPLES_C.md` ex-c-06, `EXAMPLES_RUST.md` ex-rs-06, `EXAMPLES_JAVA.md` ex-java-06 · **Sweeps:** SW-06

### P-07 Memory Zeroization & Cleanup
**Applies to:** all.
**Objective:** Key material must not linger in memory.
**Failure modes:**
- C/C++: plain `memset()` on sensitive buffers before scope exit — compilers optimize it away if the memory is never read again. Require `memset_s`, volatile pointers, or explicit barriers (e.g., `explicit_bzero`, Rust `zeroize`).
- Python/MicroPython: secrets in immutable `bytes`/`str` persist on the heap and in GC sweeps — use mutable `bytearray` zeroed before dereference.
- Secrets copied into caches, registers dumps, or swap/paged memory without lifecycle control.
- **Wipe on every exit.** Secrets are cleared on the error, cancel and early-return paths, not only on success. Holding them in a type that wipes on drop (`Zeroizing`, a `cleanup` attribute) means a new return path cannot skip the wipe.
- **Secrets on the display.** Mnemonic, PIN and passphrase entry and display reveal nothing an onlooker or the next screen can read: characters in hints or autocomplete, length, keypad layout, or pixels left in a framebuffer after the flow ends. Revealing is an explicit action.
**Examples:** `EXAMPLES_C.md` ex-c-07, `EXAMPLES_PYTHON.md` ex-py-07, `EXAMPLES_RUST.md` ex-rs-07 · **Sweeps:** SW-07

### P-08 Memory Layout, Bounds Safety & Over-Read Isolation
**Applies to:** A, B, C.
**Objective:** No key/state leakage via memory positioning, out-of-bounds reads, or uninitialized buffers.
**Failure modes:**
- Key material adjacent to variable-length buffers without guard pages/canaries/padding (Heartbleed-style over-read).
- Uninitialized stack/heap read out (structs serialized without zero-init).
- Missing strict upper-bound checks on caller-provided length arguments.
- DMA descriptors allowing controllers to read past intended buffers into secret regions.
**Examples:** `EXAMPLES_C.md` ex-c-08, `EXAMPLES_RUST.md` ex-rs-08, `EXAMPLES_JAVA.md` ex-java-08 · **Sweeps:** SW-08

### P-11 C/C++ Compiler Hazards & Memory Safety
**Applies to:** A, B (native), C toolchains.
**Objective:** Eliminate undefined behavior and unsafe memory patterns in low-level code.
**Failure modes:**
- Missing `volatile` on MMIO register access.
- Unbounded copies (`strcpy`, `sprintf`, unchecked `memcpy`) and unchecked array indexing.
- Signed-integer overflow in length/offset arithmetic (UB ⇒ optimizer surprises).
- **Lifetime:** use-after-free, double free, pointers to stack or to a task's memory kept after it ends, and callbacks, timers or IPC queues that outlive their owner. In Rust, lifetimes extended through `unsafe` or FFI past the owner's drop.
**Examples:** `EXAMPLES_C.md` ex-c-11 · **Sweeps:** SW-11

### P-14 MicroPython ↔ C Boundary Security
**Applies to:** A (MicroPython-based firmware: Trezor, Coldcard, OneKey, Passport).
**Objective:** Secure the seam between Python application logic and native code.
**Failure modes:**
- Raw pointers/lengths passed between `mp_obj_t` and C without buffer-length validation ⇒ overflows inside native extensions.
- Administrative/debug/raw-register functions exposed into the MicroPython runtime scope without access control.
- Assumption mismatches: Python side assumes C validates; C side assumes Python sanitized.
**Examples:** `EXAMPLES_C.md` ex-c-14 · **Sweeps:** SW-14

---

## Interfaces & communication

### P-09 USB & Peripheral Interface Information Exposure
**Applies to:** A, C.
**Objective:** No leakage of keys, seeds, state, or diagnostics across external interfaces.
**Failure modes:**
- Uninitialized compiler-inserted struct padding transmitted over USB/UART/SPI/I2C.
- Custom USB control transfers / vendor requests / HID reports accepting host-controlled offset+length without strict bounds checks (⇒ arbitrary memory read-out).
- Debug logging/error handlers returning raw pointers, addresses, or registers over CDC/serial/diagnostic endpoints.
- Shared USB TX buffers not sanitized between transactions, allowing residual key fragments from previous cryptographic operations to leak in subsequent packets.
**Examples:** `EXAMPLES_C.md` ex-c-09 · **Sweeps:** SW-09

### P-22 Secure Element Channel Security
**Applies to:** A, B, C-host.
**Objective:** The MCU↔SE link is a trust boundary — protect it.
**Failure modes:**
- Seeds/keys/PINs crossing the SE bus (I2C/SPI) **in plaintext** — trivially sniffable with a logic probe on an opened device.
- No encryption/MAC on SE commands where the SE supports it (ATECC608 `ECDH`+`AES` I/O protection, Optiga shielded connection, GlobalPlatform SCP); pairing secrets hardcoded and identical across all units.
- Host treats SE responses as inherently trustworthy without validation (SE is not magic: check lengths, statuses, and ranges).
- SE used as a rubber stamp: attacker who bypasses the MCU app layer can drive the SE directly (no user-presence or policy binding on sign operations).
**Examples:** `EXAMPLES_C.md` ex-c-22 · **Sweeps:** SW-22

### P-23 Wireless & Air-Gap Interface Security
**Applies to:** A, B, D.
**Objective:** BLE, NFC, QR, and microSD are remote attack surface, even on "air-gapped" devices.
**Failure modes:**
- BLE: no pairing/bonding requirement, unencrypted GATT characteristics carrying signing requests, no message authentication at the application layer, MTU/fragmentation confusion.
- NFC: NDEF/APDU parser length/TLV confusion; accepting card-emulation writes from any reader.
- QR: animated/multi-part QR (UR/BC-UR, fountain codes) assembly bugs — unbounded fragment counts, index confusion, CBOR depth/size bombs; camera parser accepting oversized payloads.
- microSD: update/PSBT files parsed without size limits or signature checks; path handling on FAT.
**Examples:** `EXAMPLES_C.md` ex-c-23 · **Sweeps:** SW-23

---

## Host & platform security

### P-12 Python-Specific Execution & Cryptographic Vulnerabilities
**Applies to:** D, E, A (MicroPython).
**Failure modes:**
- `eval()`/`exec()`/`pickle.loads()` on external or untrusted data.
- `random` module instead of `secrets` for keys/tokens/nonces.
- Built-in `hash()` used for security comparisons or persistent identifiers (process-seeded, not cryptographic).
- Hardcoded secrets/API keys/private keys in source.
**Examples:** `EXAMPLES_PYTHON.md` ex-py-12 · **Sweeps:** SW-12

### P-13 Linux System, IPC & Process Security
**Applies to:** B, D, E (Linux hosts and embedded Linux).
**Failure modes:**
- Shell execution via `os.system()` / `subprocess(..., shell=True)` with string-concatenated input.
- Insecure temp files (`tempfile.mktemp()` instead of atomic `mkstemp`/`NamedTemporaryFile`).
- Path traversal: `os.path.join`/`pathlib` without verifying the canonical resolved path stays in the target directory.
- Daemons running as root without `setuid`/`setgid` privilege drop.
- World-writable files/sockets/shm (`0777`, weak umask); execution depending on uncleaned `PATH`/`LD_PRELOAD`/`LD_LIBRARY_PATH`.
**Examples:** `EXAMPLES_PYTHON.md` ex-py-13 · **Sweeps:** SW-13

### P-24 Android Device Platform Security
**Applies to:** B.
**Objective:** Wallet apps on Android/AOSP inherit the entire mobile attack surface.
**Failure modes:**
- `AndroidManifest`: `android:exported="true"` on sensitive activities/services/receivers without permission checks; `allowBackup="true"` (seed data in cloud backups); `debuggable=true` in release.
- Secrets in `SharedPreferences`/files instead of Android Keystore (StrongBox where present); keys not invalidated on biometric/enrollment change.
- WebView hazards: `addJavascriptInterface` bridges, `setJavaScriptEnabled(true)` with remote content, mixed content.
- Seed/keys in `Log.*`, crash reporters, or the clipboard; screens not protected with `FLAG_SECURE` (screenshot/screen-share leak of seed display).
- Update/OTA or QR-scan flows without signature/integrity verification.
**Examples:** `EXAMPLES_JAVA.md` ex-java-24 · **Sweeps:** SW-24

### P-25 Companion Application Security
**Applies to:** D.
**Objective:** The host app is the device’s window — XSS or RCE here defeats on-device confirmation.
**Failure modes:**
- Electron: `nodeIntegration: true`, `contextIsolation: false`, `webSecurity: false`, preload scripts exposing raw `ipcRenderer`, unsanitized `shell.openExternal`, missing CSP, devtools in production.
- Auto-updater without signature verification (or plain-HTTP feeds); unsigned plugin/extension loading.
- WebUSB/WebHID/WebSerial used without device filters and origin scoping; renderer blindly trusts device-returned data (buffer/size confusion).
- Deep-link/URL-scheme handlers passing unvalidated parameters into signing flows; IPC channels without sender validation.
**Examples:** `EXAMPLES_JS_TS.md` ex-js-25 · **Sweeps:** SW-25

### P-26 Software Wallet: Data-at-Rest & Network Trust
**Applies to:** E, D; the last two failure modes also to A.
**Failure modes:**
- Seeds/keys stored unencrypted on disk (`localStorage`, plaintext JSON, unprotected files); wallet encryption with weak KDF or hardcoded salt; keys in process memory indefinitely (no lock/timeout).
- TLS: disabled certificate validation, permissive `TrustManager`/`HostnameVerifier`, no pinning for wallet-backend connections.
- Electrum-protocol/SPV trust: accepting server-supplied addresses/fee estimates/update notices without verification (historic phishing vector); broadcasting xpubs or address sets to third parties (privacy).
- PSBT/signing flows that don't show the user verified outputs/change; importing descriptors/miniscript without policy validation.
- **Persisted state is input.** State the firmware or app reads back (settings, registered wallets and policies, counters, spend limits) is attacker-writable wherever it is stored outside the secure element. Authenticate it with a device-bound MAC, validate it on load, and fail closed on corruption. Migrations across versions must preserve every security setting.
- **Backups and exports on removable media** are encrypted with a key that cannot be derived from public data, authenticated before any field is used, and restored only after the checksum and the version are checked. Nothing in a backup's metadata (names, counts, lengths) is trusted as a size.
**Examples:** `EXAMPLES_JS_TS.md` ex-js-26, `EXAMPLES_PYTHON.md` ex-py-26 · **Sweeps:** SW-26

---

## Hardware attack resistance & trust anchors

### P-10 Fault Injection & Glitch Resistance
**Applies to:** A, C.
**Objective:** Critical decisions must survive single-fault manipulation (voltage/clock/EM glitching).
**Failure modes:**
- Single-point boolean checks (`if (authenticated == true)`). Critical decisions need multi-byte non-boolean flags (`0x5A5A5A5A` vs `0xA5A5A5A5`) and re-checked conditions.
- Security-critical loop counters bypassable by single-instruction skips; single copies of critical checks (no redundancy).
**Examples:** `EXAMPLES_C.md` ex-c-10 · **Sweeps:** SW-10

### P-19 PIN, Authentication & Anti-Bruteforce
**Applies to:** A, B, C.
**Objective:** Guessing the PIN must be infeasible — even with flash dumps and power control.
**Failure modes:**
- Attempt counter in RAM only, resettable by power-cycle; counter not monotonic across resets; counter update not atomic (tear/interrupt ⇒ reset or double-count). Use flash/SE-backed monotonic counters updated *before* verification.
- PIN compared with early-exit (non-constant-time); PIN-derived keys without an SE-bound secret (flash dump ⇒ offline dictionary attack); no escalating delay or wipe threshold.
- Wipe-on-fail logic that can be faulted or raced; factory-reset paths that don't erase SE contents.
- **Duress, decoy and trick-PIN paths that are distinguishable or leaky.** A duress design protects only if the coercer cannot tell which path ran, and the decoy path can reach no real secret:
  - **Distinguishable paths.** Anything observable must be identical on both paths: time to open, screen sequence, animations, LEDs and sound, USB enumeration, storage writes, battery or flash activity. In kiss-signer only the decoy door waited 900 ms, so timing alone told the observer which wallet opened.
  - **Leaky decoy path.** Every secret consumer must be closed under the duress state: seed view, BIP-85, passphrase lists, Seed XOR, message signing, backups and imports. Coldcard's Delta Mode was broken in seven separate flows.
  - **Duress silently disabled.** A configured duress gesture that is unreachable, or a setup step skipped without telling the user.
  - **Duress credentials equal to the main ones** (an alt-PIN initialised equal to the main PIN), which also doubles the guess budget across two retry counters.
- **Per-operation authorization.** Enumerate the host command dispatch table and check every handler. Anything that reveals or uses key material, or weakens a setting (key and xpub export beyond policy, message signing, ECDH or shared keys, seed import and export, wipe, firmware update, U2F counters), requires the unlocked state and, where sensitive, an on-device confirmation that names the operation. A handler copied from a harmless one inherits no gate.
- **Sessions and workflows.** An unlocked device must do only what the user authorised, for as long as they meant it to:
  - **Workflow state machines.** Each multi-step flow (signing, backup, restore, pairing, update) checks on every incoming message that it is in the expected state. A message that arrives out of order, after a cancel, or for another flow is refused and the flow reset. An abort clears partial state, including staged settings, pending flags, queued events and callbacks.
  - **Session lifetime.** Unlock state, a cached PIN or passphrase, and per-session authorizations end on lock, idle timeout, USB or BLE disconnect, and transport switch. A session established on one transport is not usable from another, and no screen or workflow that stays open can hold off the idle lock.
  - **Temporary, ephemeral and imported-seed modes** are a second wallet state, like a duress wallet. Every secret consumer and every persistent write (settings, registered multisig, policies, OTA, backups) must behave correctly while one is active, and nothing set under it may leak into the main wallet's state.
**Examples:** `EXAMPLES_C.md` ex-c-19, `EXAMPLES_JAVA.md` ex-java-19 · **Sweeps:** SW-19

### P-20 Bootloader, Firmware Update & Anti-Rollback
**Applies to:** A, B, C.
**Objective:** Only authentic firmware runs; old vulnerable versions must not be reinstallable.
**Failure modes:**
- Boot path that skips signature verification (or verifies only on update, not on boot); TOCTOU between verify and execute.
- No anti-rollback monotonic counter (OTP/eFuse/SE/flash-log) ⇒ downgrade to a known-vulnerable signed version.
- Update package parsing bugs (length fields, compression bombs, partial-write recovery); DFU/recovery modes accepting unsigned images; "dev mode" unlock without physical-presence confirmation.
- **Integrity that stops at the image:** application code loaded from a filesystem (MicroPython modules copied with `mpremote`, scripts on an SD card) is covered by neither the firmware signature nor its published hash; only code built into the image (frozen modules) is. A reproducible-build hash then attests to the interpreter, not to the wallet logic.
**Examples:** `EXAMPLES_C.md` ex-c-20 · **Sweeps:** SW-20

### P-21 Debug Interface & Readout Protection
**Applies to:** A, B.
**Objective:** Production devices must not expose debug/readout paths.
**Failure modes:**
- SWD/JTAG left enabled; STM32 RDP level 0 (or RDP1 where RDP2 required); nRF APPROTECT not set; ESP32 JTAG eFuse not burned.
- Flash readout/option-byte config only in docs, never enforced in code or factory scripts; UART consoles with privileged shells; test/factory firmware hooks shipping in production builds.
**Examples:** `EXAMPLES_C.md` ex-c-21 · **Sweeps:** SW-21

---

## v1 draft → v2 mapping

The 15 principles of the original draft map onto P-01…P-15 unchanged and in order (P-01 = draft §1 … P-15 = draft §15). P-16…P-26 are new Bitcoin/wallet-domain additions. Where a draft section named specific products (e.g., `libngu`, `mpconfigboard.h`), those survive here as *examples*, not requirements — apply the generalized rule to whatever the target's equivalents are.
