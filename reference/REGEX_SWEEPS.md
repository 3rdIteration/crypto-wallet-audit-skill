# Regex Sweep Library (SW-01 … SW-26)

Run these during **Phase 1** from the target repo root. Sweep family SW-XX corresponds to principle P-XX.

**Conventions:**
- Recipes use `rg` (ripgrep). Fallback: `grep -RInE '<pattern>' <path>` — all patterns are ERE-compatible.
- Patterns are quoted with single quotes (POSIX shells). On Windows `cmd.exe`, replace the outer single quotes with double quotes.
- `rg --type c` covers `.c`/`.h`. Add `-g` flags as shown for other languages.
- Log every family's raw hit count in `sweeps.md`, even zero. Trim noise (docs/tests) but record that you trimmed.
- **Hits are leads.** Phase 3 confirms or denies.

---

### SW-01 — Macro guards on security features (P-01)

Run these steps **in order**. The cross-join (step 3) is where this bug class lives — do not skip it.

**Step 1 — valued inventory.** Find every security-relevant config macro *and its value*:
```
rg -n '#\s*define\s+\w*(RNG|TRNG|ENTROPY|RND|SECURE|AUTH|CRYPTO|_EN|ENABLE)\w*\s+\((0|1)\)' --type c
rg -n -A1 '#\s*ifndef\s+\w*(RNG|TRNG|ENTROPY|SECURE|ENABLE)\w*' --type c
```
The second recipe catches default-value pairs (`#ifndef X` immediately followed by `#define X (0)`) in `mpconfigboard_common.h`-style files — a default like that means the macro is defined *everywhere*, which is decisive in step 3.

**Step 2 — find every existence-guard on those macros:**
```
rg -n '#\s*(ifdef|ifndef)\s+\w*(RNG|TRNG|ENTROPY|SECURE|AUTH|CRYPTO|ENABLE|_EN)\w*' --type c
rg -n -B2 -A2 '#\s*error' --type c
```
**Step 3 — the dead-guard test (apply to every step-2 hit).** If the guarded macro is **defined anywhere in the tree** — a board header OR a common-default header — then `#ifndef MACRO` can *never* fire and `#ifdef MACRO` is *always* true, regardless of the macro's value. A guard that cannot fire is a disabled control, not a check. Record: guard location, macro, where defined, defined value. This is a lead by construction (ex-c-01, ex-c-01b) — even if a build-system defense currently saves the link, the dead guard is reportable.

**Step 4 — resolve what the build actually links.** For each symbol whose implementation depends on the disabled control (e.g., `rng_get`):
```
rg -n 'rng_get' --type c
rg -n 'rng_get|rng\.o' -g '*.mk' -g 'Makefile*' -g '*.cmake' -g 'CMakeLists.txt'
```
Enumerate EVERY definition (all `#if`/`#else` branches, all copies, all submodules), then check build files for object skip/replace/omit rules and post-build symbol checks (`nm`, `objcopy`, `-Dsymbol=..._OMIT`). State the resolved production definition with `file:line` for each hop. Unresolved hop = UNVERIFIED, never an assumption.

**Triage:** TP = dead guard on a security control (step 3); deterministic `#define` fallback directly after `#error`; PRNG fallback branch that links without a named, verified build defense.
**Next:** full worked chain in `EXAMPLES_C.md` ex-c-01b; procedure in Module A §A.4.

### SW-02 — Weak symbols & software fallbacks (P-02)
```
rg -n '__attribute__\s*\(\(weak\)\)|__weak' --type c
rg -ni '(software|sw|soft)[_-]?(prng|rng)|yasmarang|fallback' --type c
```
**Triage:** weak symbols are intentional override points — list every security-relevant one (RNG, entropy, crypto, auth). TP = the intended override can be compiled out by config while the weak fallback remains linkable.

### SW-03 — Fail-safe violations (P-03)
```
rg -n 'len\(set\(' -g '*.py'
rg -ni 'fallback|fall.?back|degrade|dummy' --type c
rg -n 'trng|entropy|rng_get' --type c -l
rg -n '#\s*define\s+\w*(TRNG|ENTROPY)\w*|#\s*define\s+CHIP_' --type c
rg -n 'rng_get|esp_random|arc4random|getrandom|HAL_RNG|RNG->DR|pyb_rng' --type c
```
**Fail-open control flow — any security check (P-03 shapes 1–6).** Run these over the whole product tree, not just the entropy code. They are written for the defect shapes behind real 2026 fixes (`PRINCIPLES.md` P-03):
```
# 1. checks that are only asserts, and whether release builds strip them
rg -n '\b\w*ASSERT\w*\s*\([^;]*(len|size|count|num|idx|index|bound|valid|verify|sig|amount|fee|value)' -i --type c
rg -n 'debug_assert(_eq|_ne)?!' -g '*.rs'
rg -n '^\s*assert\s' -g '*.py' -g '!*test*'
rg -n 'NDEBUG|-DNDEBUG|CONFIG_COMPILER_OPTIMIZATION_ASSERTIONS|mpy-cross[^\n]*-O|PYTHONOPTIMIZE' -g 'Makefile*' -g '*.mk' -g 'CMakeLists.txt' -g '*.cmake' -g 'sdkconfig*' -g '*.py' -g '*.sh'
#    panics on parsed input are the same abort (Rust)
rg -n --pcre2 '(parse|decode|deserialize|from_\w+|read\w*|try_into|try_from|get)\([^\n]*\)\??\s*\.(unwrap|expect)\(' -g '*.rs' -g '!*test*'
# 2. error recorded, execution continues (PCRE2): an error string assigned with no
#    return/goto/break/raise in the next two lines, including when the block just closes
rg -nU --pcre2 '\b\w*err\w*(msg|str|_message)?\s*=\s*"[^"]+"\s*;[^\n]*\n(?![^\n]*\b(return|goto|break|continue|abort|raise|throw)\b)(?![^\n]*\n[^\n]*\b(return|goto|break|continue|abort|raise|throw)\b)' --type c
rg -nU --pcre2 'except[^\n:]*:\s*\n\s*(pass|continue)\b' -g '*.py' -g '!*test*'
# 3. results of security calls discarded (cleanup calls excluded)
rg -n --pcre2 '^\s*(?!\w*(free|bzero|memzero|zero|destroy|clear|deinit|cleanup|close|log|print|reset)\w*\s*\()\w*(verify|check|validate|auth|init|wipe|erase|store|commit|pin_|storage_|mbedtls_|wally_|secp256k1_|se_|atca)\w*\s*\([^;]*\)\s*;\s*$' --type c
rg -n 'warn_unused_result|WARN_UNUSED|-Werror=unused-result|must_use' -g '!*test*'
rg -n 'let\s+_\s*=\s*[^;]*(verify|check|valid|write|store|commit|wipe|erase)|\.ok\(\)\s*;' -g '*.rs'
rg -n '^\s*(static\s+)?void\s+\w*(format|serialize|encode|render|amount)\w*\s*\(' --type c
# 4. validators that cannot fail
rg -nU --pcre2 '(bool|int|fn|def|static\s+\w+)\s+\w*(valid|check|verif|sanit)\w*\s*\([^)]*\)[^{;:\n]*[{:]\s*\n?\s*(return\s+(true|True|Ok\(\(\)\)|OK|SUCCESS|0)\s*;?\s*\n?\s*\}?|pass\s*$)' -g '!*test*'
rg -ni '(todo|fixme|xxx|stub|unimplemented|not yet implemented|placeholder).{0,50}(valid|verif|check|sanit)' -g '!*test*'
rg -n 'todo!\(\)|unimplemented!\(\)' -g '*.rs'
#    an unconditional return before the checks makes everything after it dead code
#    (same indentation on both lines, so a brace-less `if (x)` body does not match)
rg -nU --pcre2 '^([ \t]*)return\b[^;\n]*;[ \t\r]*\n\1(if|let|for|while|match|switch)\b' -g '*.rs' -g '*.c' -g '*.cpp' -g '*.java' -g '!*test*'
# 5. comparator convention (0 == equal vs true == equal): memcmp-style results used as booleans, un-negated
rg -n '(if\s*\(|&&|\|\||return|\?)\s*\(?\s*(memcmp|sodium_memcmp|CRYPTO_memcmp|timingsafe_bcmp|strcmp|strncmp|memcmp_s|consttime_memequal|secure_memcmp)\s*\(' --type c
rg -n '(memcmp|sodium_memcmp|strcmp|strncmp)\s*\([^;]*\)\s*(==|!=)\s*(1|-1|true|false)\b' --type c
# 6. the default allows: a result initialised to success, a default arm that accepts
rg -n --pcre2 '\b(bool|int|\w+_t|let(\s+mut)?)\s+\w*(ok|valid|allow\w*|approv\w*|authori[sz]\w*|verified|result|ret|rc|status)\w*\s*(:\s*\w+)?\s*=\s*(true|Ok\(\(\)\)|\w*_OK|\w*SUCCESS\w*)\s*;' -g '!*test*'
rg -n --pcre2 '(default\s*:|\b_\s*=>)\s*\{?\s*(return\s+)?(true|Ok\(|\w*_OK\b|\w*SUCCESS\b|\w*ALLOW\w*)' -g '!*test*'
```
**Triage (fail-open):** for every hit, ask what happens on the failure branch in the *shipped* configuration:
- **Shape 1:** check the build flags found by the `NDEBUG` recipe. An assert guarding host data that is compiled out leaves the input unbounded, a finding at the severity of what that input reaches. An assert that survives turns host data into a remote abort (DoS).
- **Shape 2:** read the 3–5 lines after the hit. Code after the error that still persists, signs or approves is a finding.
- **Shape 3:** find what the caller would have done with the result. A failure that leaves security state "unconfigured" is fail-open, and the Kern PIN gate is the template.
- **Shape 4:** open the body. A validator that cannot return failure validates nothing.
- **Shape 5:** confirm the comparator's equal-value convention from its definition, not its name, then check that each branch matches its comment. Beyond `memcmp`, read every multi-clause rejection condition for `||`/`&&` mix-ups and for a field checked twice while its sibling is never checked. No recipe finds that shape at a useful noise level.
- **Shape 6:** for an initialised-to-success variable, find every path from the initialisation to its use and check that each one assigns a decision. For a default arm, ask whether an unknown value should ever be accepted.
- **Rust panics:** hits inside `#[cfg(test)]` modules are noise. Prioritise those in handlers that host messages reach.

**Triage:** the first three pattern sets produce candidate degradation points and the entropy-source inventory. **For the production target, write the full expansion chain — macro → function → branch → source — with one `file:line` per hop, into the stack profile.** An unresolved hop = UNVERIFIED, never an assumption. A numeric constant as an entropy macro value (e.g., `#define CHIP_TRNG_32() 0x5a5a5a5a`) = deterministic fallback, almost always a finding. A repeat-value output check (`chip == last`) detects a *stuck* source, never a *predictable* one. TP = any error/timeout that ends in substitute-or-continue instead of halt (ex-c-03, ex-rs-03).

### SW-04 — Weak RNG & KDF (P-04)
```
rg -n '\b(s?rand|random)\s*\(' --type c
rg -n 'random\.(randrange|randint|choice|random|getrandbits)' -g '*.py'
rg -ni 'pbkdf2|scrypt|argon2' 
rg -ni 'mnemonic|bip39|wordlist' -l
```
**Triage:** `rand`/`random` in any seed/key/nonce path = strong TP lead. For KDF hits, record algorithm + iteration count + salt handling; absence of any KDF where passwords/PINs derive keys = lead.

### SW-05 — Entropy mixing with predictable seeds (P-05)
```
rg -n 'srand\s*\(|prng_seed|seed_prng' --type c
rg -n 'HAL_GetTick|SysTick|UID_BASE|unique.?id|rtc_' --type c
```
**Triage:** TP when PRNG seed material derives from timer/RTC/UID/fixed constants AND the PRNG output feeds keys/nonces (ex-c-05).

### SW-06 — Timing-unsafe comparisons (P-06)
```
rg -n '\b(memcmp|strcmp|strncmp|strcasecmp)\s*\(' --type c
rg -n 'Util\.arrayCompare' -g '*.java'
rg -n '===?\s*(expected|stored|hash|mac|pin|token|secret)' -g '*.ts' -g '*.js'
```
**Triage:** TP = compare reaches secrets (PIN hash, MAC, signature, key bytes) without constant-time primitive (ex-c-06, ex-java-06, ex-rs-06). Note: `memcmp` on public data (protocol magic) = FP.

### SW-07 — Zeroization gaps (P-07)
```
rg -n '\bmemset\s*\(' --type c
rg -n 'memset_s|explicit_bzero|OPENSSL_cleanse|secure_memset|zeroize|ZeroizeOnDrop'
rg -n 'del\s+\w*(seed|key|secret|pin|pass)' -g '*.py'
```
**Triage:** every `memset` on a secret buffer is a lead until you confirm the buffer is read afterwards (else dead-store-eliminated — ex-c-07). Presence of secure-wipe helpers in the tree is context, not clearance — verify they're used on the secret paths. For each function that holds a secret, walk every `return`, `goto` and error branch, not just the success path: the wipe must run on all of them unless the secret lives in a wipe-on-drop type.

### SW-08 — Bounds & over-read (P-08)
```
rg -n '\bmemcpy\s*\(' --type c
rg -n 'unsafe\s*\{|from_raw_parts|MaybeUninit|assume_init' -g '*.rs'
rg -n 'makeTransient|getBuffer\(\)' -g '*.java'
```
**Triage:** for `memcpy`, identify the length's provenance — caller/host-supplied without a strict upper bound = TP lead (ex-c-08). For Java Card: transient arrays read before write, secrets in APDU buffer (ex-java-08).

### SW-09 — USB/peripheral handlers (P-09)
```
rg -ni 'wLength|wValue|wIndex|vendor.?req|control.?transfer' --type c -l
rg -n 'usb_.*tx|USBD_.*Tx|tud_hid|CDC_Transmit' --type c -l
```
**Triage:** read every handler from the first list. TP = host-controlled offset/length reaching TX or memory access without strict bounds (ex-c-09); struct padding TX (ex-c-08); unsanitized shared TX buffers.

### SW-10 — Glitchable authorization checks (P-10)
```
rg -n 'if\s*\(\s*\w*(auth|verified|unlocked|secure|is_valid)\w*\s*(==\s*(true|1))?\s*\)' --type c
rg -n '0x5A5A|0xA5A5|0xC3C3|0x3C3C' --type c
```
**Triage:** TP = single-boolean gate on a security-critical action with no redundant check (ex-c-10). The magic-constant pattern finds existing mitigations (context for judgment).

### SW-11 — Unsafe C functions & MMIO (P-11)
```
rg -n '\b(strcpy|strcat|sprintf|vsprintf|gets|scanf)\s*\(' --type c
rg -n '0x[45]0[0-9A-Fa-f]{6}' --type c
rg -n --pcre2 '\bfree\s*\(\s*([\w.>-]+)\s*\)\s*;(?![^\n]*\1\s*=\s*NULL)' --type c
```
**Triage:** unbounded string fns on anything input-adjacent = TP lead. The hex pattern finds MMIO base addresses (STM32 0x4…, nRF 0x5…) — check `volatile` on the pointers built from them (ex-c-11). For a `free` not followed by nulling the pointer, check whether the pointer, or a copy of it in a struct, callback or queue, can be used or freed again later.

### SW-12 — Python execution & weak crypto (P-12)
```
rg -n '\b(eval|exec)\s*\(|pickle\.loads?|os\.system' -g '*.py'
rg -n 'random\.(rand|choice|seed)|\bhash\s*\(' -g '*.py'
rg -ni '(api[_-]?key|secret[_-]?key|private[_-]?key|password)\s*=\s*[^\s(]' -g '*.py' -g '*.js' -g '*.ts' -g '*.java' -g '*.cs' -g '*.kt'
```
**Triage:** ex-py-12 patterns. Hardcoded-secret hits: confirm it's a real credential, not a variable name/docstring.

### SW-13 — Linux/IPC hazards (P-13)
```
rg -n 'shell\s*=\s*True|os\.system|tempfile\.mktemp|mktemp\s*\(' -g '*.py'
rg -n '0o?777|umask' -g '*.py' -g '*.sh'
rg -n 'LD_PRELOAD|LD_LIBRARY_PATH|getenv\s*\(' 
rg -n 'child_process|exec\s*\(' -g '*.ts' -g '*.js'
```
**Triage:** ex-py-13 / ex-js-13. Path-traversal review: list files using `os.path.join`/`Path(` on external input and verify canonical-path containment.

### SW-14 — MicroPython↔C boundary (P-14)
```
rg -n 'MP_DEFINE_CONST_FUN_OBJ|mp_get_buffer' --type c -l
rg -n -A6 'mp_get_buffer' --type c
```
**Triage:** every buffer-taking binding needs an explicit length check inside C (ex-c-14). Also review module globals tables for admin/debug functions exposed to Python.

### SW-15 — Supply chain (P-15)
```
rg -n '(curl|wget|Invoke-WebRequest|git\s+clone|pip\s+install|npm\s+install|yarn\s+add|cargo\s+install)' -g 'Makefile*' -g '*.mk' -g 'CMakeLists.txt' -g '*.cmake' -g '*.sh' -g '*.ps1' -g '*.yml' -g '*.yaml' -g 'Dockerfile*'
rg -n 'postinstall|preinstall' -g 'package.json'
rg -n '(reqwest|ureq|curl|download)' -g 'build.rs'
```
**Triage:** TP = fetch without version pin + hash verification (ex-c-15, ex-js-15, ex-rs-15). Also check: lockfiles committed? dependency versions floating (`*`, `latest`, `^` on security-critical deps)?

**Release and update verification (P-15, verifying the wrong thing):**
```
rg -n 'sha256sum|shasum|gpgv?\b|minisign|signify|cosign|espsecure|imgtool|verify.?signature|--clearsign|--verify|--status-fd|VALIDSIG|codesign|signtool|openssl\s+dgst' -g '*.sh' -g '*.py' -g 'Makefile*' -g '*.mk' -g '*.yml' -g '*.yaml' -g 'Dockerfile*' -g '*.ps1' -g 'justfile' -g '*.just'
rg -n 'SHA256SUMS|sha256\.signed|\.sig\b|\.asc\b' -g '!*.md'
rg -n '(BEGIN (EC |RSA |OPENSSH )?PRIVATE KEY|secure_boot_signing_key|signing_key\.pem|\.pem\b)' -g '!*.md' -g '!*test*'
rg -n '(gpg|sha256sum|shasum|tar|cp|mv)\s[^|;\n]*\$\{?\w*(file|name|path)\w*' -g '*.sh' -g '*.py'
```
**Triage:** for each verifier, answer:
1. **Which bytes are verified?** For a clearsigned file, only the signed block counts. A `SHA256SUMS` file must be in the format `sha256sum -c` parses, or every check fails open.
2. **Who is trusted?** An exit code of 0 is not enough. The `VALIDSIG` fingerprint, with subkeys resolved to their primary, must match a pinned signer list.
3. **Does the shipping lane sign and verify back?** Every image that ships must be signed, and checked after signing, by the same lane.
4. **Where are the keys?** A key in the tree, or one handed to an unpinned downloaded tool, is a finding.
5. **Can untrusted names become options?** Filenames from removable media must go after `--`, so they can't be read as options.

Any build input read from removable media and then executed (Ant XML, Makefiles, scripts) is code execution.

### SW-16 — Crypto primitive misuse (P-16)
```
rg -ni 'rfc6979|nonce_function|secp256k1_ecdsa_sign|sign_precomputed' --type c
rg -ni 'normalize|low.?s' --type c
rg -ni 'ecb|des_ecb|rc4|\bmd5\b' 
rg -ni 'musig|schnorr|bip340' -l
```
**Triage:** locate the signing path; nonce must be RFC6979/hedged TRNG, never host-supplied, never reused (ex-c-16, ex-rs-16, ex-java-16). Check low-S handling and pubkey/point validation. Custom/homebrew sign code = deep review.

### SW-17 — HD/seed standards (P-17)
```
rg -ni 'bip39|bip32|slip39|mnemonic|xprv|xpub' -l
rg -ni 'checksum' 
rg -n '2048' 
```
**Triage:** in the restore path, find checksum validation (ex-py-17). In the seed-from-mnemonic path, verify PBKDF2 params (2048, `"mnemonic"+passphrase` salt). Path validation: what derivation inputs are accepted from the host?

### SW-18 — Transaction & display integrity (P-18)
```
rg -ni 'psbt|sighash|prevout|witness_utxo|non_witness' -l
rg -ni 'change|is_?mine|belongs' 
rg -ni 'confirm|display|layout' --type c -l
rg -ni 'derivation_path|bip32_derivation|wallet_path|address_n|master_fingerprint'
rg -ni 'op_return|script_pubkey\.data|\.value\b|spend_amount|change_amount|fee_amount'
rg -ni 'sortedmulti|descriptor|cosigner|threshold|register.*wallet'
rg -ni 'truncate|ellipsis|chunkify|gap_limit|tx_modifiable|bech32m'
rg -ni --pcre2 '(float|double|parseFloat|toFixed|\bf32\b|\bf64\b|pow\(|10\.0)[^\n]{0,60}(amount|fee|value|balance|decimal)|(amount|fee|balance|decimal)\w*[^\n]{0,60}(float|double|parseFloat|toFixed|\bf32\b|\bf64\b)' -g '!*test*'
```
**Amounts.** The float recipe finds amounts that pass through floating point on their way to the screen; the satoshi-to-BTC conversion must be exact. Hits in another chain's app are out of scope as protocol semantics, but a memory or fail-open defect there is not (`PRINCIPLES.md`, scope).
**Security claims on screens and in docs (P-18, false claims):**
```
rg -ni '"[^"\n]{0,80}(verified|signature[^"\n]{0,12}(ok|valid|checked|good)|checked|authentic|genuine|encrypted|backed.?up|cannot be|no one can|tamper|secure(d|ly)?\b)[^"\n]{0,80}"' -g '!*test*' -g '!*.md'
rg -ni 'msgid\s+"[^"]*(verified|checked|encrypted|signed|secure)' -g '*.po' -g '*.pot'
rg -ni '\b(never|cannot|always|guarantee[sd]?|impossible|fully encrypted|air.?gapped|no (ota|network|radio|wifi|bluetooth))\b' -g '*.md' -g '!CHANGELOG*'
```
**Triage:** for every security claim that reaches a screen, trace from the string to the code that renders it, and confirm that the property it states has been *established at that point*:
- **The check has finished.** A "verified" or "checked" label rendered before the check returns is a false claim.
- **Its result decides what renders.** If the label shows on the failure path too, the check doesn't gate it.
- **The claim matches what was checked.** "Backed up" must mean everything needed to recover, including the passphrase if one is set.

For docs claims, compare against the build config and the eFuse or secure-boot state the code actually reads. A claim the user acts on that is false at that point is a finding at the severity of the wrong decision it causes.

**Triage:** the WYSIWYS trace (Module A §A.3): parsed-tx fields → display; segwit input amounts committed; change output is-mine proof; fee computed locally (ex-js-18). Any signed-but-not-displayed field = finding.
**Binding & coverage (`TX_SEMANTICS.md`):** for every hit on the derivation/change recipes, trace **where the compared-against value came from** — a reference read out of the PSBT makes the check tautological (TX-01). For every hit on the accounting recipes, confirm the branch chain **partitions** the outputs and every branch accumulates `.value` (TX-02). Presence of a check is not the same as the check constraining anything.

### SW-19 — PIN & anti-bruteforce (P-19)
```
rg -ni 'pin' --type c -l
rg -ni 'attempt|tries|retry|monotonic|counter' --type c
rg -ni 'wipe|factory.?reset' --type c
```
**Triage:** find where the attempt counter lives (RAM/flash/SE) and when it increments relative to verify (ex-c-19, ex-java-19). Power-cycle the flow mentally at each line. PIN-derived keys without SE secret = offline-attack lead.

**Duress, decoy and trick PINs (P-19):**
```
rg -li 'duress|decoy|trick.?pin|delta.?mode|panic.?pin|wipe.?pin|fake.?wallet|alt.?pin|plausib' -g '!*test*' -g '!*.md' -g '!docs' -g '!*.html' -g '!*.css'
rg -ni 'sleep|delay|vTaskDelay|utime\.|time\.sleep|asyncio\.sleep|k_msleep|HAL_Delay|animation|deadline|timeout' $(rg -li 'duress|decoy|trick.?pin|delta.?mode|alt.?pin' -g '!*test*' -g '!*.md' -g '!docs' -g '!*.html' . 2>/dev/null)
```
**Triage:** list the real and the duress or decoy paths side by side, from credential entry to the first screen:
- **Indistinguishable.** Every observable must match on both paths: elapsed time, screens, LEDs and sound, storage or flash writes, USB behaviour. Any delay, animation or write that only one path performs is a finding.
- **Closed to secrets.** Go through every secret consumer (seed view, xpub, BIP-85, passphrases, Seed XOR, signing, backup, import, settings) and check that each one is refused or wiped under the duress state.
- **Configuration is real.** The duress credential cannot equal the main one, and a configured gesture or PIN must actually be reachable.

**Per-operation authorization and sessions (P-19):**
```
rg -n --pcre2 'case\s+\w*(MSG|CMD|INS|MessageType|MESSAGE)_?\w*\s*:|\bfsm_msg\w+\s*\(|=>\s*\w*handle\w*\(|@\w*(handler|register|command)\w*\(' -g '!*test*'
```
**Triage:** the recipe lists the host command dispatch table. Make one row per handler: does it check the unlocked state, and does it ask for an on-device confirmation that names the operation? Any handler that reveals or uses key material, or weakens a setting, without both is a lead. Then take each multi-step flow (signing, backup, restore, pairing, update) and send its messages out of order, after a cancel, and from another transport in your head. A step that runs in the wrong state, or state left behind by a cancel, is a finding.

### SW-20 — Bootloader & update (P-20)
```
rg -ni 'bootloader|dfu|ota|update|rollback|anti.?rollback|version.?counter' -l
rg -ni 'signature|verify|monotonic|otp|efuse' 
```
**Triage:** verify-on-boot vs verify-on-update (ex-c-20); anti-rollback mechanism location; recovery/DFU signing requirements; update package parsing (length fields, partial-write recovery).

### SW-21 — Debug & readout protection (P-21)
```
rg -ni 'rdp|readout|swd|jtag|approtect|dbgmcu|option.?byte' 
rg -n 'CONFIG_SECURE_BOOT|CONFIG_SECURE_FLASH|USB_JTAG' -g 'sdkconfig*'
rg -ni 'TODO.*(rdp|debug|production|factory)' 
```
**Triage:** protection must be evidenced in code/factory scripts (ex-c-21). Absence of evidence = UNVERIFIED coverage note, not a pass.

### SW-22 — Secure element channel (P-22)
```
rg -ni 'atecc|optiga|stsafe|se05x|trust.?m' -l
rg -ni 'pair|io.?protect|shielded|encwrite|encread' 
rg -n 'i2c_.*(write|read)|spi_.*(write|read)|hal_i2c|hal_spi' --type c -l
```
**Triage:** what crosses the bus in plaintext (ex-c-22)? Pairing secret per-device? SE responses validated? SE sign operations bound to user presence/policy?

### SW-23 — Wireless & air-gap parsers (P-23)
```
rg -ni 'ble|gatt|nimble' -l
rg -ni 'nfc|ndef' -l
rg -ni 'bc-ur|fountain|cbor|quirc|qr' -l
```
**Triage:** fragment-assembly limits (ex-c-23); BLE bonding + app-layer authentication; CBOR depth/size caps; SD-file size/signature checks. These parsers are remote attack surface.

### SW-24 — Android platform (P-24)
```
rg -n 'android:exported\s*=\s*"true"' -g 'AndroidManifest.xml'
rg -n 'allowBackup|debuggable' -g 'AndroidManifest.xml'
rg -n 'addJavascriptInterface|setJavaScriptEnabled|loadUrl' -g '*.java' -g '*.kt'
rg -n 'Log\.(d|v)|FLAG_SECURE|ClipboardManager|SharedPreferences|StrongBox|setUserAuthenticationRequired' -g '*.java' -g '*.kt'
```
**Triage:** ex-java-24. Exported components ⇒ trace entry points to sensitive functions. `Log.*` near secrets. Keystore spec evidence for any "keys in Keystore" claim.

### SW-25 — Electron & host app surface (P-25)
```
rg -n 'nodeIntegration|contextIsolation|webSecurity|sandbox' -g '*.js' -g '*.ts' -g '*.json'
rg -n 'openExternal|setAsDefaultProtocolClient|ipcRenderer|ipcMain' -g '*.js' -g '*.ts'
rg -n 'autoUpdater|electron-updater|update.electronjs' -g '*.js' -g '*.ts' -g '*.json'
rg -n 'requestDevice|navigator\.(usb|hid|serial|bluetooth)' -g '*.js' -g '*.ts'
rg -n 'chrome\.storage|browser\.storage|content_scripts|window\.ethereum|runtime\.(sendMessage|onMessage)' -g '*.js' -g '*.ts' -g 'manifest.json'
```
**Triage:** ex-js-25. Every `BrowserWindow` config, every preload, every IPC channel. Bridge daemons: bind address, Origin/CORS checks, auth.

### SW-26 — Wallet storage & network trust (P-26)
```
rg -n 'verify\s*=\s*False|_create_unverified_context|checkServerTrusted|HostnameVerifier|ALLOW_ALL|CERT_NONE|NODE_TLS_REJECT|ServerCertificateValidationCallback|DangerousAcceptAnyServerCertificate' 
rg -n 'localStorage\.|AsyncStorage\.' -g '*.ts' -g '*.js'
rg -ni 'pbkdf2|scrypt|argon2|encrypt' -g '*.py' -g '*.js' -g '*.ts' -g '*.java' -g '*.kt' -l
```
**Triage:** ex-py-26 / ex-js-26 / ex-java-26. TLS-bypass hits are leads until you see the connection's purpose. Wallet-file encryption: record the real KDF work factor. Server-supplied fee/address/message flows to UI/signing = the Electrum-phishing shape.

**Persisted state on devices (P-26, also A).** No recipe here; the keywords are too common to be useful. List what the firmware reads back from flash, NVS, SD card or files (settings, registered wallets, policies, counters, backups), and for each one ask whether it is authenticated before use and fails closed when corrupt.

---

## General sweep tips

- Start with `-l` (files-only) variants to inventory, then targeted `-n` runs for the log.
- Scope creep control: run noisy families (SW-08 `memcpy`, SW-06 `memcmp`) once, log counts, and prioritize hits on Phase-2 critical paths.
- Do not skip `third_party/`, `external/`, or git submodules for SW-01/02/03/15 — that is where the fallbacks live (e.g., `external/micropython/ports/stm32/rng.c`, `mpconfigboard_common.h`). If your entropy/macro analysis never touches a vendored submodule, you have probably not found the fallback yet. For other families, sweep them but deprioritize unless modified from upstream.
