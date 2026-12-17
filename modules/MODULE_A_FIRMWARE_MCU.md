# Module A — MCU Firmware Audit (bare-metal / RTOS)

**Scope:** C/C++/Rust/MicroPython firmware on microcontrollers: STM32 (F2/F4/L4/U5/H7), nRF52, ESP32/-S3/-P4, ATSAMD51, Kendryte K210. Targets include Trezor (One, Model T, Safe 3/5/7), KeepKey, Coldcard (Mk4, Q), BitBox02, Blockstream Jade (+Plus), OneKey (Classic, Touch, Pro), Foundation Passport, Cypherock X1 (device), Keystone 3 Pro, Keycard Shell — plus DIY/community firmware: Krux (`selfcustody/krux`, MicroPython on K210 via MaixPy), Specter DIY (`cryptoadvance/specter-diy`, MicroPython on STM32F469 Discovery), KeyFlint (`3rdIteration/KeyFlint`, Arduino C++ on ESP32), Kern (`odudex/Kern`, C on ESP32-P4).

Load with: `reference/PRINCIPLES.md`, `reference/EXAMPLES_C.md`, `reference/EXAMPLES_RUST.md`, `reference/EXAMPLES_PYTHON.md` (MicroPython targets), `reference/REGEX_SWEEPS.md`.

---

## A.0 Recon cues (Phase 0 additions)

| Find | Tells you |
|---|---|
| `mpconfigboard.h`, `ports/`, `frozen/` .py modules | MicroPython firmware (P-14 applies) |
| `sdkconfig`, `sdkconfig.defaults`, `idf.py`, `partitions.csv` | ESP-IDF (ESP32) — check eFuse/secure-boot flags below |
| `Cargo.toml`, `*.rs` | Rust — check `unsafe` usage, `zeroize`, `subtle` crates |
| `west.yml`, `prj.conf`, `dts` | Zephyr RTOS |
| `*.ld` / `*.lds` / `*.icf` linker scripts | Memory layout: where do secrets live vs DMA/buffers? (P-08) |
| `board/`, `boards/*.h`, `hal_*.c`, `*_hal_msp.c` | Vendor HAL — P-15 opaque-stack boundary |
| `bootloader/`, `bootloader*.c`, `dfu*`, `ota*` | Boot/update path — P-20 priority |
| `atecc*`, `optiga*`, `stsafe*`, `se_*` drivers | Secure element present — P-22 applies |
| `boot.py`/`main.py`, `Maix`/`k210`/`maixpy` references | MicroPython on K210 via MaixPy fork — P-14 applies; K210 has no conventional TRNG |
| `.ino`, `platformio.ini`, Arduino libs (`uBitcoin`) | Arduino framework (KeyFlint-class) — setup/loop hygiene, library integration |
| camera drivers (`sensor`, `ov2640`, `dvp`) | Camera may be entropy source AND QR input — two trust roles, audit both |
| serial/UART scanner drivers | Barcode/QR serial input = untrusted byte stream (P-23-shape) |

**ESP-IDF flags to grep in `sdkconfig*`:** `CONFIG_SECURE_BOOT_ENABLED`, `CONFIG_SECURE_BOOT_V2_ENABLED`, `CONFIG_SECURE_FLASH_ENC_ENABLED`, `CONFIG_ESP32_ECO3_CACHE_LOCK_FIX`-class flags, `CONFIG_ESP_JTAG_*`/`CONFIG_ESP32S3_USB_JTAG` (debug lockdown — P-21). Absence of secure boot/flash encryption on a production wallet is a finding candidate — verify against factory docs before reporting.

## A.1 Priority file map (Phase 2 order)

1. **RNG/entropy:** `rng*.c`, `trng*`, `entropy*`, `random*.py`, HAL RNG wrappers, `machine.rng` bindings. **Find ALL of them** — bootloader driver, board-level driver, and port/submodule fallback (e.g., `external/micropython/ports/stm32/rng.c`) play different roles; record every one, plus the config headers (`mpconfigboard.h`, `mpconfigboard_common.h`) and the makefiles that skip/replace their objects.
2. **Seed/mnemonic:** `mnemonic*`, `bip39*`, `slip39*`, `seed*`, `secret*.py`.
3. **Derivation:** `bip32*`, `hd*`, `derivation*`.
4. **Signing:** `signing*`, `sign*.c`, `ecdsa*`, `schnorr*`, `psbt*` (and the nonce/k handling inside).
5. **Display/confirm:** `ui/*confirm*`, `display*`, `layout*` — trace from parsed tx fields to pixels.
6. **PIN/auth/storage:** `pin*`, `storage*`, `config*` flash writes, SE pairing.
7. **Bootloader/update:** everything under bootloader/dfu/ota + image header parsing.
8. **Comms:** `usb*` (HID/vendor/CDC), `ble*`/`nimble*`, `nfc*`, `qr*`/`ur*`/`cbor*`, `sdcard`/`ff` (FATFS) parsers.
9. **SE drivers:** `atecc*`, `optiga*`, bus layer (`i2c*.c`, `spi*.c`) — what crosses in cleartext?

## A.2 Principle checklist — firmware-specific notes

| P | Weight | Firmware-specific guidance |
|---|---|---|
| P-01 macros | HIGH | Cross-reference every `#if(n)def` on config macros against ALL board headers; simulate linker resolution for any disabled security symbol (ex-c-01, ex-c-02). MicroPython boards: check `mpconfigboard.h` + `mpconfigport.h` + submodule `#else` paths. |
| P-02 submodule fallbacks | HIGH | Inventory weak symbols (`__weak`) — they exist to be overridden; find every security-relevant one (RNG, entropy, crypto) and confirm the intended override is actually linked. |
| P-03 fail-safe | HIGH | Every error return in the entropy→seed→sign chain must halt or fatal, never substitute. Check TRNG health-test handling and SE-comm error paths especially (ex-c-03, ex-rs-03). Camera/ADC/audio-frame entropy (Krux-class) is NOT a certified TRNG — require conditioning (hash/whitening) and health tests before keygen use. |
| P-04 mnemonic/KDF | HIGH | Trace mnemonic entropy from source to wordlist mapping; check BIP39 2048-round PBKDF2 and any PIN→key KDF parameters. |
| P-05 entropy mixing | MED | Look for RNG reseed points; timer/UID-seeded PRNGs XORed with TRNG (ex-c-05). |
| P-06 constant-time | MED | `memcmp` on PIN hashes, MACs, signatures (ex-c-06). On Cortex-M, note that even "constant-time" C can be compiled non-CT — flag reliance without disassembly evidence as Medium confidence. |
| P-07 zeroization | HIGH | Every `memset` on a key/seed buffer is a lead until proven optimized-in (ex-c-07). Check wipe-on-lock, wipe-on-failed-PIN, and task-stack residue. |
| P-08 over-read | HIGH | Struct padding into USB/UART TX (ex-c-08); DMA buffer placement vs key regions in linker script. |
| P-09 USB exposure | HIGH | Vendor/HID request handlers: offset+length from host ⇒ strict bounds (ex-c-09). Debug endpoints compiled into release? |
| P-10 fault injection | MED | Auth flags as multi-byte magic + re-check (ex-c-10); RDP/option-byte read-back verification loops. |
| P-11 C hazards | MED | `strcpy/sprintf/strlen` on untrusted buffers; `volatile` on MMIO (ex-c-11). |
| P-12 Python | MED | MicroPython `.py` layer: `eval`, `random` module, hardcoded test seeds (ex-py-12). |
| P-14 MicroPython↔C | HIGH (MP targets) | Every `MP_DEFINE_CONST_FUN_OBJ` touching buffers: verify length checks inside the C side (ex-c-14). |
| P-15 supply chain | MED | Build-time fetches in Makefiles/CI; ESP-IDF/HAL version pinning (ex-c-15). |
| P-16 crypto misuse | CRITICAL | Nonce generation: must be RFC6979/deterministic or TRNG+hedged; same-`r` reuse; low-S; point validation on host-supplied pubkeys (ex-c-16, ex-rs-16). |
| P-17 BIP32/39 | HIGH | Restore path checksum validation; hardened/non-hardened handling; path validation (ex-py-17 for reference). |
| P-18 tx & display | CRITICAL | Segwit: are input amounts committed and shown? Change address verified against wallet's own derivation? Display shows exactly the signed fields (address full width, amount, fee)? PSBT parser strictness. |
| P-19 PIN | HIGH | Counter storage & atomicity; SE binding; wipe logic (ex-c-19). Power-cycle the logic in your head: what state survives reset at each step? |
| P-20 boot/update | HIGH | Verify-on-boot vs verify-on-update; anti-rollback counter location (OTP/eFuse/flash-log); recovery-mode signing (ex-c-20). |
| P-21 debug lock | MED | RDP/APPROTECT/JTAG-eFuse configuration *in code or factory scripts*, not just docs (ex-c-21). Absence of evidence = UNVERIFIED, not a pass. Dev boards (Discovery/Maix/CrowPanel) expose debug pins by design — DIY users flash their own; report posture as platform note. |
| P-22 SE channel | HIGH | What crosses the I2C/SPI bus in plaintext? Pairing secret per-device or hardcoded? SE response validation (ex-c-22). |
| P-23 wireless/air-gap | MED (if present) | BLE bonding+app-layer auth; QR/UR fragment assembly limits; SD file parsing (ex-c-23). |

## A.3 Firmware truths to apply during deep dives

- **A flash dump is assumed achievable** on any MCU without readout protection or with RDP1-class bypasses — so any secret relying *only* on MCU flash confidentiality (no SE binding, no KDF stretch) is offline-attackable. State this reasoning explicitly when scoring P-19/P-26 findings.
- **The host computer is adversarial.** Every byte arriving over USB/BLE/QR/SD is attacker-controlled, including lengths, offsets, and "the device asked for this earlier" state.
- **The display is the root of trust.** If any signed field is not shown (or shown truncated/elided) on the trusted display, that field is unverified — trace whether the signature commits to it.
- **Submodules are part of the build.** Never assume a missing symbol is a linker error until you have searched every submodule for fallbacks (weak symbols, `#else` branches). The fallback you must rule out usually lives in the vendored submodule (`ports/*/rng.c`, `extmod/`), not in the project's own tree — an entropy chain that never leaves project directories is an unfinished chain.
- **"Encrypted" is not "authenticated."** AES-CTR/CBC without a MAC on stored config or update images is malleable — look for integrity tags.
- **DIY boards have no factory anchor.** Secure boot, flash encryption, and readout protection are usually opt-in: document the default state in the coverage statement — disabled-by-default is a platform note, a missing-or-broken mechanism is a finding.

---

## A.4 Entropy source resolution (mandatory procedure)

Layer vocabulary, determinism labels (`D-NONE`/`D-SEEDED`/`D-DERIVED`/`D-PUBLIC`), failure-mode IDs and the detection/tolerance lens live in `reference/ENTROPY_TAXONOMY.md` — this section supplies the **MCU-specific procedure** that feeds it. Steps 1–3 below are precisely the hunt for `FM-O1` (a port/OS layer binding its RNG entry point to a software PRNG from a build macro while the app layer still calls it a TRNG).

Do not leave Phase 2 step 1 until you can write the full production entropy chain into `stack-profile.md`, **one `file:line` per hop**:

1. **Board config values.** Open every board/port config header (`mpconfigboard.h`, `mpconfigboard_common.h`, `sdkconfig.h`, port override headers). Record the **value** of every RNG/entropy/crypto feature macro. Presence is not a value; `(0)`-defined macros are the trap (ex-c-01).
2. **Guard audit (dead-guard test).** Every `#ifdef`/`#ifndef` on those macros (SW-01): if the macro is defined *anywhere* — including common-default headers — `#ifndef` can never fire and `#ifdef` is always true. Such a guard is decoration, not a control; report it even if a build defense currently saves the link (ex-c-01b).
3. **Symbol resolution.** For each entropy symbol (`CHIP_TRNG_32`, `rng_get`, `esp_random`, …), enumerate EVERY definition across all branches and all submodule copies (SW-03). For each hop that crosses a library boundary (callers like `ngu.random.bytes`), OPEN the implementing file (e.g., `external/libngu/ngu/random.c`) and read it end to end — the symbol mapping, its guards, and after-`#error` fallbacks live in that middle file, not in the driver. Then check build files for object skip/replace/omit rules and post-build symbol checks (`nm`/`objcopy` in Makefiles) — when C guards are dead, build rules are the actual enforcement; name them explicitly. **Then verify per production target:** enumerate every build entry point (top-level and board makefiles, build scripts, Docker/CI definitions, build docs) and state, for each shipped target, which candidate definition links and which checks run — "could happen" is prohibited where the build system answers "does happen" (attempt the build + `nm` if a toolchain exists; else UNVERIFIED with the artifact named). **And date every defense you credit:** `git log --follow` on the defending files, record the introducing commit + date, and note which released versions contain it — an inherent design and a week-old hotfix have completely different affected-version tables (see RUNBOOK "Mitigation archaeology"). No opened file, no hop.
4. **Compiled-out interfaces.** When config disables platform RNG interfaces (`os.urandom`, `machine.rng`), grep the app/Python layer for uses: is there a shim or fallback? Does it fail loudly (exception) or silently (weak substitute)?
5. **Health-check realism.** A repeat-value check (`chip == last`) detects a *stuck* source, never a *predictable* one. Entropy quality is established at the source (hop 3), not the output.
6. **Layer classification (feeds Phase 2b).** Assign M/O/A/T to every hop and carry it into `entropy.md`. On MCUs the M↔O boundary is where most of the risk sits: the peripheral is M, but the port/HAL shim that decides whether to *use* it is O, and the app cannot tell the difference (`ex-c-01b`). Note the platform traps: ESP32 `esp_random()` is only a true source with RF or SAR-ADC noise active (`FM-M6`); K210 has no conventional TRNG at all (`FM-M5`); camera/ADC entropy is T, not M, and needs conditioning plus a stated noise assumption.

If any hop cannot be resolved from source + build files, record the chain as **UNVERIFIED** and name the missing artifact (e.g., "`nm` on the built ELF to confirm which `rng_get` linked"). And when the chain is defended *only* by build rules: read the script the RELEASE is built with before scoring. If a shipping build links the weak source, the floor is **High**; if only a future build change would, the finding is `build-change` (Info, hardening) and must name the verification step (`nm` on the built ELF); if you could not tell, it is UNVERIFIED — never High on an unread build.
