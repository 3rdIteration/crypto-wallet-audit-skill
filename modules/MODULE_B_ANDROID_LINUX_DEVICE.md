# Module B — Android/Linux-Based Wallet Device Audit

**Scope:** Wallets built on Android/AOSP or embedded Linux, typically air-gapped (QR/microSD) or networked: Keystone Pro / older Keystone (`Keystone-cold-app`, `Keystone-cold-app-btc`), Ellipal Titan family (1.0, 2.0, Mini — closed firmware; open artifacts: `ELLIPAL/air-gapped_qrcode_data_format`, `ELLIPAL/quirc`, `ELLIPAL/upgrade-file-verification-tool`), Ngrave Zero (`ngraveio/zero-firmware`), ERA-class devices, and embedded-Linux DIY signers (SeedSigner `SeedSigner/seedsigner` + forks incl. `3rdIteration/seedsigner`, piTrezor `heneault/yocto-pitrezor`).

Load with: `reference/PRINCIPLES.md`, `reference/EXAMPLES_JAVA.md`, `reference/EXAMPLES_C.md` (native/JNI), `reference/REGEX_SWEEPS.md`.

---

## B.0 Recon cues (Phase 0 additions)

| Find | Tells you |
|---|---|
| `AndroidManifest.xml` | App components, exported surface, backup/debug flags (P-24) |
| `build.gradle`, `*.gradle.kts` | Dependencies, signing config, minSdk, NDK/ABI |
| `jni/`, `cpp/`, `.so` references, `System.loadLibrary` | Native layer boundary — P-08/P-11/P-16 apply there |
| `Cargo.toml` near Android tree | Rust core via JNI (common in modern wallets) |
| `update*`, `ota*`, `recovery*`, `upgrade*` | Update path — P-20 |
| `qr*`, `ur*`, `bc-ur*`, `zxing`, `quirc` | Air-gap parsers — P-23 |
| `keystore*`, `StrongBox`, `setUserAuthenticationRequired` | Keystore usage — P-24/P-19 |
| `requirements.txt`, `import embit`, `cv2`/`pyzbar`/`zbar`/`picamera` | Python app on embedded Linux (SeedSigner-class) — P-12/P-13 sweeps; camera QR stack = P-23 parser surface |
| Yocto/buildroot recipes, `*.wic`, image-gen scripts | OS image contents: SSH/getty/default creds/USB gadget modes — platform attack surface |
| `pyscard`, `smartcard` reader code | SE via card reader (Satochip ERT-class fork) — P-22 |
| Closed repo with only APKs/update packages | Static scope = published libs/tools + documented formats; mark the rest UNVERIFIED |

**Closed-source targets (Ellipal, SafePal firmware, Ngrave internals):** audit what exists (SDKs, QR format specs, upgrade-verification tools, protocol docs). Anything inside the device OS is a scope boundary — record it, don't speculate.

## B.1 Priority file map (Phase 2 order)

1. **Seed/vault layer:** keystore wrapping, seed-at-rest encryption, KDF, memory handling in native code.
2. **Signing path:** tx parsing (often Rust/C via JNI) → what is displayed vs what is signed (P-18).
3. **Air-gap intake:** QR/UR/CBOR and SD-card parsers — size limits, fragment assembly, CBOR strictness (P-23).
4. **Auth:** PIN/password logic, attempt counters, biometric binding, anti-bruteforce + wipe (P-19).
5. **Update:** package signature verification, rollback, recovery (P-20).
6. **Manifest/platform:** exported components, WebView, backup, logging (P-24).
7. **Native boundary:** JNI param validation, buffer lengths crossing Java↔C/Rust (P-08/P-11).

## B.2 Principle checklist — device-specific notes

| P | Weight | Guidance |
|---|---|---|
| P-24 platform | HIGH | Manifest sweep first (SW-24). `exported=true` on signing/seed activities ⇒ trace caller paths. `allowBackup` not false ⇒ seed-in-cloud-backup candidate. `Log.*` near secrets. `FLAG_SECURE` on seed-display screens. |
| P-18 tx & display | CRITICAL | On air-gapped devices the *screen is the only trusted output*: verify every signed field (address, amount, fee, change, multisig config) is rendered from the parsed tx, not from a separate "display copy" the host/QR supplied. |
| P-23 air-gap | HIGH | UR/BC-UR fountain-code assembly: fragment-count caps, index validation, CBOR depth/size limits. SD update files: signature + size checks. NFC (if present): TLV parsing. |
| P-19 PIN/auth | HIGH | Where does the attempt counter live — app data (wipable by reinstall/root?), TrustZone, or SE? Biometric-only unlock ⇒ what stops a root-level key-use? Wipe-on-N-failures implemented where? |
| P-03 fail-safe | HIGH | Entropy/keystore/SE error paths must halt, never substitute: a caught `NoSuchAlgorithmException`, a short `read()` on `/dev/urandom`, or a `getrandom` `EAGAIN` that falls through to a weaker source is the defect (ex-rs-03). See §B.4. |
| P-04 mnemonic/KDF | HIGH | Trace seed entropy from `SecureRandom`/`getrandom` to the wordlist mapping; BIP39 2048-round PBKDF2; any PIN→key KDF work factor (ex-py-04 for the shape). See §B.4. |
| P-05 entropy mixing | MED | Golden-image seed files cloned across devices, unreseeded pools inherited across fork/zygote, app-supplied `setSeed` on a platform CSPRNG (ex-c-05 for the mixing shape). See §B.4. |
| P-16 crypto | HIGH | Native/Rust signing: nonce generation, low-S, point validation (ex-rs-16). Java-side crypto: `SecureRandom` misuse, ECB, custom KDFs (ex-java-16). |
| P-17 BIP32/39 | HIGH | Same as Module A. On multicoin devices, path-validation bugs are common (wrong coin type, non-hardened where hardened required). |
| P-20 update | HIGH | APK/update-package signature checks, version anti-rollback, who signs and how keys are pinned. Ellipal-class: examine `upgrade-file-verification-tool` logic if present. |
| P-08/P-11 native | MED | JNI boundary: `GetByteArrayRegion` lengths, unchecked jint→size_t, Rust `unsafe` on Java-supplied slices (ex-rs-08). |
| P-22 SE channel | MED | Device SE (if any): is the app↔SE path inside TEE/StrongBox or a plain bus? Scope-limited without board docs — mark UNVERIFIED if undeterminable. |
| P-26 network | MED (if networked) | If the device ever talks to servers (sync, update check): TLS validation/pinning, what metadata leaks. |
| P-12/13 host code | MED (HIGH for Python-on-Linux devices) | Python/Go/Rust tooling in-repo (signers, upgrade tools) — apply P-12/P-13 sweeps. SeedSigner-class: the *entire* app is Python on a full OS — eval/pickle, weak RNG, temp files, path traversal, and file perms are all primary surface (ex-py-12, ex-py-13). |
| P-15 supply chain | MED | Gradle deps pinned? `implementation` versions floating (`+`)? AOSP base image provenance for forked Android. |

## B.3 Device truths to apply during deep dives

- **"Air-gapped" ≠ "no remote attack surface."** The QR camera and SD slot ARE the network. Parser bugs here are remotely reachable.
- **Android gives attackers layers:** malicious app on the same device (if sideloading possible), rooted OS, evil maid with adb/fastboot. Note for each secret which layer must be compromised to reach it.
- **Biometric unlock is not a PIN substitute** unless the keystore key is `setUserAuthenticationRequired(true)`-bound and the auth token gates key *use*, not just UI.
- **Keystore claims need code evidence:** find the `KeyGenParameterSpec` — `setIsStrongBoxBacked`, user-auth validity duration, invalidation on biometric enrollment change.
- **Forked AOSP = forked responsibility:** verify the base is not years behind security patch level (check `ro.build.version.security_patch` defaults, build fingerprints) — report as UNVERIFIED if not determinable from source.
- **MicroSD-image distribution without secure boot = whoever touches the card controls the firmware.** Check what the project offers for image integrity (signed images, documented user hash verification) and whether SSH/serial consoles/default credentials ship enabled in the image — then record the default posture honestly (DIY users build the device; some gaps are accepted design, but they must appear in the coverage statement).

---

## B.4 Entropy source resolution (Phase 2b)

Layer vocabulary, determinism labels, failure-mode IDs and the detection/tolerance lens: `reference/ENTROPY_TAXONOMY.md`. On Android/Linux devices the chain is usually **O-rooted** — the kernel CSPRNG is the terminal hop you can reach in source, and that is an acceptable answer. Record it as `O` with `UNRESOLVED below`; do not claim `M` you did not open.

| Layer | What to resolve here | Symbols |
|---|---|---|
| M | Only if the board exposes a real source and the code reads it directly | SoC TRNG/hwrng driver, `/dev/hwrng`, SE via SPI/I2C |
| O | The normal root of the chain | `getrandom(2)`, `/dev/urandom`, `SecureRandom`, `SecureRandom.getInstanceStrong()`, `KeyGenParameterSpec` + `setIsStrongBoxBacked`, `PRNGFixes` |
| A | App/native code that expands or mixes | `java.util.Random`, Rust `StdRng::seed_from_u64`, JNI-side DRBGs, `SHA256(seed‖counter)` expanders |
| T | Dice/camera entry where the product offers it | camera frame capture, dice UI, user-supplied hex |

Specifics to check:
- **`SecureRandom` seeding semantics.** `new SecureRandom(seed)` and `setSeed()` are provider-dependent — on some providers they *replace* rather than supplement. An explicitly requested `"SHA1PRNG"` is a lead. Legacy `minSdk` without `PRNGFixes` is `FM-O5`; this is the shape of the 2013 Android wallet key-theft class.
- **Keystore vs userspace.** Keys generated in userspace and then imported have already been exposed. Find the `KeyGenParameterSpec` and state whether generation happens inside Keystore/StrongBox.
- **Golden-image cloning (`FM-O4`).** If the product ships a flashed SD/eMMC image, check for a seed file, `random-seed`, or a first-boot entropy save/restore baked into the image — every device then starts from the same pool state. Also check first-boot key generation ordering: keys minted before the CRNG is seeded are `FM-A10`.
- **Fork/zygote inheritance (`FM-O10`)** — a pool or DRBG state inherited across process fork without reseed.
- Python-on-Linux devices (SeedSigner class): `os.urandom`/`secrets` versus `random` in seed paths, plus any dice/camera entropy — that is layer T and needs the §7 bit accounting.
