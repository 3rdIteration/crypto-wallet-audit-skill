# Platform facts

Facts a finding depends on that are not in the target's source. Each one here was
gotten wrong by a real run, and the wrong version produced a confident, cited,
false finding. Treat these as settled unless the target's own code shows otherwise
— and when it does, cite that code.

Sections are injected by the harness when the stack profile or sweeps mention
one of the words on their `applies:` line. `always` sections are always sent.

## Comparisons and timing
<!-- applies: always -->

A timing leak in a comparison needs **all three**: one operand is a secret the
attacker does not know; the other is chosen by the attacker and can be resent;
and each attempt reveals more of the secret itself.

- Two values the **user** just typed (new PIN vs confirmation, wipe code vs the
  PIN entered seconds earlier, passphrase vs its re-entry) have no secret
  operand. Not a finding.
- A key or buffer compared against a constant (all zeros) reveals only whether
  it equals that constant. Not a finding.
- `HMAC(key, attacker_guess)` compared against a stored MAC: the attacker learns
  how many leading bytes of a pseudorandom value matched, which tells them
  nothing about their next guess. Not adaptive. Info at most.
- The real case: a stored secret or MAC compared byte by byte against bytes the
  attacker sends, repeatedly, with no attempt limit (e.g. a U2F key-handle MAC).

## Zeroization and dead-store elimination
<!-- applies: always -->

A compiler may delete a `memset` only when the object's lifetime ends right
after it with no further read — typically a local just before return, or a
buffer just before `free()`. It does **not** delete:

- writes to globals or statics, or to a struct reachable after the call returns;
- a write followed by another use of the same buffer (`memset` then `memcpy`
  into it is not a dead store);
- a write through a pointer parameter inside a separately compiled function, or
  a call made through a function pointer (unless the build uses LTO — check the
  build flags before claiming it does).

In Python and MicroPython, immutable `bytes` cannot be wiped at all; a finding
about that is `hardening`, Low or Info.

## Bitcoin signatures and what they commit to
<!-- applies: always -->

- **BIP-143 (segwit v0)** commits each signature to the amount of the input
  being signed, and only that one. Lying about a single input's amount makes
  that signature invalid. The classic fee attack needs **two inputs and two
  signing sessions**, lying about a different input each time, then combining
  the valid signature from each. The defence is to require `non_witness_utxo`
  (the full previous transaction) for segwit v0 inputs, or to warn when it is
  missing. Its Impact is `theft`: the user pays a fee they were not shown,
  and that value leaves the wallet. A warning the user can dismiss lowers the
  severity, not the impact.
- **BIP-341 (taproot)** commits every signature to **all** input amounts and
  scriptPubKeys. A lie about any taproot input amount makes the signature
  invalid; the transaction never confirms. There is no fee attack on an
  all-taproot transaction.
- **libsecp256k1** `secp256k1_ecdsa_sign` always returns a lower-S signature (its
  header says so). "Low-S not enforced" is false wherever signing goes through
  it, with or without a call to `ecdsa_signature_normalize`.
- **RFC 6979** deterministic nonces are the standard. Adding hedging entropy is
  hardening against fault attacks, not a fix for a defect.
- **nLockTime** only applies when some input's nSequence is below `0xFFFFFFFF`.
  A hidden far-future locktime delays or strands the transaction; the coins stay
  spendable by another transaction. Impact `misdirect`, not `theft`.

## Test, emulator and example artifacts
<!-- applies: always -->

A key, password or certificate committed for a **test server, emulator, CI
job or example** is a device finding only if the shipped firmware uses it.
Check what the release build embeds or loads before reporting it. Jade's repo
commits `server_private_key.key` for its local test PIN server; the firmware
embeds a different key, `pinserver_public_key.pub` (`main/CMakeLists.txt`).
Likewise a value that is already public (a CPU serial number, a device ID)
loses no secrecy when a fallback replaces it with a constant.

## Outputs the signer does not own
<!-- applies: always -->

A P2SH, P2WSH or P2TR output paying a **third party** carries that party's
script, which the signer cannot see from the address and has no duty to decode.
"CLTV hidden behind an opaque address" is not a finding about a signer unless
the device claims the output as its own (change, self-transfer).

## Trezor-family change detection
<!-- applies: trezor, keepkey, multisig_pubkey_index, cryptoMultisigPubkeyIndex, change_detector -->

Change requires an `address_n` (full wallet depth, same prefix as the inputs,
chain ≤ 1, index ≤ 1,000,000). The device then **derives** the output from that
path. For multisig outputs the derivation calls `multisig_pubkey_index`
(trezor core) / `cryptoMultisigPubkeyIndex` (legacy, keepkey `compute_address`),
which aborts unless the device's own key is in the cosigner set. A finding that
says "multisig change classified by fingerprint alone" must show the path that
avoids that derivation — there is none for an output classified as change.

## embit
<!-- applies: embit -->

`Descriptor.owns(psbt_scope)` checks the scriptPubKey type, then for each
derivation entry: the fingerprint and origin prefix must match, the remaining
path must have **exactly** the descriptor's allowed length (branch + index), and
the script re-derived at that index must equal the output's scriptPubKey. An
extra path level (`m/84'/0'/0'/127/1/0`) fails `owns()`.
`AllowedDerivation.check_derivation` in `embit/descriptor/arguments.py` is the
code.

## Liquid / Elements
<!-- applies: liquid, elements, wally_psbt_get_output_amount, blinding -->

Confidential transaction amounts are balanced by consensus: Pedersen
commitments must sum to zero, with range and surjection proofs. A transaction
whose inputs are less than its outputs cannot confirm. The device-side question
is what it unblinds and **shows** for its own outputs and the fee.

## STM32 TRNG
<!-- applies: stm32, RNG->SR, RNG_SR_DRDY, SECS, CECS -->

STM32 RNGs signal seed errors (SECS / latched SEIS) and clock errors (CECS /
CEIS) in `RNG->SR`; the reference manuals tell software to discard data and
restart on either. Before claiming "health flags ignored, so biased output is
accepted", read what the driver does on the wait loop: a driver that loops while
SECS or CECS is set, or that raises when DRDY does not arrive within a timeout,
fails **closed** — no data escapes. The STM32U5 adds NIST-style health tests
configured through `RNG_HTCR`; check RM0456 for the reset value before claiming
the tests are off.

## Microchip SAMD51 TRNG
<!-- applies: samd51, samd5, atsamd, hpl_trng -->

The SAMD51 TRNG exposes CTRLA, EVCTRL, INTENCLR/INTENSET, INTFLAG (DATARDY) and
DATA. It has **no** health-test status registers. "SECS/CECS" are STM32 names;
do not attribute them to SAMD51.

## Kendryte K210
<!-- applies: k210, kendryte, maixpy, kboot -->

The K210 has no secure boot and no flash readout protection to configure;
firmware lives on external SPI flash. Anyone who can rewrite that flash can
rewrite any checksum next to it — replacing CRC32 with SHA-256 changes nothing.
Only a signature checked by code the attacker cannot rewrite helps. Report the
missing hardware root of trust once, as such.

## ESP32 family (ESP-IDF)
<!-- applies: esp32, esp-idf, esp_fill_random, sdkconfig, bootloader_random -->

- `sdkconfig.defaults` only **seeds** `sdkconfig`: it applies when `sdkconfig` is
  absent, and to options an existing one does not mention yet. A tracked, generated
  `sdkconfig` is what `idf.py build` actually uses for every option it sets,
  whatever the documented defaults say; diff the two before trusting either. (Zephyr
  `.config`/`prj.conf` and buildroot `.config`/`defconfig` behave the same way.)
- ESP32-P4 has no radio of its own, so `CONFIG_SOC_WIFI_SUPPORTED` is absent.
  A companion radio chip appears as a `CONFIG_SLAVE_*` block (ESP-Hosted /
  `esp_wifi_remote`). The SoC lacking a radio is not the project disabling one:
  an air-gapped build should disable both surfaces explicitly.

- `esp_fill_random()` is a true RNG only while the RF subsystem (Wi-Fi/BT) is
  on or `bootloader_random_enable()` is active; otherwise it is PRNG quality.
  Check whether entropy was collected while enabled and carried forward in a
  pool before claiming later draws are predictable.
- Flash encryption in RELEASE mode stops plaintext readback through the ROM
  serial loader. Encrypted contents are always physically readable from the SPI
  chip; that is not a readback vulnerability.
- `CONFIG_SECURE_BOOT_INSECURE=y` leaves some fuse-controlled features (ROM
  download mode, JTAG) configurable rather than forced off. Check which ones the
  same sdkconfig disables separately (e.g. `CONFIG_SECURE_DISABLE_ROM_DL_MODE`)
  before stating what an attacker can do.

## Blockstream Jade
<!-- applies: jade, pinserver -->

Jade's PIN security rests on a blind-oracle PIN server: the server counts
attempts and deletes its half of the key after three failures. A local attempt
counter is a convenience; resetting it does not grant the server more attempts.

## Microchip ATECC608 I/O protection
<!-- applies: atecc, cryptoauthlib, atcab_ -->

`atcab_read_enc`, `atcab_write_enc` and `KDF_MODE_TARGET_OUTPUT_ENC` mean
traffic is encrypted with the I/O protection key. Search for those before
claiming I/O protection is configured but unused.

## MicroPython
<!-- applies: micropython, mpy, mp_obj, mpremote, frozen -->

- Only **frozen** modules are part of the firmware image. Modules copied to the
  device filesystem (`mpremote cp`) are outside the image's hash and signature,
  so a published or reproducible firmware hash does not attest to them.

- `assert` is kept unless the build sets an optimisation level that strips it;
  check the build flags before claiming asserts are compiled out.
- Calling a debug helper exposed to Python (`breakpoint()`) requires already
  running arbitrary Python on the device: `code-exec`, Info.
