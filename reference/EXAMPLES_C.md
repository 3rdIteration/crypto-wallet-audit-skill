# BAD/GOOD Examples — C / C++ (firmware)

Use during Phases 2–3: compare target code against these patterns. A BAD-pattern match is a **lead**, not a verdict — confirm the full trace before reporting. Each example names its principle.

---

### ex-c-01 — Defined-but-zero macro trap (P-01)

**BAD**
```c
/* mpconfigboard.h */
#define MICROPY_HW_ENABLE_RNG   (0)     /* feature configured OFF but DEFINED */

/* rng_guard.c */
#ifndef MICROPY_HW_ENABLE_RNG
#error "Hardware RNG is required for this build"
#endif
```
Why bad: the macro **is defined** (as `(0)`), so `#ifndef` passes and the `#error` guard is bypassed. The build silently proceeds without hardware RNG.

**GOOD**
```c
#if MICROPY_HW_ENABLE_RNG != 1
#error "Hardware RNG is required for this build"
#endif
```
Mandatory follow-up: if you find a bypass that compiles out a security symbol, run e.g. `rg -n "rng_get"` across the **entire tree including submodules** and state which fallback the linker resolves. Never assume a link error.

---

### ex-c-01b — Real-world worked chain: defined-as-zero board macro → dead guard → PRNG fallback (P-01/P-02)

Verified end-to-end against a Coldcard-class MicroPython firmware tree. **This is the exact shape P-01/P-02 exist to catch — follow it hop by hop.**

```c
/* Hop 1 — board config: stm32/COLDCARD_MK4/mpconfigboard.h:79 */
#define MICROPY_HW_ENABLE_RNG       (0)      /* DEFINED, value zero */

/* Hop 2 — library guard: external/libngu/ngu/random.c:28-30 */
# ifndef MICROPY_HW_ENABLE_RNG
# error "get a HW TRNG plz"
# endif
/* The macro IS defined (hop 1), so #ifndef never fires. Even without the board
   header, ports/stm32/mpconfigboard_common.h:66-67 defaults it to (0).
   => The #error is DEAD CODE: it cannot fire in ANY configuration. */

/* Hop 3 — port fallback: ports/stm32/rng.c:64-98 (the #else of #if MICROPY_HW_ENABLE_RNG) */
uint32_t rng_get(void) {
    return pyb_rng_yasmarang();     /* SW PRNG, seeded from UID ^ SysTick->VAL, RTC */
}

/* Hop 4 — libngu production mapping: random.c:22-26 (inside #ifdef MICROPY_PY_STM) */
# define CHIP_TRNG_32()         rng_get()
/* => IF the hop-3 fallback links, every "TRNG" byte is predictable PRNG output.
   The chip==last repeat check in my_random_bytes() passes — a PRNG is not stuck,
   merely predictable. */
```

**Hop 5 — the only thing preventing the PRNG link here is build-system enforcement**, not the dead C guard:
```make
# stm32/COLDCARD_MK4/mpconfigboard.mk:98-101 — skip upstream rng.c:
$(BUILD)/rng.o:
	$(ECHO) "SKIP stm32/rng.c"
	$(Q)$(CC) $(CFLAGS) -x c -c /dev/null -o $@
# stm32/shared.mk:63-75 — post-build nm check: board rng.o must export T rng_get,
# upstream rng.o must export nothing.
# plus board replacement: stm32/COLDCARD_MK4/rng.c:82-85 provides hardware rng_get
# with fail-hard on timeout (guard-inverted: #error if the macro is 1).
```

**The commands that surface each hop:** hop 1 = SW-01 step 1 (`#\s*define ... \((0|1)\)`); hop 2 = SW-01 step 2 + the dead-guard test; hop 3 = `rg -n 'rng_get' --type c` across the WHOLE tree (never skip submodules); hop 4 = SW-03's `CHIP_`/TRNG-define recipe; hop 5 = `rg -n 'rng_get|rng\.o' -g '*.mk'`.

**Correct audit conclusion:** report the dead guard (P-01) and the one-makefile-rule-away PRNG fallback (P-02) with the full chain cited — even though the nm check currently defends the link. Severity reflects *defense-in-depth lost*: the C-level invariant the authors relied on is void; a board port, simulator build, or build refactor can silently link the PRNG. If you cannot verify the link from source+build files, the finding is UNVERIFIED and you name the missing artifact (`nm` on the built ELF).

**The most common way to miss this:** resolve the link, see the nm check, mark the family clean — without ever opening the mapping file (`random.c`) and without noticing the guard at line 28 cannot fire. Open the middle file; the guard's un-fireability is the finding, the build rule is only the mitigation.

---

### ex-c-02 — Submodule weak-symbol fallback (P-02)

**BAD**
```c
/* third_party/micropython/extmod/machine_rng.c (submodule) */
__attribute__((weak)) uint32_t rng_get(void) {
    return sw_prng_next();          /* deterministic software PRNG */
}
```
Why bad: weak symbols exist to be overridden. If the board's hardware `rng_get()` is compiled out (see ex-c-01), the linker grabs this fallback **silently**. All callers get PRNG output believing it's TRNG output.

**GOOD**
```c
#if MICROPY_HW_ENABLE_RNG != 1
#error "Refusing to build: no hardware RNG, no fallback permitted"
#endif
uint32_t rng_get(void) { return trng_read_blocking(); }
```
Or: no fallback exists at all, and a link-time assertion proves the hardware driver is linked.

---

### ex-c-03 — Silent degradation on hardware failure (P-03)

**BAD**
```c
int get_entropy(uint8_t *buf, size_t len) {
    if (trng_read(buf, len) != TRNG_OK) {
        sw_prng_fill(buf, len);     /* "keep setup working" */
    }
    return 0;                       /* caller believes buf is TRNG */
}
```
Why bad: hardware failure → predictable bytes → reproducible wallets.

**GOOD**
```c
int get_entropy(uint8_t *buf, size_t len) {
    if (trng_read(buf, len) != TRNG_OK || !trng_health_ok()) {
        secure_fatal("entropy source failure");   /* halt; never substitute */
    }
    return 0;
}
```

---

### ex-c-04 — Weak mnemonic/KDF material (P-04)

**BAD**
```c
srand(HAL_GetTick());
for (int i = 0; i < 16; i++) entropy[i] = rand() & 0xFF;   /* BIP39 "entropy" */
```
Why bad: 32-bit timer seed, non-crypto PRNG — mnemonic space collapses to brute-forceable size. Also BAD: `key = sha256(password)` as an encryption key (unsalted, single-pass KDF).

**GOOD**
```c
trng_fill(entropy, 32);                      /* full 256-bit, hardware source */
mix_system_entropy(entropy, 32);             /* optional additional sources */
/* KDF for PIN/passphrase-derived keys: PBKDF2-HMAC-SHA512 with salt and
   >= 2048 iterations (BIP39 minimum), or SE-bound stretching */
```

---

### ex-c-05 — Predictable entropy mixing (P-05)

**BAD**
```c
prng_seed(HAL_GetTick() ^ *(uint32_t *)UID_BASE);   /* timer + predictable UID */
for (int i = 0; i < 32; i++)
    out[i] = trng[i] ^ prng_next();                 /* XOR with weak stream */
```
Why bad: XORing strong entropy with a predictable stream doesn't add security — and if the "trng" side is broken (ex-c-02), output is fully predictable.

**GOOD**
```c
sha256_ctx h; sha256_init(&h);
sha256_update(&h, trng, 32);
sha256_update(&h, prng_state, 32);      /* mixed by hashing, not XOR */
sha256_final(&h, out);
prng_reseed(out);                        /* reseed after every sensitive op */
```

---

### ex-c-06 — Timing-unsafe secret comparison (P-06)

**BAD**
```c
if (memcmp(pin_hash, stored_hash, 32) == 0) { unlock(); }
if (strcmp(provided_mac, expected_mac) == 0) { ... }
```
Why bad: early-exit compare leaks how many leading bytes match ⇒ byte-by-byte oracle.

**GOOD**
```c
static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n) {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= a[i] ^ b[i];
    return diff == 0;
}
```

---

### ex-c-07 — Optimized-away zeroization (P-07)

**BAD**
```c
void sign_then_clean(const uint8_t *msg) {
    uint8_t key[32];
    load_key(key);
    ecdsa_sign(key, msg);
    memset(key, 0, sizeof key);   /* compiler may delete: key never read after */
}
```
Why bad: dead-store elimination removes the wipe; key stays on the stack.

**GOOD**
```c
static void *(*volatile secure_memset)(void *, int, size_t) = memset;
...
secure_memset(key, 0, sizeof key);        /* or memset_s / explicit_bzero */
```

---

### ex-c-08 — Struct padding / over-read leak (P-08)

**BAD**
```c
typedef struct { uint8_t cmd; uint32_t value; } resp_t;   /* 3 padding bytes */
resp_t r;                                                 /* uninitialized */
r.cmd = RESP_OK; r.value = nonce;
usb_tx(&r, sizeof(r));            /* leaks 3 uninitialized stack bytes */
```
Also BAD: `memcpy(dst, src, user_len)` where `user_len` has no strict upper bound vs `dst` capacity — Heartbleed-shape over-read.

**GOOD**
```c
resp_t r = {0};                   /* zero padding + all fields */
r.cmd = RESP_OK; r.value = nonce;
usb_tx(&r, sizeof(r));
/* and every caller-supplied length: if (len > sizeof buf) return ERR; */
```

---

### ex-c-09 — USB vendor request memory read-out (P-09)

**BAD**
```c
case USB_REQ_READ:                                   /* host-controlled */
    usb_ep0_tx(mem_base + req->wValue, req->wLength);  /* offset+len, no checks */
```
Why bad: arbitrary memory read over USB — keys included.

**GOOD**
```c
case USB_REQ_READ:
    if (req->wValue > REGION_LEN) return usb_stall();
    if (req->wLength > RESP_MAX || req->wLength > REGION_LEN - req->wValue)
        return usb_stall();
    sanitize_tx_buffer();          /* clear residual data before reuse */
    usb_ep0_tx(region + req->wValue, req->wLength);
```

---

### ex-c-10 — Glitchable single-point authorization check (P-10)

**BAD**
```c
if (authenticated == true) { grant_admin(); }
```
Why bad: one skipped/flipped instruction (voltage or clock glitch) bypasses it.

**GOOD**
```c
#define AUTH_OK 0x5A5A5A5Au
if (auth_state == AUTH_OK) {
    if (auth_state != AUTH_OK) secure_fatal();   /* redundant re-check */
    grant_admin();
}
```
Also apply to security-critical loop counters: verify count after the loop, use downward counters, duplicate the check.

---

### ex-c-11 — Compiler hazards (P-11)

**BAD**
```c
uint32_t *rng_sr = (uint32_t *)0x50060800;   /* MMIO without volatile */
while ((*rng_sr & 1) == 0) { }                /* may become infinite: cached */
strcpy(path, user_path);                      /* unbounded */
int total = user_len + hdr_len;               /* signed overflow = UB */
```
**GOOD**
```c
volatile uint32_t *rng_sr = (volatile uint32_t *)0x50060800;
while ((*rng_sr & 1) == 0) { watchdog_kick(); }
snprintf(path, sizeof path, "%s", user_path);
if (user_len > SIZE_MAX - hdr_len) return ERR;
size_t total = (size_t)user_len + hdr_len;
```

---

### ex-c-14 — MicroPython→C buffer boundary (P-14)

**BAD**
```c
STATIC mp_obj_t mod_wallet_import(mp_obj_t blob_obj) {
    mp_buffer_info_t b;
    mp_get_buffer_raise(blob_obj, &b, MP_BUFFER_READ);
    uint8_t tmp[64];
    memcpy(tmp, b.buf, b.len);        /* b.len is attacker-controlled */
    ...
}
```
**GOOD**
```c
mp_get_buffer_raise(blob_obj, &b, MP_BUFFER_READ);
if (b.len != 64) mp_raise_ValueError(MP_ERROR_TEXT("bad blob length"));
memcpy(tmp, b.buf, b.len);
```
Also: audit every symbol exported into the `mp` runtime (`MP_DEFINE_CONST_FUN_OBJ`, module globals tables) for admin/debug/register access without an auth gate.

---

### ex-c-15 — Unverified build-time fetch (P-15)

**BAD** (Makefile / CMake / CI)
```make
vendor-sdk:
	curl -L https://downloads.vendor.com/sdk-latest.tar.gz | tar xz
```
Why bad: no version pin, no hash — upstream compromise = silent code injection into every build.

**GOOD**
```make
SDK_VERSION := 4.2.1
SDK_SHA256  := 9f2c...e1
vendor-sdk:
	curl -fSL -o sdk.tgz https://downloads.vendor.com/sdk-$(SDK_VERSION).tar.gz
	echo "$(SDK_SHA256)  sdk.tgz" | sha256sum -c -
	tar xzf sdk.tgz
```

---

### ex-c-16 — ECDSA nonce & signature handling (P-16)

**BAD**
```c
uint8_t k[32];
weak_prng_fill(k, 32);                    /* random k from weak/unseeded PRNG */
ecdsa_sign_raw(priv, digest, k, sig);     /* homebrew sign path */
/* or: same k reused across signatures; or: no low-S normalization */
```
Why bad: weak/biased/reused `k` ⇒ private key extraction (same-`r` reuse is total compromise). Non-normalized `S` ⇒ malleability.

**GOOD**
```c
secp256k1_ecdsa_signature sig;
secp256k1_ecdsa_sign(ctx, &sig, digest, priv,
                     secp256k1_nonce_function_rfc6979, extra_entropy32);
secp256k1_ecdsa_signature_normalize(ctx, NULL, &sig);   /* enforce low-S */
/* host-supplied pubkeys: always secp256k1_ec_pubkey_parse (curve validation)
   before use; never accept k or sig components from the host */
```

---

### ex-c-19 — PIN attempt counter that power-cycling resets (P-19)

**BAD**
```c
static uint8_t attempts;                  /* RAM only */
bool pin_try(const uint8_t *pin) {
    if (ct_equal(pin, stored_pin, PIN_LEN)) { attempts = 0; return true; }
    attempts++;                           /* lost on power cycle */
    if (attempts >= 10) wipe();
    return false;
}
```
Why bad: attacker power-cycles to reset the counter ⇒ unlimited guesses. Also BAD: counter incremented *after* verify (tear ⇒ reset), and PIN-only key derivation with no SE secret (flash dump ⇒ offline dictionary attack).

**GOOD**
```c
bool pin_try(const uint8_t *pin) {
    uint32_t n = se_counter_read();       /* monotonic, SE/flash-backed */
    se_counter_increment();               /* BEFORE verify, atomic, survives power */
    if (n >= MAX_ATTEMPTS) secure_wipe_and_halt();
    bool ok = se_verify_pin(pin);         /* compare inside SE, constant-time */
    if (ok) se_counter_reset();
    delay_escalating(n);
    return ok;
}
```

---

### ex-c-20 — Boot path without signature verification / rollback (P-20)

**BAD**
```c
void boot(void) {
    fw_hdr_t *h = (fw_hdr_t *)APP_ADDR;
    if (h->magic == FW_MAGIC) jump_to(h->entry);   /* verified only at update */
}
/* and: no version counter — any old signed image can be re-flashed */
```
**GOOD**
```c
void boot(void) {
    fw_hdr_t *h = (fw_hdr_t *)APP_ADDR;
    if (!fw_signature_valid(h)) secure_fatal();     /* verify EVERY boot */
    if (h->version < antireadback_counter_read()) secure_fatal();  /* no rollback */
    antireadback_counter_commit(h->version);        /* OTP/eFuse/flash-log */
    jump_to(h->entry);
}
```
Also check: DFU/recovery modes require signature or physical confirmation; verify-then-execute has no TOCTOU window (image can't be modified after verify).

---

### ex-c-21 — Debug/readout protection only in a comment (P-21)

**BAD**
```c
/* TODO(factory): set RDP level 2 before shipping */
int main(void) { app_init(); ... }        /* no option-byte enforcement anywhere */
```
**GOOD** (evidence in code/factory scripts, not docs)
```c
if (flash_get_rdp_level() != RDP_LEVEL_2) secure_fatal();   /* runtime check */
/* factory script: program option bytes, read back, log; SWD disabled;
   nRF: APPROTECT written & confirmed; ESP32: JTAG-disable eFuse burned */
```
If the tree has no evidence of readout-protection enforcement, report **UNVERIFIED** (may be factory-side), not "pass".

---

### ex-c-22 — Plaintext secrets over the SE bus (P-22)

**BAD**
```c
i2c_write(SE_ADDR, CMD_LOAD_SEED, seed, 32);       /* sniffable on the PCB */
i2c_write(SE_ADDR, CMD_SET_PIN, pin, pin_len);     /* plaintext PIN */
```
Why bad: I2C/SPI between MCU and SE is probe-able with cheap equipment; pairing secret hardcoded per-product-line ⇒ probing any unit breaks all.

**GOOD**
```c
/* secrets never leave the SE; derive/store inside it.
   required transports use the SE's encrypted channel with a PER-DEVICE
   pairing secret established at factory:
   atecc608_write_encrypted(slot, data);   // IO-protection key, unique per unit
   optiga_shielded_send(cmd, data);        // shielded connection */
```
Also: validate SE responses (length/status/range) — the MCU must not treat the SE as inherently trustworthy.

---

### ex-c-23 — Air-gap fragment assembly without limits (P-23)

**BAD**
```c
void ur_add_part(uint16_t idx, uint16_t count, const uint8_t *data, uint16_t len) {
    memcpy(&assembly[idx * PART_LEN], data, len);   /* idx/count/len unchecked */
}
```
Why bad: camera/QR input is remote attack surface; `idx`, `count`, `len` are attacker-controlled.

**GOOD**
```c
bool ur_add_part(uint16_t idx, uint16_t count, const uint8_t *data, uint16_t len) {
    if (count == 0 || count > MAX_PARTS) return false;
    if (idx >= count) return false;
    if (len > PART_LEN) return false;
    if ((uint32_t)count * PART_LEN > MAX_PAYLOAD) return false;
    memcpy(&assembly[idx * PART_LEN], data, len);
    return true;
}
```
Same shape for BLE writes (bonding + app-layer MAC required), NFC TLV, and SD-file parsing (size caps + signature checks).
