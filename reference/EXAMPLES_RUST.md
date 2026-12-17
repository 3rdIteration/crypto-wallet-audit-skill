# BAD/GOOD Examples — Rust (firmware & device cores)

Use during Phases 2–3: compare target code against these patterns. A BAD-pattern match is a **lead**, not a verdict — confirm the full trace before reporting. Each example names its principle.

---

### ex-rs-03 — Silent RNG fallback via unwrap_or / catch-all (P-03)

**BAD**
```rust
let entropy = trng.read().unwrap_or_else(|_| {
    software_prng_fill()          // hardware failed → "keep going"
});
```
Why bad: same failure as ex-c-03 — predictable bytes flow into key generation. In Rust, also watch `let Ok(x) = ... else { default }`, `unwrap_or_default()`, and `match` arms that swallow error variants on security paths.

**GOOD**
```rust
let entropy = trng.read().unwrap_or_else(|e| fatal!("entropy source failure: {e:?}"));
// every fallback on a security path must be an explicit, justified design decision
```

---

### ex-rs-06 — Non-constant-time comparison (P-06)

**BAD**
```rust
if provided_mac == expected_mac { ... }          // == on [u8; 32] / Vec<u8>
if pin_hash.eq(&stored) { ... }
```
Why bad: `==` on byte slices short-circuits at the first difference.

**GOOD**
```rust
use subtle::ConstantTimeEq;
if provided_mac.ct_eq(&expected_mac).into() { ... }
```

---

### ex-rs-07 — Key material not zeroized (P-07)

**BAD**
```rust
struct SigningSession { secret: [u8; 32] }
// dropped when session ends — memory NOT overwritten
```
**GOOD**
```rust
use zeroize::{Zeroize, ZeroizeOnDrop};
#[derive(Zeroize, ZeroizeOnDrop)]
struct SigningSession { secret: [u8; 32] }
```
Also check: secrets moved into `String`/`Vec` and reallocated (old heap copies remain); `copy` of key arrays into buffers that outlive them.

---

### ex-rs-08 — `unsafe` over-read / uninit exposure (P-08)

**BAD**
```rust
let slice = unsafe {
    core::slice::from_raw_parts(buf.as_ptr(), host_len)   // host_len unchecked
};
let mut out: [u8; 64] = unsafe { MaybeUninit::uninit().assume_init() }; // uninit read
```
Why bad: `unsafe` blocks are where Rust's guarantees end. Every `unsafe` on a security path is a lead: check length provenance, alignment, and initialization. On the JNI boundary (`GetByteArrayElements`, jbyteArray→slice), lengths come from an adversarial VM.

**GOOD**
```rust
if host_len > buf.len() { return Err(Error::Length); }
let slice = &buf[..host_len];                  // safe, bounds-checked
let mut out = [0u8; 64];                       // zero-initialized
```

---

### ex-rs-15 — build.rs network fetch (P-15)

**BAD**
```rust
// build.rs
let body = reqwest::blocking::get("https://vendor.io/blob.bin")?.bytes()?;
std::fs::write(out_dir.join("blob.bin"), body)?;   // no version pin, no hash
```
**GOOD**
```rust
// fetch pinned artifact + verify SHA-256 against a constant committed to the repo;
// better: vendor the artifact and verify in CI. Also check Cargo.toml:
// floating versions ("*") and git deps without rev= pins.
```

---

### ex-rs-16 — Signing: nonce & normalization (P-16)

**BAD**
```rust
let k: [u8; 32] = rand::thread_rng().gen();     // random nonce, no hedging
let sig = homebrew_ecdsa_sign(&sk, &msg, &k);   // custom sign path
// or: s value emitted without low-S check; pubkey used without validation
```
**GOOD**
```rust
use k256::ecdsa::{SigningKey, Signature, signature::Signer};
let sig: Signature = signing_key.sign(&msg);     // RFC6979 deterministic k internally
let sig = sig.normalize_s().unwrap_or(sig);      // enforce low-S
// VerifyingKey::from_sec1_bytes() performs curve validation — never construct
// points from raw coordinates without it
```

---

### General Rust audit notes

- Grep `unsafe` everywhere; triage each block on security paths (SW list). `unsafe { }` around MMIO is expected and fine; `unsafe` parsing host data is not.
- `unwrap()`/`expect()` on attacker-influenced paths = DoS lead (Low unless it guards a security invariant).
- `#[no_mangle] pub extern "C"` functions = FFI entry points — treat parameters as adversarial (same rules as ex-c-14).
- Check `Cargo.toml` for crypto crates: forked/vendored crypto (path deps, git forks) gets full P-16 review; upstream `secp256k1`/`k256` gets integration review only.
