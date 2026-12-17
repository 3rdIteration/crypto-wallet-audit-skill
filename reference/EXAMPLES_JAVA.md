# BAD/GOOD Examples — Java (Android device apps & Java Card applets)

Use during Phases 2–3: compare target code against these patterns. A BAD-pattern match is a **lead**, not a verdict — confirm the full trace before reporting. Each example names its principle.

---

## Part 1 — Java Card applets

### ex-java-06 — Timing-unsafe comparison on-card (P-06)

**BAD**
```java
if (Util.arrayCompare(provided, (short)0, stored, (short)0, LEN) == 0) { grant(); }
```
Why bad: `Util.arrayCompare` is not specified constant-time and short-circuits on most cards.

**GOOD**
```java
// prefer primitives with built-in protections:
boolean ok = ownerPin.check(provided, (short)0, LEN);   // try-limit + CT inside
// or XOR-accumulate loop with no early exit for MAC/hash compares
```

### ex-java-08 — APDU buffer & transient memory misuse (P-08)

**BAD**
```java
byte[] buf = apdu.getBuffer();                 // GLOBAL, shared, volatile
Util.arrayCopy(secret, (short)0, buf, ISO7816.OFFSET_CDATA, SECRET_LEN);
processLater(buf);                             // secret parked in APDU buffer
byte[] tmp = JCSystem.makeTransientByteArray((short)64, JCSystem.CLEAR_ON_RESET);
send(tmp, (short)0);                           // read before any write: uninit
```
Why bad: the APDU buffer is shared with the transport layer — secrets there leak into later responses; transient arrays are uninitialized at allocation.

**GOOD**
```java
byte[] tmp = JCSystem.makeTransientByteArray((short)64, JCSystem.CLEAR_ON_DESELECT);
Util.arrayFillNonAtomic(tmp, (short)0, (short)64, (byte)0);   // init before use
// ... use, then:
Util.arrayFillNonAtomic(tmp, (short)0, (short)64, (byte)0);   // wipe before return
```

### ex-java-08b — Tearing: non-atomic state update (P-10)

**BAD**
```java
authState = STATE_NONE;              // persistent write 1
attemptCounter = 0;                  // persistent write 2
sessionKeyEstablished = true;        // persistent write 3
```
Why bad: card power can be cut between writes ⇒ corrupted auth state (e.g., counter reset but state kept).

**GOOD**
```java
JCSystem.beginTransaction();
authState = STATE_NONE;
attemptCounter = 0;
sessionKeyEstablished = false;
JCSystem.commitTransaction();
```

### ex-java-16 — On-card signing & key handling (P-16)

**BAD**
```java
signature.init(privKey, Signature.MODE_SIGN);
signature.sign(hostSuppliedHash, ...);          // signs opaque host bytes w/o policy
// or: APDU accepts host-supplied nonce k; or: private key import/export APDU exists
// or: ECDH shared secret used directly as AES key (no KDF)
```
Why bad: host-supplied `k` = instant key extraction (Critical). Unrestricted sign = malware uses card as a signing oracle.

**GOOD**
```java
// nonce generated on-card by the crypto engine (standard for ALG_ECDSA);
// sign APDUs bound to user confirmation state and path policy;
// ECDH output passed through KDF (SHA-256/SHA-512) before key use;
// NO private-key export APDU. ever. (document any backup mechanism instead)
```

### ex-java-19 — Hand-rolled PIN instead of OwnerPIN (P-19)

**BAD**
```java
byte[] storedPinHash = new byte[32];            // persistent array
short tries = 0;                                // persistent, hand-managed
if (Util.arrayCompare(sha256(pin), (short)0, storedPinHash, (short)0, (short)32) == 0) {
    tries = 0; grant();
} else { tries++; }                             // tearing, CT, and reset issues
```
**GOOD**
```java
OwnerPIN pin = new OwnerPIN((byte)MAX_TRIES, (byte)MAX_LEN);
// pin.check(...) enforces try-limit internally, constant-time, tearing-safe
```

---

## Part 2 — Android (device apps & companion apps)

### ex-java-24 — Android platform hazards (P-24)

**BAD** (manifest)
```xml
<activity android:name=".SignActivity" android:exported="true" />
<application android:allowBackup="true" android:debuggable="true" ... />
```
**BAD** (code)
```java
SharedPreferences sp = getSharedPreferences("vault", MODE_PRIVATE);
sp.edit().putString("seed", mnemonic).apply();              // seed in prefs
Log.d("wallet", "signing with " + xprv);                    // secrets in logcat
webView.addJavascriptInterface(new Bridge(), "wallet");     // JS bridge
webView.getSettings().setJavaScriptEnabled(true);
webView.loadUrl("https://remote.example/app");              // remote content
ClipboardManager cm = ...; cm.setPrimaryClip(ClipData.newPlainText("seed", mnemonic));
// seed-display screen without FLAG_SECURE → screenshots/screen-share
```
**GOOD**
```java
// manifest: exported=false (or permission-gated); allowBackup="false";
// debuggable stripped in release builds
KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder("vault_key",
        PURPOSE_ENCRYPT | PURPOSE_DECRYPT)
    .setBlockModes(BLOCK_MODE_GCM).setEncryptionPaddings(ENCRYPTION_PADDING_NONE)
    .setIsStrongBoxBacked(true)                    // when hardware present
    .setUserAuthenticationRequired(true)           // gates USE, not just UI
    .setInvalidatedByBiometricEnrollment(true)
    .build();
getWindow().addFlags(FLAG_SECURE);                 // on any secret-display screen
// WebView: no JS bridge with remote content; no mixed content; local assets only
```

### ex-java-26 — Network trust (Android/desktop Java) (P-26)

**BAD**
```java
TrustManager[] trustAll = new TrustManager[]{ new X509TrustManager() {
    public void checkServerTrusted(X509Certificate[] c, String a) {} } };
HostnameVerifier allowAll = (host, session) -> true;
// fee/address/message from server rendered or signed without verification
```
**GOOD**
```java
// default PKI validation, plus certificate pinning for wallet backends
// (OkHttp CertificatePinner / Network Security Config);
// every server-supplied value computed/verified locally before display or signing
```
