# BAD/GOOD Examples — Python (host tools, MicroPython layer, software wallets)

Use during Phases 2–3: compare target code against these patterns. A BAD-pattern match is a **lead**, not a verdict — confirm the full trace before reporting. Each example names its principle.

---

### ex-py-03 — Trivial entropy "health check" (P-03)

**BAD**
```python
data = trng_read(64)
assert len(set(data)) > 8          # "looks random enough"
```
Why bad: `len(set())` proves almost nothing — a counter or weak PRNG passes. Use NIST SP 800-90B-style health tests (repetition count, adaptive proportion) or the vendor's certified path; on failure, halt (see ex-c-03).

---

### ex-py-04 — Weak mnemonic / KDF (P-04)

**BAD**
```python
import random
words = [wordlist[random.randrange(2048)] for _ in range(24)]   # predictable
enc_key = hashlib.sha256(password.encode()).digest()            # unsalted 1-pass KDF
```
**GOOD**
```python
import secrets, hashlib
entropy = secrets.token_bytes(32)                                # CSPRNG
salt = secrets.token_bytes(16)
enc_key = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, 100_000)
# (wallet-file KDFs should be memory-hard where possible: scrypt/argon2)
```

---

### ex-py-07 — Secrets stuck in immutable objects (P-07)

**BAD**
```python
seed = b"\xab..."            # immutable bytes: copies persist on heap/GC
use(seed)
del seed                     # name gone; bytes object may live on
```
**GOOD**
```python
seed = bytearray(trng_read(32))
use(seed)
for i in range(len(seed)): seed[i] = 0     # explicit wipe of the ONLY copy
```
In MicroPython the same rule applies — and also wipe intermediate buffers passed across the C boundary (ex-c-14).

---

### ex-py-12 — Python execution & crypto hazards (P-12)

**BAD**
```python
config = eval(open(user_file).read())            # RCE
state  = pickle.loads(network_payload)           # RCE
token  = random.randint(0, 2**64)                # not cryptographic
if hash(a) == hash(b): ...                       # process-seeded, not security
API_KEY = "sk_live_51H..."                       # hardcoded secret
```
**GOOD**
```python
import json, secrets, hmac, hashlib
config = json.loads(open(user_file).read())
token = secrets.token_hex(32)
ok = hmac.compare_digest(a_digest, b_digest)
# secrets from env/keystore at runtime, never from source
```

---

### ex-py-13 — Linux/IPC hazards (P-13)

**BAD**
```python
os.system("hwcli sign " + psbt_path)                     # shell injection
subprocess.run(f"convert {fn}", shell=True)
tmp = tempfile.mktemp()                                  # race / hijack
open(tmp, "w").write(psbt)
dest = os.path.join(base, user_supplied)                 # ../../ traversal
os.chmod(sock_path, 0o777)                               # world-writable IPC
```
**GOOD**
```python
subprocess.run(["hwcli", "sign", psbt_path], shell=False, check=True)
fd, tmp = tempfile.mkstemp(dir=base)                     # atomic, 0o600
real = os.path.realpath(os.path.join(base, user_supplied))
if os.path.commonpath([real, os.path.realpath(base)]) != os.path.realpath(base):
    raise ValueError("path escapes base directory")
os.umask(0o077)
```

---

### ex-py-15 — Unpinned supply chain (P-15)

**BAD**
```bash
pip install requests ecdsa            # floating versions, no hashes
curl -sSL https://get.vendor.io | sh  # pipe-to-shell
```
**GOOD**
```bash
pip install --require-hashes -r requirements.txt   # pinned + hashed
# vendored dependencies verified against upstream checksums in CI
```

---

### ex-py-17 — BIP39 restore without checksum validation (P-17)

**BAD**
```python
def restore(words):
    entropy = words_to_entropy(words)   # any 12/24 words accepted
    return bip32_from_entropy(entropy)
```
Why bad: a typo'd word produces a *different valid-looking wallet*; user sends funds into the void. Checksum bits must be verified and mismatches rejected (with an explicit, warned override at most).

**GOOD**
```python
def restore(words):
    entropy, checksum = words_to_entropy_and_checksum(words)
    if not checksum_valid(entropy, checksum):      # SHA-256 first ENT/32 bits
        raise ValueError("BIP39 checksum mismatch")
    return bip32_from_entropy(entropy)
```
Also verify: PBKDF2-HMAC-SHA512 with salt `"mnemonic" + passphrase`, 2048 iterations exactly; derivation paths validated (coin type, hardened where required).

---

### ex-py-26 — Software wallet storage failures (P-26)

**BAD**
```python
wallet = {"seed": mnemonic, "xprv": xprv}        # plaintext on disk
json.dump(wallet, open(path, "w"))
# or: "encrypted" with AES(key=sha256(password), mode=ECB)
```
**GOOD**
```python
salt = secrets.token_bytes(16)
key = scrypt(password, salt=salt, n=2**15, r=8, p=1)
box = aead_xchacha20poly1305(key)                 # AEAD: encrypted AND authenticated
store(path, {"salt": salt, "ct": box.encrypt(seed_blob)})
# permissions 0o600 on the wallet file; lock timeout wiping decrypted keys
```
Network side (same principle): rejecting invalid TLS is mandatory — `ssl._create_unverified_context()`, `verify=False`, permissive trust managers are all leads; server-supplied fee/address/update-message values must never reach signing or UI without verification.
