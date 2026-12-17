# Module E — Software Wallet Audit

**Scope:** Full software wallets where the host holds the keys: desktop Python wallets (Electrum `spesmilo/electrum`), Java desktop (Sparrow `sparrowwallet/sparrow`, Bisq `bisq-network/bisq` + `bisq2`), C++/Qt desktop (Bitcoin Core `bitcoin/bitcoin`, Monero GUI `monero-project/monero-gui`, Feather `feather-wallet/feather`, Nunchuk `nunchuk-io/nunchuk-desktop`, Green `Blockstream/green_qt`), C#/.NET (Wasabi `WalletWasabi/WalletWasabi`), Flutter (Cake `cake-tech/cake_wallet`), React Native mobile (BlueWallet `BlueWallet/BlueWallet`, Zeus `ZeusLN/zeus`), browser extensions (Rabby `RabbyHub/Rabby`, MetaMask `MetaMask/metamask-extension`, Frame `floating/frame`, MyCrypto `MyCryptoHQ/MyCrypto`), CLI modes (bitcoin-cli, electrum, monero-wallet-cli, bisq-cli), and watch-only/coordinator tools that construct PSBTs (Specter Desktop `cryptoadvance/specter-desktop`).

Load with: `reference/PRINCIPLES.md`, `reference/EXAMPLES_PYTHON.md`, `reference/EXAMPLES_JAVA.md`, `reference/EXAMPLES_JS_TS.md`, `reference/REGEX_SWEEPS.md`.

---

## E.0 Recon cues (Phase 0 additions)

| Find | Tells you |
|---|---|
| `electrum/`, `interface.py`, `network.py` | Electrum-protocol client — server-trust model (P-26) |
| `wallet.py`, `keystore.py`, `storage.py` | Wallet file format & encryption (P-26/P-04) |
| `plugins/` | Third-party plugin surface — privilege & signing hooks |
| `psbt`, `transaction.py`, `descriptor`, `miniscript` | Tx construction & policy parsing |
| `package.json` + RN/`metro`, `ios/`, `android/` | React Native wallet — JS logic + native bridge; apply P-24 sweeps to `android/` |
| `build.gradle` (JavaFX) | Sparrow/Bisq-class desktop Java |
| `*.csproj`, `*.sln` | C#/.NET (Wasabi-class) — SW-12/SW-26 cover `*.cs`; review analogs: C#≈Java |
| `pubspec.yaml`, `lib/*.dart` | Flutter/Dart (Cake-class) — no dedicated sweeps; JS-analog review + native backend boundary |
| `manifest.json`, `content_scripts`, `chrome.*`/`browser.*` APIs | Browser extension — extension surface per E.2/E.3 |
| Qt `.pro`/`.qml`, `gdk` references | Qt/QML desktop; Blockstream Green GDK library boundary |
| Auto-update / version-check code | Update trust (P-20/P-26) |

## E.1 Priority file map (Phase 2 order)

1. **Wallet file / keystore:** encryption scheme, KDF (params!), what's encrypted vs plaintext (xpubs? labels? addresses?), key lifecycle in memory, lock/timeout.
2. **Seed generation & restore:** entropy source, BIP39 checksum enforcement, passphrase handling (P-04/P-17).
3. **Signing:** PSBT import/validation, sighash choices, change verification, fee sanity, nonce generation (P-16/P-18).
4. **Network trust:** server authentication (TLS/pinning), which server-supplied values are trusted (headers, fees, addresses, *messages*), privacy leaks (xpub/address broadcast).
5. **Update & plugins:** version-check authenticity, plugin loading/trust, remote feature flags.
6. **Platform hygiene:** Python (P-12), process/IPC (P-13), Android (P-24), Electron/RN (P-25).

## E.2 Principle checklist — software-wallet notes

| P | Weight | Guidance |
|---|---|---|
| P-26 data-at-rest & network | CRITICAL | Seed/keys unencrypted on disk or with weak KDF (ex-py-26, ex-js-26). Electrum-protocol specifics: servers are unauthenticated third parties even over TLS — find every place a server value reaches the UI or a signing decision without verification. Server-delivered HTML/rich messages = phishing primitive. Balance/address-history trust = display-only risk (Medium). |
| P-18 tx construction | CRITICAL | PSBT import: unknown fields, huge maps, non-witness-utxo vs witness-utxo handling; change outputs must be verified against the wallet's own descriptor/derivation; fee = sum(inputs)−sum(outputs) displayed, not server-supplied; `SIGHASH` flags honored strictly. |
| P-16 crypto | HIGH | Deterministic k (RFC6979) in signing; low-S; secp256k1 point validation for imported xpubs/cosigner keys; no private-key material in logs/telemetry. |
| P-17 BIP32/39 | HIGH | Restore checksum enforcement; passphrase (25th word) KDF correctness; descriptor/miniscript parsing strictness (unexpected derivations silently accepted?). |
| P-04 KDF | HIGH | Wallet-file KDF: algorithm, iterations, salt uniqueness; password change re-wraps keys vs re-encrypts with same weak params. Seed entropy source and length (ex-py-04). See §E.4. |
| P-03 fail-safe | HIGH | Entropy/RNG error paths in seed generation: an exception swallowed into a weaker source, or key generation attempted before the platform CSPRNG is ready (ex-rs-03). See §E.4. |
| P-05 entropy mixing | MED | Any mixing of `os.urandom` with user-supplied or predictable material; salt/IV reuse on wallet-file re-encryption; PRNG state persisted or fork-inherited (ex-c-05 for the shape). See §E.4. |
| P-12 Python | MED | `eval`/`exec`/`pickle` on network or file data; `random` vs `secrets`; `hash()` misuse (ex-py-12). |
| P-13 process/IPC | MED | `subprocess`/`shell=True` (hardware-wallet CLI bridges!); temp PSBT files with weak perms; path traversal in plugin/QR-file import (ex-py-13). |
| P-15 deps | MED | Python deps pinned+hashed? JS deps + postinstall? Self-updating binary fetched over plain HTTPS without signature? |
| P-24/25 platform | MED | Mobile: keystore-backed keys, FLAG_SECURE on seed screens, clipboard hygiene. Desktop Electron: P-25 checklist. Extensions: `chrome.storage` unencrypted, content scripts share the DOM with hostile dapps, background service worker privileges, dapp approval flows (ex-js-25 analog). |
| P-07 memory | MED | Keys resident in memory forever: is there a lock timeout? Are decrypted key copies minimized and wiped (best-effort in GC languages — note as Low/Info unless egregious)? |

## E.3 Software-wallet truths to apply during deep dives

- **Every network answer is a lie until verified.** Servers can omit transactions, invent balances, quote insane fees, and serve "please update to X" messages. Trace each server-sourced value to its trust decision.
- **The wallet file is the crown jewel:** its encryption parameters define the brute-force cost of a stolen laptop/backups. Compute the actual work factor, don't accept "encrypted" as a description.
- **Watch-only data is not harmless:** xpubs + labels + address book = financial surveillance gold; check where they're stored and what leaves the machine.
- **Change detection is the silent fund-loser:** a wallet that cannot prove a change output belongs to itself can be tricked into sending change to an attacker. Trace the is-mine check.
- **Plugins and coin-importers run with wallet privilege** — their own deps and parsing bugs are in scope.
- **Every dapp/webpage is hostile input (extensions).** The signing-approval screen is the device-display analog: approval UIs rendering attacker-influenced strings (token names, domains, decoded calldata) misleadingly are P-18-class findings.
- **Non-Bitcoin protocols are partial scope:** Monero/Lightning/EVM/Bisq protocol internals (ring signatures, channel state, typed-data signing semantics, trade protocols) are boundaries unless a principle maps directly; key storage, network trust, parsing, and platform hygiene remain fully in scope.

---

## E.4 Entropy source resolution (Phase 2b)

Layer vocabulary, determinism labels and the detection/tolerance lens: `reference/ENTROPY_TAXONOMY.md`. Software wallets are almost always **O-rooted** — the OS CSPRNG is the terminal hop reachable in source. That is an acceptable answer; record it as `O` with `UNRESOLVED below` and do not claim an `M` layer you never opened. Layer `M` is normally `N/A`.

| Layer | Symbols | Note |
|---|---|---|
| O | `os.urandom`, `secrets`, `getrandom`, `crypto.randomBytes`, `crypto.getRandomValues`, Rust `OsRng`, Go `crypto/rand`, `BCryptGenRandom`, `SecRandomCopyBytes` | the normal root |
| A | `random.*`, `Math.random`, `java.util.Random`, `math/rand`, `StdRng::seed_from_u64`, BIP32/BIP85 derivation, HKDF expanders | derivation here is correct; *generation* here is `FM-A1` |
| T | dice/coin/user-hex import, "advanced entropy" menus | apply taxonomy §7 bit accounting |

Specifics to check:
- **`random` vs `secrets` (Python), `Math.random` vs `getRandomValues` (JS)** in every seed, salt, IV, and token path — `FM-A1` (`ex-py-04`, `ex-js-12`). A wallet that imports both is a lead until you resolve which one the seed path uses.
- **BIP39 entropy length and checksum** — 128 vs 256 bits, and checksum enforcement on restore (`ex-py-17`).
- **Wallet-file salt and IV uniqueness on re-encryption.** Password change that reuses the salt or IV is a `D-PUBLIC`-adjacent defect: repeated IVs under the same key break confidentiality regardless of KDF strength.
- **Library RNG injection points.** `bitcoinjs-lib`, `ethers`, `bdk`, `python-bitcoinlib` and similar accept or default an RNG; find where the wallet supplies one, and whether a test/deterministic RNG can reach production (`FM-A7`).
- **Deterministic "test mode" seeds** left reachable in shipped builds — check for env vars, CLI flags, or debug menus that pin the seed.
- **VM/container cloning (`FM-O4`)** — desktop wallets restored from a VM snapshot or a cloned container image can repeat pool state; note it where the project ships an image or documents VM use.
- Record the **crypto library and pinned version** on the entropy path — the Milk Sad class (a wallet tool seeding Mersenne Twister from 32-bit time) is exactly a vendored-library entropy defect.
