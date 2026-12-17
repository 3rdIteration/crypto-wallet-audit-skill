# Module D — Companion Software & Driver Audit

**Scope:** Host software that talks to hardware wallets: desktop apps (Ledger Live `LedgerHQ/ledger-live`, Trezor Suite `trezor/trezor-suite`, OneKey `OneKeyHQ/app-monorepo`), mobile apps & SDKs (SafePal `SafePalWallet/safepal-app`, CoolWallet `CoolBitX-Technology/coolwallet-sdk`, Tangem `tangem/tangem-sdk-android`, `tangem/tangem-app-android`, Keystone `keystone-sdk-*`, Keycard `keycard-tech/shelljs*`, `keycard-cli`, Foundation Envoy `Foundation-Devices/envoy`, SecuX `SecuX/secux-js`, Ellipal tools), bridge daemons (trezord-class), udev rules, drivers, and auto-updaters (`keycard-tech/kshell-updater`, electron-updater configs).

Load with: `reference/PRINCIPLES.md`, `reference/EXAMPLES_JS_TS.md`, `reference/EXAMPLES_PYTHON.md`, `reference/EXAMPLES_JAVA.md`, `reference/REGEX_SWEEPS.md`.

---

## D.0 Recon cues (Phase 0 additions)

| Find | Tells you |
|---|---|
| `electron` in package.json, `main.js`, `preload*` | Electron app — P-25 first |
| `electron-updater`, `latest.yml`, `app-update.yml` | Update path — signature/transport checks |
| `node-hid`, `usb`, `webusb`, `@ledgerhq/hw-transport*` | Transport layer — host↔device trust |
| `trezord`, `bridge`, `daemon` | Local HTTP/WebSocket bridge — auth & origin checks |
| `android/` + `ios/` dirs | React Native / native shells — apply P-24 sweeps to Android side |
| `*.rules` (udev), `.inf`, drivers | OS-level permissions |
| `postinstall` scripts, huge `node_modules` dep tree | P-15 npm supply chain |
| `.github/workflows/*release*` | Release signing & provenance |

## D.1 Priority file map (Phase 2 order)

1. **Renderer → main → device data path:** where does device-supplied data (addresses, xpubs, tx results) get rendered/used? Where does user-supplied data (recipient address!) flow to the device?
2. **Electron security config:** `webPreferences` of every `BrowserWindow`, all `preload` scripts, every `ipcMain.handle/on`.
3. **Updater:** feed URL (HTTPS?), signature verification, rollback, unsigned-prerelease channels.
4. **Bridge/daemon:** listening interface (127.0.0.1 vs 0.0.0.0), origin/CORS checks, auth tokens, session handling.
5. **Tx construction:** PSBT building, fee/change logic, what the app asks the device to sign vs what it displays in-app (P-18 host side).
6. **Storage:** device metadata, cached xpubs, labels — world-readable? (P-26)
7. **Supply chain:** dependency pinning, lockfile, postinstall, native module provenance.

## D.2 Principle checklist — host-specific notes

| P | Weight | Guidance |
|---|---|---|
| P-25 Electron | HIGH | `nodeIntegration:true`/`contextIsolation:false`/`webSecurity:false` anywhere = lead. Preload must expose minimal whitelisted IPC, never raw `ipcRenderer`. `shell.openExternal(url)` with unvalidated URL ⇒ protocol-handler RCE class (ex-js-25). Deep links (`setAsDefaultProtocolClient`) → validate every param before it reaches a signing flow. |
| P-18 host side | HIGH | The app displays tx info that the device does NOT verify — but users trust the device screen. Trace: can a compromised renderer cause the app to construct a tx differing from what it showed? Does the app validate device-returned signatures/addresses? Change-address verification client-side for multisig? |
| P-26 network | HIGH | Backend nodes/indexers (Esplora/Electrum/custom): TLS validation and pinning; server-supplied fee/address/balance data treated as untrusted; update *notices* from server rendered as HTML (phishing vector — historic Electrum attack). xpub/address leakage to third parties. |
| P-03 fail-safe | MED | RNG/crypto error paths: `catch` blocks around `crypto.getRandomValues`/`randomBytes` that fall back to `Math.random`, or a missing polyfill silently degrading a library's RNG. See §D.4. |
| P-04 key material | HIGH (if the app ever generates keys) | Any seed, session key, salt, IV or token the app generates itself — source, length, and whether the host RNG was actually used (ex-js-12). See §D.4. |
| P-12/13 JS & Python | MED | `eval`/`new Function`, `child_process.exec` with concatenation (ex-js-13), weak RNG for nonces/tokens (`Math.random`), Python bridge tools (`os.system`, `mktemp`) (ex-py-12/13). |
| P-15 npm supply chain | MED | Floating versions, no lockfile in repo, `postinstall` running arbitrary code, native prebuilds fetched at install (ex-js-15). udev `.rules` with `MODE="0666"` — note as Low (any local process can talk to device) unless group-restricted. |
| P-09 host-side mirror | MED | App must not trust device blindly either: response length checks before parsing HID/USB frames; malformed APDU responses handled without crashing into undefined state. |
| P-22 (BLE bridges) | MED | Mobile SDKs doing BLE: app-layer message auth on top of GATT? Downgrade to unencrypted characteristics? |
| P-26 storage | MED | Config/wallet caches in user dirs with weak perms; seed/passphrase ever written to disk, logs, analytics, or crash reporters (grep reporter/Sentry/mixpanel near key material). |
| P-20 updater | HIGH | Signature verification present and enforced (not just `autoUpdater` defaults — verify publisherName/signature config); HTTP feeds; missing downgrade protection. |

## D.3 Host-side truths to apply during deep dives

- **The companion app is inside the threat model even when the device is "the security":** the app chooses what to *ask* the device to sign. Misrepresentation between app display and device display is the central question — always trace both screens.
- **Renderer compromise ≈ user compromise.** Treat every XSS primitive (CSP gap, `dangerouslySetInnerHTML`, unsanitized HTML in labels/memos) as a path to signing-flow manipulation.
- **A local bridge is a network server.** No origin check on `http://127.0.0.1:PORT` = any website in the user's browser can talk to the wallet (DNS-rebind + no-CORS = full access class).
- **Update mechanisms are the vendor's private key, delivered.** Updater compromise = supply-chain RCE on every user.
- **Analytics and crash reporters are exfiltration channels** — check what data can flow into them near signing/key paths.

---

## D.4 Entropy source resolution (Phase 2b)

Layer vocabulary, determinism labels and the detection/tolerance lens: `reference/ENTROPY_TAXONOMY.md`.

Companion apps frequently generate **no seed at all** — the device does. When that is the case, say so explicitly in `entropy.md` ("N/A — this target does not generate seeds; the device does, at `file:line`") rather than inventing a chain. But check for the entropy the app *does* draw: session keys, pairing secrets, salts, IVs, request tokens, and any "generate a wallet in software" path.

| Layer | Symbols | Note |
|---|---|---|
| O | `crypto.randomBytes`, `crypto.getRandomValues`, `crypto.randomFillSync`, Python `os.urandom`/`secrets` | the normal and acceptable root |
| A | `Math.random`, `java.util.Random`, Python `random.*`, seeded JS PRNGs | `FM-A1` — Critical on any key path (`ex-js-12`) |
| T | rarely present; dice/user-hex import flows | apply the taxonomy bit accounting if offered |

Specifics to check:
- **`Math.random` anywhere near key material, nonces, salts or tokens** is the headline defect (`ex-js-12`).
- **React Native:** a missing `react-native-get-random-values` polyfill makes `crypto.getRandomValues` unavailable, and several wallet libraries then fall back to a weak source *silently*. Check the entry point imports the polyfill before any crypto library.
- **Electron main vs renderer.** Key generation in the renderer is exposed to any XSS primitive; confirm which process draws the entropy.
- **Host-supplied `k` to the device is a P-16 boundary issue** — if the app computes a nonce and sends it, the device's own entropy is bypassed entirely. Trace the signing request construction.
- Record the **crypto library and pinned version** on the entropy path (`FM`/P-15 cross-ref) — floating versions on an RNG dependency are a supply-chain lead.
