# BAD/GOOD Examples — JavaScript / TypeScript (companion apps, software wallets)

Use during Phases 2–3: compare target code against these patterns. A BAD-pattern match is a **lead**, not a verdict — confirm the full trace before reporting. Each example names its principle.

---

### ex-js-12 — Weak randomness / code execution (P-12 analog)

**BAD**
```js
const token = Math.random().toString(36);          // not cryptographic
const sessionKey = crypto.pseudoRandomBytes(16);   // deprecated, weak
eval(userSupplied);                                // RCE
const fn = new Function("return " + expr);         // RCE variant
if (providedToken === storedToken) { grant(); }    // timing-unsafe compare
```
**GOOD**
```js
import { randomBytes, createHash, timingSafeEqual } from "crypto";
const token = randomBytes(32).toString("hex");
timingSafeEqual(a, b);   // for secret comparisons — never === on secrets
```

---

### ex-js-13 — Shell execution with concatenated input (P-13 analog)

**BAD**
```js
import { exec } from "child_process";
exec(`hwcli sign "${psbtPath}"`, cb);        // path is user/file-influenced
```
**GOOD**
```js
import { execFile } from "child_process";
execFile("hwcli", ["sign", psbtPath], { shell: false }, cb);
```

---

### ex-js-15 — npm supply chain (P-15)

**BAD**
```json
{ "dependencies": { "ledger-sdk": "^3.0.0", "helper": "latest" },
  "scripts": { "postinstall": "node ./scripts/fetch-native.js" } }
```
Why bad: floating ranges pull whatever upstream publishes next; `postinstall` runs arbitrary code at install; no committed lockfile/integrity means builds aren't reproducible. Also BAD: native prebuilds downloaded at install without hash pinning.

**GOOD**
```json
{ "dependencies": { "ledger-sdk": "3.1.4" } }
```
…with committed `package-lock.json` (integrity hashes), `--ignore-scripts` where possible, and CI verification of native artifacts.

---

### ex-js-25 — Electron security configuration (P-25)

**BAD**
```js
new BrowserWindow({ webPreferences: {
  nodeIntegration: true, contextIsolation: false, webSecurity: false } });
// preload.js:
contextBridge.exposeInMainWorld("api", { ipc: ipcRenderer });   // raw IPC
// main.js:
ipcMain.on("open", (e, url) => shell.openExternal(url));        // any scheme!
app.setAsDefaultProtocolClient("mywallet");                     // deep links
// handler passes parsed params straight into the signing flow
```
Why bad: renderer XSS ⇒ full Node RCE; `openExternal` with unvalidated scheme ⇒ OS protocol-handler exploitation; deep links are remote input into signing.

**GOOD**
```js
new BrowserWindow({ webPreferences: {
  nodeIntegration: false, contextIsolation: true, sandbox: true,
  preload: path.join(__dirname, "preload.js") } });
// preload exposes a minimal whitelist:
contextBridge.exposeInMainWorld("wallet", {
  getAddress: () => ipcRenderer.invoke("wallet:getAddress") });
// main validates every ipc sender (event.senderFrame) and every URL scheme:
if (!["https:"].includes(new URL(url).protocol)) return;
```
Also check: CSP meta/headers present; `autoUpdater` uses signed feed over HTTPS (and not a prerelease/unsigned channel); devtools disabled in production; no `remote` module.

---

### ex-js-26 — Software-wallet storage & network trust (P-26)

**BAD**
```js
localStorage.setItem("wallet", JSON.stringify({ seed, xprv }));   // plaintext
const res = await fetch(server + "/fees");                          // no pinning
setFee(res.json().fastestFee);                                      // server value → signing
ws.on("message", m => showBanner(m.text));                          // server HTML → UI
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";                     // TLS off
```
Why bad: seed readable by any script/extension on the profile; server-chosen fees/addresses/messages reach signing or UI unverified (the classic Electrum-server phishing shape).

**GOOD**
```js
// seed encrypted with AEAD + strong KDF before touching disk (see ex-py-26);
// all server values validated: fee = sum(in)-sum(out) computed locally and
// shown to the user; server notices rendered as plain text, never HTML;
// TLS validation always on; pinning for wallet-backend endpoints.
```

---

### ex-js-18 — PSBT / tx handling on the host (P-18 host side)

**BAD**
```ts
const psbt = Psbt.fromBase64(userInput);            // no size/field limits
psbt.txOutputs.forEach(o => ui.show(o.address, o.value));
await device.sign(psbt);                            // signs what UI never verified
// change output not checked against wallet's own descriptor
```
**GOOD**
```ts
const psbt = Psbt.fromBase64(userInput, { maximumFeeRate });
validatePsbtStructure(psbt);                        // size, fields, versions
for (const out of psbt.txOutputs)
  if (isChangeCandidate(out)) assertBelongsToDescriptor(out, walletDescriptor);
const fee = sumInputs(psbt) - sumOutputs(psbt);     // computed, never taken from input
ui.showVerified({ outputs, fee });                  // user sees computed truth
```
