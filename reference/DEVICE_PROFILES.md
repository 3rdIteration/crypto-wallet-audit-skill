# Device Profiles — Commercial, DIY & Software Wallet Targets

Stack/repo intelligence for known targets. **Convention:** entries marked `VERIFY` were not confirmed from source at authoring time — confirm during Phase 0 recon and let the repository tree win. Repo URLs verified against the GitHub API on 2026-08-02/03 unless marked `VERIFY`.

**Modules:** A = MCU firmware · B = Android/Linux device · C = SE/Java Card · D = companion software · E = software wallet. Most products span 2+ modules; audit each codebase with its matching module.

| # | Device | Open-source audit scope (repos) | Stack (MCU / SE / OS) | Interfaces | Module(s) | Notes |
|---|---|---|---|---|---|---|
| 1 | Ledger Nano S | `LedgerHQ/app-bitcoin`, `LedgerHQ/ledger-secure-sdk` | STM32F042 + ST31 SE (`VERIFY` model), BOLOS (closed) | USB | C + D (Ledger Live) | SE OS closed: scope = bitcoin app + SDK usage |
| 2 | Ledger Nano X | same as Nano S | ST33 SE + BLE radio MCU (`VERIFY`), BOLOS closed | USB, BLE | C + D | Adds BLE attack surface (P-23) |
| 3 | KeepKey | `keepkey/keepkey-firmware` | STM32F205, **no SE** (`VERIFY`), bare-metal C/C++ | USB | A + D | Fork of early Trezor code — check inherited issues |
| 4 | Trezor One | `trezor/trezor-firmware` (`legacy/`) | STM32F205, **no SE**, C | USB | A + D (Trezor Suite) | No SE ⇒ flash-readout resistance relies on RDP (P-21) |
| 5 | Trezor Model T | `trezor/trezor-firmware` (`core/`) | STM32F4 (`VERIFY` exact part), no SE, MicroPython + C | USB | A + D | P-14 MicroPython↔C boundary applies |
| 6 | Coldcard Mk4 | `coldcard/firmware` (incl. `libngu` submodule) | STM32L4 (`VERIFY`), dual SE (ATECC608A + DS28C36 — `VERIFY`), MicroPython + C | USB, microSD, NFC (`VERIFY`) | A + D | P-01/P-02 worked examples derive from this codebase shape |
| 7 | SafePal S1 | `SafePalWallet/safepal-s1` (docs/SDK — `VERIFY` contents), `SafePalWallet/safepal-app` | Closed firmware; SE claimed (`VERIFY`) | USB (`VERIFY`), app | D (+B for app internals) | Firmware closed — companion/app scope only |
| 8 | BitBox02 | `BitBoxSwiss/bitbox02-firmware`, `BitBoxSwiss/bitbox-wallet-app` (companion) | ATSAMD51J20A + ATECC608A (`VERIFY`), Rust + C | USB | A + D | |
| 9 | SecuX W20 | `SecuX/secux-js` (SDK) | Closed firmware (`VERIFY` MCU/SE) | USB, BLE (`VERIFY`) | D | SDK/protocol scope |
| 10 | CoolWallet S | `CoolBitX-Technology/coolwallet-sdk` | Card w/ SE (`VERIFY`), closed firmware | BLE, NFC (`VERIFY`) | D + C (protocol) | App/SDK + protocol scope |
| 11 | Ellipal Titan 1.0 | `ELLIPAL/air-gapped_qrcode_data_format`, `ELLIPAL/quirc`, `ELLIPAL/upgrade-file-verification-tool` | Android-based (AOSP fork — `VERIFY`), closed | QR, microSD | B (scoped) + D | Audit published format/verifier/tools; device OS = scope boundary |
| 12 | Keystone Pro (Bitcoin-only) | `KeystoneHQ/Keystone-cold-app-btc` | Android-based, SE (`VERIFY`) | QR, microSD | B + D | BTC-only firmware variant |
| 13 | Keystone Pro (Multicoin) | `KeystoneHQ/Keystone-cold-app` | Android-based, SE (`VERIFY`) | QR, microSD | B + D | Same platform, multicoin build |
| 14 | Jubiter Blade 2 | none found — vendor defunct (`VERIFY` any archived artifacts) | Closed (`VERIFY`) | USB (`VERIFY`) | D (if artifacts exist) | Likely protocol/docs-only; record scope limits |
| 15 | Ledger Nano S Plus | `LedgerHQ/app-bitcoin`, `LedgerHQ/ledger-secure-sdk` | ST33 single-chip SE (`VERIFY`), BOLOS closed | USB | C + D | As Nano S, no separate MCU |
| 16 | Cypherock X1 | `Cypherock/x1_wallet_firmware`, `Cypherock/cypherock-common` | STM32 (`VERIFY` part) + ATECC608 (`VERIFY`) + 4 Java Card X1 cards | USB | A + C + D | Shamir-split across cards — card applet scope per Module C |
| 17 | Ellipal Titan Mini | as Titan 1.0 | Android-based, closed | QR, microSD | B (scoped) + D | Same platform family |
| 18 | CoolWallet Pro | `CoolBitX-Technology/coolwallet-sdk` | as CoolWallet S (`VERIFY`) | BLE | D + C (protocol) | |
| 19 | Blockstream Jade | `Blockstream/Jade` | ESP32, ESP-IDF C | USB, BLE, QR (camera) | A + D | Fully open — check sdkconfig secure-boot/flash-enc flags (P-21) |
| 20 | OneKey Classic | `OneKeyHQ/firmware` | STM32F4 (`VERIFY`), MicroPython (Trezor fork) | USB | A + D (`OneKeyHQ/app-monorepo`) | Fork divergence vs upstream trezor-firmware is audit surface |
| 21 | OneKey Touch | `OneKeyHQ/firmware` | STM32 + SE (`VERIFY`), MicroPython | USB (`VERIFY` BLE) | A + D | |
| 22 | Keystone 3 Pro | `KeystoneHQ/keystone3-firmware`, `KeystoneHQ/keystone3-bootloader`, `KeystoneHQ/keystone-se-firmware` | STM32 (`VERIFY` part) + multiple SEs (3 claimed — `VERIFY`), Rust + C | QR, microSD, USB | A + C + D | Bootloader separately auditable (P-20) |
| 23 | Tangem Wallet | `tangem/tangem-sdk-android`, `tangem/tangem-app-android` | Samsung SE card (`VERIFY` S3FS512A), card firmware **closed** | NFC | C (protocol/client) + D | Applet closed ⇒ protocol + client validation scope |
| 24 | Ellipal Titan 2.0 | as Titan 1.0 | Android-based, closed | QR, microSD | B (scoped) + D | |
| 25 | Trezor Safe 3 | `trezor/trezor-firmware` | STM32 (`VERIFY` part) + Optiga Trust M | USB | A + D | SE pairing/channel = P-22 focus |
| 26 | Satochip | `Toporin/SatochipApplet`, `Toporin/Satochip-Utils` | Java Card (JCOP — `VERIFY` platform) | NFC, PC/SC | C + D | Full applet source available |
| 27 | Foundation Passport | `Foundation-Devices/passport-firmware` | STM32H7 (`VERIFY` H753) + SE (`VERIFY`), MicroPython | QR, microSD | A + D (`Foundation-Devices/envoy`) | Air-gap parser focus (P-23) |
| 28 | Coldcard Q | `coldcard/firmware` | as Mk4 + dual QR scanners, keypad | USB, microSD, QR, NFC (`VERIFY`) | A + D | Adds camera/QR attack surface vs Mk4 |
| 29 | Trezor Safe 5 | `trezor/trezor-firmware` | STM32U5 (`VERIFY`) + Optiga Trust M | USB | A + D | |
| 30 | Tapsigner | `coinkite/coinkite-tap-proto` (client/protocol) | Java Card (NXP — `VERIFY`), applet **closed** | NFC | C (protocol/client) | Protocol + client scope; applet internals = boundary |
| 31 | SafePal X1 | `SafePalWallet/safepal-x1` (`VERIFY` contents), `SafePalWallet/safepal-app` | Closed firmware (`VERIFY`) | Bluetooth (`VERIFY`) | D | |
| 32 | Ledger Flex | `LedgerHQ/app-bitcoin`, `LedgerHQ/ledger-secure-sdk` | ST33K SE (`VERIFY`), BOLOS closed | USB, BLE (`VERIFY`) | C + D | |
| 33 | Blockstream Jade Plus | `Blockstream/Jade` | ESP32-S3 (`VERIFY`), ESP-IDF C | USB, BLE, QR | A + D | Same repo as Jade — check board-specific sdkconfig |
| 34 | OneKey Pro | `OneKeyHQ/firmware-pro` | STM32 + multiple SEs (`VERIFY` count), MicroPython/Rust mix (`VERIFY`) | USB, BLE (`VERIFY`) | A + D | Separate repo from classic line |
| 35 | Ellipal X Card | `ELLIPAL` org app/SDK repos (`VERIFY`) | NFC card, closed | NFC | C (protocol) + D | |
| 36 | Ngrave Zero | `ngraveio/zero-firmware` (+ `bc-ur`, `ur-registry` libs) | STM32MP1-class Linux SoC + SE (`VERIFY`), languages per repo (`VERIFY`) | QR | B or A (recon decides) + D | Inspect repo: if bare-metal/Rust ⇒ Module A; Linux userspace ⇒ Module B |
| 37 | BitBox02 Nova | no public firmware repo found at authoring (`VERIFY` `BitBoxSwiss` org) | Next-gen MCU (`VERIFY` nRF54L15?) | USB (`VERIFY`) | A (pending repo) | Re-check org repos at audit time |
| 38 | Trezor Safe 7 | `trezor/trezor-firmware` | `VERIFY` MCU + Optiga | USB | A + D | Newest model — profile via repo recon |
| 39 | ERA Wallet | none identified (`VERIFY`) | `VERIFY` | `VERIFY` | TBD | Insufficient public data at authoring — locate vendor repos first |
| 40 | Ledger Nano Gen5 | `LedgerHQ/app-bitcoin`, `LedgerHQ/ledger-secure-sdk` | ST33K SE (`VERIFY`), BOLOS closed | USB, BLE (`VERIFY`) | C + D | |
| 41 | Keycard Shell | `keycard-tech/keycard-shell` (device firmware), `keycard-tech/status-keycard` (card applet), `keycard-tech/shelljs*` (client) | nRF52840 (`VERIFY`) + Keycard Java Card SE | USB, QR (`VERIFY`) | A + C + D | Two codebases (device + applet) — audit both |

## DIY & community projects

Open/community builds, typically assembled from dev boards. Common traits: no factory provisioning (secure boot / flash protection is optional or absent — evil-maid image swap is the default threat), build-your-own supply chain, and shared underlying bitcoin libraries (`embit`, `uBitcoin`, `libwally-core`, Trezor crypto) — vendored copies get integration review + upstream diffing per RUNBOOK Phase 0. Several commercial targets also ship as DIY builds — see main table rows 3, 4 (Trezor One / KeepKey soldering builds), 19, 33 (Jade on M5StickC-Plus / T-Display-S3-Pro), 26 (Satochip J3R180 self-flash), 41 (Keycard J3R180).

| # | Project | Open-source audit scope (repos) | Stack | Interfaces | Module(s) | Notes |
|---|---|---|---|---|---|---|
| D-1 | SeedSigner | `SeedSigner/seedsigner`, lib `diybitcoinhardware/embit` | Embedded Linux on ARM (Raspberry Pi — `VERIFY` models), Python app, no SE | QR (camera), MicroSD image | B (+ P-12/P-13 sweeps) | No firmware protection by design — image integrity = user-verified hash (`VERIFY` default); seed in RAM only (by design); audit OS image: SSH/serial consoles, default creds, USB gadget modes |
| D-2 | SeedSigner (Satochip + ERT) | `3rdIteration/seedsigner` | as D-1 + Satochip SE for seed storage (Java Card, reader-attached — `VERIFY` interface) | QR, smartcard | B + C | Beta fork — diff vs upstream is audit surface; SE integration per P-22 |
| D-3 | Krux | `selfcustody/krux`, lib `diybitcoinhardware/embit` | MicroPython on Kendryte K210 (MaixPy fork; M5StickV, Maix Amigo-class boards), no SE | QR (camera), MicroSD | A (+P-14) | K210 has no conventional TRNG — camera-frame entropy for keygen: apply P-03/P-04 (conditioning + health tests); "flash hash" tamper-evidence (`VERIFY` mechanism) |
| D-4 | Specter DIY | `cryptoadvance/specter-diy`, lib `diybitcoinhardware/embit` | MicroPython on STM32F469-Discovery (F469I-DISCO) board, no SE | QR, MicroSD, USB | A (+P-14) | Secure boot optional (P-20/P-21: default state?); dev board = exposed SWD pins by design |
| D-5 | Specter DIY (Shield) | `cryptoadvance/specter-diy` (shield variant; `VERIFY` shield firmware location) | as D-4 + smartcard SE seed storage (`VERIFY` card) | QR, MicroSD, USB | A + C | SE storage integration per P-22 |
| D-6 | piTrezor | `heneault/yocto-pitrezor` (+ Trezor legacy C sources) | Trezor One C firmware on embedded Linux (Raspberry Pi Zero — `VERIFY`), no SE | USB | A + B | C codebase per Module A; Linux platform per Module B (P-13); keys in process memory under a full OS — emulator-class risk |
| D-7 | KeyFlint | `3rdIteration/KeyFlint` (original `aaronwu2017/KeyFlint` 404 at authoring) | Arduino C++ on ESP32 (Elecrow CrowPanel + serial barcode scanner), lib `micro-bitcoin/uBitcoin` | QR (serial scanner) | A | Alpha; serial scanner = untrusted input stream (P-23-shape); build-from-source distribution (P-15); Arduino framework hygiene |
| D-8 | Kern | `odudex/Kern` | C on ESP32-P4 (ESP-IDF), embit ecosystem (`VERIFY` crypto lib) | QR, MicroSD | A | Alpha; ESP32-P4 sdkconfig secure-boot/flash-enc flags (P-21) |
| D-9 | Status Keycard (standalone) | `keycard-tech/status-keycard` | Java Card applet on J3R180-class cards | Contact reader, NFC | C | Same applet as row 41's card; self-flashed cards ⇒ check GlobalPlatform lock state (P-20/C.2) |

## Software wallets (desktop / mobile / browser extension / CLI)

Host-side wallets where the computer/phone/browser holds the keys. **Module E** for all (combine with **Module D** checklists for Electron/extension targets). Hardware firmware from the same vendor families is already covered: main table rows 3–6 (KeepKey, Trezor, Coldcard), 8 (BitBox02), 19/33 (Jade), 25/29/38 (Safe 3/5/7), 27 (Passport); DIY rows D-1…D-5 (SeedSigner, Krux, Specter DIY).

| # | Wallet | Repo(s) | Language / platform | Module(s) | Notes |
|---|---|---|---|---|---|
| S-1 | Bitcoin Core (wallet + bitcoin-cli) | `bitcoin/bitcoin` | C++, Qt GUI; Win/macOS/Linux; CLI | E | Wallet component in a full node: descriptor wallets, `wallet.dat` (BerkeleyDB/SQLite) + passphrase encryption (P-26/P-04); RPC server auth (cookie/rpcauth, bind addr — P-13); `-signer` external-signer subprocess |
| S-2 | Electrum (desktop / Android / CLI) | `spesmilo/electrum` | Python ≥3.8 | E | The P-26 reference case: Electrum-protocol servers are unauthenticated (history, fees, HTML phishing messages); plugins run with wallet privilege; wallet-file KDF; Android build in-repo (SW-24) |
| S-3 | Sparrow | `sparrowwallet/sparrow` | Java/JavaFX; desktop | E | Coordinator: PSBT + descriptor/miniscript parsing (P-17/P-18); HWI/external-device subprocesses (P-13); keystore file encryption |
| S-4 | Wasabi | `WalletWasabi/WalletWasabi` | C# (.NET); desktop | E | C# — sweeps SW-12/SW-26 cover `*.cs`; review analogs: C#≈Java. Coinjoin coordinator = trusted backend (what does it learn/sign?); Tor integration |
| S-5 | Specter Desktop | `cryptoadvance/specter-desktop` | Python + JS | E + D | Local Flask/pywebview server ⇒ bridge-class origin/auth checks (P-25 analog); HWI subprocess (P-13); multisig coordinator |
| S-6 | Feather Wallet (Monero) | `feather-wallet/feather` | C++/Qt; Linux/Tails/macOS/Win | E | Monero scope note (below); Qt desktop hygiene; Tails deployment = amnesic OS storage expectations |
| S-7 | Monero GUI + monero-wallet-cli | `monero-project/monero-gui`, `monero-project/monero` | C++/Qt/QML | E | Monero scope note; CLI wallet in core repo (RPC/local-IPC auth, config perms — P-13) |
| S-8 | Bisq v1 (+ bisq-cli/daemon) | `bisq-network/bisq` | Java | E | P2P trade protocol: counterparty/arbitrator/mediator messages = untrusted input; wallet storage; Tor |
| S-9 | Bisq 2 | `bisq-network/bisq2` | Java (JDK 21) | E | Rewrite; same P2P trust model; younger codebase ⇒ parser/protocol focus |
| S-10 | MyCrypto | `MyCryptoHQ/MyCrypto` | TypeScript (Electron/React); desktop + web | E + D | EVM scope note; project sunset status `VERIFY`; Electron sweeps (SW-25) |
| S-11 | Frame | `floating/frame` | JS/TS (Electron + extension companion) | E + D | System-wide signer: every app's signing request flows through it — approval UX is the WYSIWYS analog (P-18); extension↔desktop IPC |
| S-12 | Nunchuk Desktop | `nunchuk-io/nunchuk-desktop` | C++/Qt/QML | E | Multisig-focused coordinator; assisted-cosigner service trust |
| S-13 | Nunchuk (Android) | `nunchuk-io/nunchuk-android` | Kotlin | E | SW-24 manifest/native sweeps apply |
| S-14 | Blockstream Green | `Blockstream/green_qt` (desktop), `Blockstream/green_android`, `Blockstream/green_ios`, lib `Blockstream/gdk` | C++/Qt, Kotlin, Swift | E | 2-of-2 / 2-of-3 service-cosigned multisig: server is a cosigner — audit what the client enforces vs trusts; GDK integration boundary |
| S-15 | Cake Wallet | `cake-tech/cake_wallet` | Dart/Flutter (+ C/C++ Monero backends) | E | Dart: no dedicated sweeps — apply JS-analog review; native Monero backend boundary (P-08/P-11 shape) |
| S-16 | BlueWallet | `BlueWallet/BlueWallet` | TypeScript (React Native); iOS/Android | E | RN: JS logic + native dirs (SW-24 on `android/`); Lightning/lndhub legacy surfaces `VERIFY` |
| S-17 | Zeus (Lightning) | `ZeusLN/zeus` | TS/JS (React Native) | E | Node-management wallet: LND/CLN connection credentials (macaroons, certs) are high-value stored secrets; channel-protocol internals = scope boundary |
| S-18 | Samourai Wallet | `Samourai-Wallet/samourai-wallet-android` | Java; Android | E | Project disrupted (2024 legal action; repo may be unmaintained — `VERIFY` status); Whirlpool/Dojo backend trust |
| S-19 | Rabby | `RabbyHub/Rabby` (extension), `RabbyHub/rabby-mobile` | TypeScript; Chromium-extension + mobile | E + D | EVM; extension surface: content-script provider injection, approval flows, `chrome.storage` |
| S-20 | MetaMask | `MetaMask/metamask-extension` | JS/TS; extension + mobile | E + D | Source-available custom license (not OSI — review/audit use, respect license); largest extension attack surface in class; Snaps plugin system |

**Section notes:**

- **Browser extensions add a unique surface:** content scripts share the DOM with hostile dapps, injected providers (`window.ethereum`), background service workers, unencrypted `chrome.storage`, and dapp-initiated approval flows. The approval screen is the trusted-display analog — what exactly is rendered for `eth_sign`/EIP-712/permits/approvals?
- **EVM wallets (Rabby, MetaMask, Frame, MyCrypto):** same secp256k1 primitives (P-16 applies), but blind-signing risk concentrates in typed-data/permit/approval signatures — trace what is displayed vs what is signed (P-18).
- **Non-Bitcoin protocols (Monero, Lightning, Bisq):** protocol-specific crypto (ring signatures, channel state, trade protocols) is a scope boundary unless a principle maps directly; key storage, network trust, parsing, and platform hygiene remain fully in scope.
- **CLI modes** share their parent wallet's repo/row: audit RPC/local-IPC auth, config file permissions, and argument/env handling (P-13).
- **React Native / Flutter:** JS/Dart logic above native modules — apply SW-24 sweeps to `android/` and review the JS↔native bridge for secret exposure.

## Usage notes

- **Closed components are scope boundaries, not dead ends:** record them in `stack-profile.md`, audit the open surfaces (apps, SDKs, protocol docs, update tooling), and mark closed-internals questions `UNVERIFIED` with what would be needed (firmware image, vendor docs).
- **Companion apps are in scope** for every product: map each device to its companion software and apply Module D.
- **Profiles go stale:** repos move, firmware opens/closes. The tree you checked out is ground truth — note corrections in the stack profile.
- **Adding a new device:** copy the row format; fill only what you verified from repos/docs; mark the rest `VERIFY`.
- **DIY builds change the default threat posture:** no factory provisioning means secure boot, flash encryption, and readout protection are usually optional or absent. Audit what integrity mechanisms exist and whether they're default-on; document gaps as platform context — a disabled-by-default protection is a note, a broken mechanism is a finding.
- **Shared DIY libraries:** `diybitcoinhardware/embit` (Python), `micro-bitcoin/uBitcoin` (Arduino), `ElementsProject/libwally-core` (C) — integration review + upstream diff of any vendored copy.
