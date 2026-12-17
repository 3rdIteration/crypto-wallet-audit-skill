# Module C — Secure Element / Java Card Applet Audit

**Scope:** Code that runs *inside* a secure element, in two flavors:

1. **Java Card applets** (Java Card subset of Java): Satochip (`Toporin/SatochipApplet`), Satodime/Seedkeeper applets (`Toporin/*-Applet`), Status Keycard (`keycard-tech/status-keycard`), Tapsigner-class Coinkite cards (protocol docs + `coinkite/coinkite-tap-proto` client; applet closed), Cypherock X1 cards, Tangem-class cards (closed — protocol/app scope only).
2. **Ledger C apps on BOLOS**: `LedgerHQ/app-bitcoin` (+ sibling app-* repos) built against `LedgerHQ/ledger-secure-sdk`. Not Java Card, but same "on-SE, APDU-driven, OS-is-closed" audit shape.

Load with: `reference/PRINCIPLES.md`, `reference/EXAMPLES_JAVA.md` (Java Card section), `reference/EXAMPLES_C.md` (Ledger apps), `reference/REGEX_SWEEPS.md`.

---

## C.0 Recon cues (Phase 0 additions)

| Find | Tells you |
|---|---|
| `javacard.framework`, `Applet`, `APDU` imports | Java Card applet — P-C checklist below |
| `*.cap` build, `ant-javacard`, `build.xml` | Java Card build; check converter/SDK versions (P-15) |
| `os_.h`, `cx_.h`, `io_.h` includes, `Makefile` with `BOLOS_SDK` | Ledger BOLOS app |
| `APDU_*.md`, `doc/*protocol*` | Wire protocol spec — the trust boundary definition |
| `OwnerPIN`, `PIN` classes | PIN handling on-card (P-19) |
| `JCSystem.makeTransient*`, `JCSystem.beginTransaction` | Memory & tearing discipline (C.2) |
| Client/SDK repos only (Tapsigner, Tangem) | Applet closed ⇒ audit protocol + client side; applet internals = scope boundary |

## C.1 Priority file map (Phase 2 order)

1. **APDU dispatcher** (`process(APDU)` / Ledger `io_exchange` handlers + command table): CLA/INS filtering, P1/P2 validation, Lc/Le handling.
2. **Key generation & import:** on-card `KeyPair` generation, entropy source (`RandomData.ALG_SECURE_RANDOM`), key import/export APDUs (should usually not exist for private keys!).
3. **Signing APDUs:** what's signed (hash supplied by host? full tx parsed on-card?), nonce handling (on-card ECDSA is fine; host-supplied `k` is a Critical red flag), user-presence binding.
4. **PIN/auth:** `OwnerPIN` usage vs hand-rolled PIN, try-limit, unblock/PUK logic, session auth state (cleared on reset/deselect?).
5. **State & storage:** persistent vs transient arrays, transaction atomicity on counter/state updates (tearing), object sharing across the firewall.
6. **Secure channel:** SCP03/GlobalPlatform, encrypted APDUs for sensitive commands, attestation.

## C.2 Principle checklist — on-SE-specific notes

| P | Weight | Guidance |
|---|---|---|
| P-16 crypto | CRITICAL | On-card ECDSA with on-card nonce = expected good. Flags: host-supplied nonces (Critical), `ALG_ECDSA_SHA_256` misuse vs `signPrecomputedHash` semantics, missing low-S check on imported sigs, key import APDUs allowing private-key extraction, `KeyAgreement`/ECDH outputs used as encryption keys without KDF. |
| P-19 PIN | HIGH | `OwnerPIN` gives try-limit + tearing-safe storage for free. Hand-rolled PIN storage/comparison in persistent arrays = audit deeply (atomicity, try counter, CT compare — see ex-java-19). Check `resetAndUnblock` / PUK logic and whether auth state is transient (cleared on card reset/deselect). |
| P-08 memory | HIGH | **APDU buffer is global and shared** — secrets must never rest there longer than needed; clear transient arrays after use (`Util.arrayFillNonAtomic` + `JCSystem.CLEAR_ON_RESET/DESELECT` semantics — know which is which). Uninitialized transient arrays read back before write (ex-java-08). |
| P-07 zeroization | HIGH | `PrivateKey.clearKey()` on delete paths; transient secret arrays zeroed before release. Java Card GC rarely runs — persistent garbage stays. |
| P-10 fault/tearing | HIGH | Multi-write state updates without `JCSystem.beginTransaction` ⇒ power-pull mid-write = corrupted auth state (ex-java-08b). Boolean auth flags vs multi-byte state. |
| P-06 constant-time | MED | `Util.arrayCompare` short-circuits on most cards — never use it on secrets; use `OwnerPIN.check` or XOR-accumulate loops (ex-java-06). |
| P-03 fail-safe | MED | Every `ISOException` path: does any exception leave auth state half-set? `finally`-cleanup discipline. **Entropy-specific:** a `CryptoException.NO_SUCH_ALGORITHM` catch around `RandomData.getInstance` that falls back to a weaker algorithm is `FM-O9` — see §C.4. |
| P-04 key generation | HIGH | On-card `KeyPair.genKeyPair()` entropy source, and any host-supplied key/seed import path. Truncated or host-injected key material defeats the SE's whole purpose. See §C.4. |
| P-05 entropy mixing | MED | Any app-side mixing of card RNG output with host-supplied bytes, counters, or card serial (ex-c-05 for the shape). Host-influenced inputs to a mix are `INFLUENCE`-class — see the taxonomy §5. |
| P-22 channel | HIGH | Sensitive APDUs (seed export backup, PIN set) without secure channel = plaintext over NFC/PCSC. Attestation APDUs: can a genuine-looking card prove genuine key generation? |
| P-20 update | MED | Applet loading/update via GlobalPlatform: are SSD/ISD keys per-vendor-locked? (Often undeterminable from applet source — UNVERIFIED with note.) |
| P-15 toolchain | MED | Java Card SDK/converter versions; Ledger: SDK version pinning in Makefile, `appflags` review (e.g., `--appFlags` private/debug flags). |
| Ledger-specific | — | `cx_*` syscall parameter validation; `os_perso_*` personalization API misuse; app flags allowing derivation of paths belonging to other apps (`CURVE`/`PATH` restrictions in Makefile); `HAVE_` build flags that disable UI confirmation (P-18!). |
| P-18 display | CRITICAL (Ledger) | Ledger apps render tx on the trusted screen — trace from parsed tx to `ux_` display steps: every signed field shown? Blind-signing paths gated behind settings with warnings? |

## C.3 On-SE truths to apply during deep dives

- **The host is fully adversarial** — including legitimate-looking wallets. The APDU layer is the only validation point.
- **Card power can be cut at any instruction.** Any multi-step persistent update without a transaction is a tearing lead.
- **Transient memory is not free secrecy:** `CLEAR_ON_DESELECT` arrays survive APDU-to-APDU within a selection; `CLEAR_ON_RESET` survive deselect. Know which holds your secret and for how long.
- **If the applet is closed-source** (Tapsigner, Tangem): the audit deliverable is the *protocol* — trust assumptions, command surface, client-side validation gaps (does the client verify card attestations? does it validate everything the card returns?) — plus client code findings. Record applet internals as a scope boundary.
- **Firewall != boundary you can see:** object sharing via shareable interfaces between applets is configuration, often outside the repo — mark UNVERIFIED unless evidenced.

---

## C.4 Entropy source resolution (Phase 2b)

Layer vocabulary, determinism labels and the detection/tolerance lens: `reference/ENTROPY_TAXONOMY.md`.

**The algorithm constant decides the layer** — this is the single most important classification rule on this platform:

| Constant | Layer | Verdict |
|---|---|---|
| `RandomData.ALG_TRNG` (JC 3.0.5+) | **M** | physical source on the card |
| `RandomData.ALG_SECURE_RANDOM` | **O** | the card OS DRBG — *not* hardware, despite the name. Acceptable for key material |
| `RandomData.ALG_PRESEEDED_DRBG` | **O** | card OS DRBG, preseeded |
| `RandomData.ALG_PSEUDO_RANDOM` | **A** | **forbidden for key material** — `FM-O9`, Critical on any key/nonce path |

Specifics to check:
- **Catch-and-substitute (`FM-O9`).** `RandomData.getInstance(ALG_SECURE_RANDOM)` wrapped in a `try` that catches `CryptoException.NO_SUCH_ALGORITHM` and falls back to `ALG_PSEUDO_RANDOM` silently downgrades the layer at runtime, on cards where the strong algorithm is unavailable. Quote the catch block.
- **`setSeed` on card RNG** — provider-dependent semantics, same trap as Android.
- **On-card key generation is a scope boundary, not a pass.** `KeyPair.genKeyPair()` draws from closed silicon you cannot read. State it as `M`/`O` `UNRESOLVED below — closed SE`, and say so in the report rather than asserting the chain is strong. Certification evidence (Common Criteria / AIS 31 class) is the only external assurance available; cite it if the project publishes it.
- **Host-supplied `k` or imported private keys are Critical** (`ex-java-16`) — the entropy chain then runs through the *host*, which is layer O or A of a completely different, adversarial machine. Trace whether any APDU accepts nonce or key material.
- **Client/SDK-only repos:** the applet is closed, so the deliverable is the *protocol* — does the client verify card attestation, and can it detect a card that generated keys badly? Usually not, which is `FM-X1`-adjacent and worth stating.
