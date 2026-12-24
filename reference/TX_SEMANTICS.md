# Transaction Semantics: Binding & Coverage (TX-01 … TX-36)

How to use: this file supplies the **vocabulary and procedure** for the transaction-semantics pass (`audit-notes/tx-semantics.md`) and for the report's `## Transaction semantics` section. It covers the class of defect where **every cryptographic check passes and the user still loses funds** — valid signature, sound derivation, genuinely-owned address, and the *meaning* of the transaction still differs from what was verified and displayed.

**This file introduces NO new principle and NO new sweep family.** Every finding maps to existing **P-16, P-17, P-18, P-23** and is hunted with **SW-16, SW-17, SW-18, SW-23**. Do not invent a `P-27`.

**Scope boundary:** *what is signed, and what is shown*. Key storage, PIN policy, entropy quality, side channels and supply chain are owned by other principles and other passes — a defect whose root cause is "the crypto was wrong" does not belong here.

> **This file is parsed by a machine validator.** §9 (catalogue) and §11 (output skeleton) are the schema. Every table must be valid GFM — a header row **and** a `|---|` delimiter row — or the validator cannot read the agent's output at all.

---

## §1 Why binding and coverage

Two real misses motivated this file. Both were reported by the tool as positive **`CLEAN`** verdicts, which is worse than silence: a false negative that asserts safety launders the gap into confidence.

**Miss 1 — the check constrained nothing.** A signer confirmed a change output by deriving a key at the derivation path *the PSBT supplied*, then checking the address matched. It always matches. The only policy test was that the second-to-last path element equalled `1`, so `m/84h/1h/7777h/1/0` displayed as "Your Change — verified" while the user's wallet scans only account `0h`. The check proved *derivable from the seed*; the user needed *within my wallet's scan policy*.

**Miss 2 — the check did not reach.** A parser classified outputs `if OP_RETURN: capture_data(); elif is_change: change += value; else: spend += value`. A value-bearing OP_RETURN output was consumed by the first branch and its value entered neither total. The check proved *the field was displayed*; the user needed *the value was counted*.

Neither is a cryptographic failure. Both are the same underlying error made twice: **the mechanism exists, and nobody asked what it constrains or what it misses.** So every assertion the device makes is examined along two axes:

> **Binding — what does this check constrain?** If the *reference* the check compares against is attacker-supplied, the check is tautological and constrains nothing.
>
> **Coverage — what does this check not reach?** If the decision procedure does not partition the whole set of items of its kind, items leave through the gap.

Every point where the device asserts something — `verified`, `is_mine`, `change`, `total`, `fee`, and **the audit's own `CLEAN`** — is recorded as a **decision** with five fields: `subject` (the value judged), `reference` (what it is judged against), `reference_provenance`, `promotion`, and `domain`.

---

## §2 Provenance labels

Five labels, each with an identity test. Applied to the **reference** of a decision, not to the subject.

| Label | Meaning | Identity test |
|---|---|---|
| `V-DEVICE` | Held in device-controlled state *before this signing request arrived* — registered descriptor or wallet policy, persisted xpub set, own master fingerprint, the seed, persisted settings | **It would still exist if the request were deleted.** |
| `V-DERIVED` | Computed on-device this session from `V-DEVICE` inputs by device code — a re-derived address, a recomputed taproot output key, a locally summed fee | **Recomputable from `V-DEVICE` plus public constants alone.** |
| `V-USER` | Entered or affirmatively confirmed by a human on the trusted display this session | **A human action gated it.** |
| `V-PSBT` | Read out of the signing request — `bip32_derivation` paths and fingerprints, `witness_utxo.value`, `sighash_type`, `PSBT_GLOBAL_TX_MODIFIABLE`, unknown/proprietary fields | It arrived with the transaction. |
| `V-HOST` | Anything else over the transport — companion-app display copy, fee estimates, network hints, QR metadata | It arrived from outside the device. |

`V-PSBT` is logically a subset of `V-HOST`. They are kept distinct because **PSBT fields are the ones that *look* trustworthy** — they arrive labelled as part of the transaction, which is exactly why they get trusted by accident.

### Where the reference comes from, per library

Without this table the pass is Python-only in practice. Resolve the *origin* of each symbol, not its name.

| Library | Typically `V-PSBT` | Typically `V-DEVICE` / `V-DERIVED` |
|---|---|---|
| `embit` (SeedSigner, Specter) | `psbt.inputs[i].bip32_derivations`, `out.bip32_derivations`, `inp.witness_utxo.value`, `psbt.xpubs` | `seed.get_xpub()`, `bip32.HDKey.derive()` from device seed, a persisted descriptor string |
| `python-bitcoinlib` / `buidl` | `PSBTIn.named_pubs`, `PSBTOut.named_pubs`, `tx_in.value()` when fed from PSBT | `HDPrivateKey.traverse()`, device-held `RootXOnlyPubKey` |
| `bitcoinjs-lib` | `psbt.data.inputs[i].bip32Derivation`, `witnessUtxo.value`, `psbt.data.globalMap.unsignedTx` | `bip32.fromSeed()` results, a registered `Payment` / descriptor |
| `rust-bitcoin` / `bdk` | `psbt::Input::bip32_derivation`, `witness_utxo`, `psbt::Output::tap_internal_key` | `Xpriv::derive_priv`, a persisted `Descriptor<DescriptorPublicKey>`, `Wallet::is_mine` |
| `libwally-core` | `wally_psbt_get_input_*`, `*_get_output_*` | `bip32_key_from_seed`, `bip32_key_from_parent_path` |
| `BitcoinJ` | `PSBT` input/output derivation maps | `DeterministicKeyChain` from device seed |
| `NBitcoin` | `PSBTInput.HDKeyPaths`, `PSBTOutput.HDKeyPaths` | `ExtKey.Derive` from device seed, registered `OutputDescriptor` |
| `trezor-firmware` | `TxInput.address_n` as received over the wire | `keychain.derive()` gated by `PathSchema`, registered multisig |

**Note the recurring shape:** almost every library exposes the coordinator's claimed derivation and the device's own derivation through *similarly named* APIs. `bdk`'s `Wallet::is_mine` is `V-DERIVED` because the descriptor is device-held; `psbt::Output::bip32_derivation` is `V-PSBT` even though it describes the same concept.

---

## §3 Classification rules

Apply these mechanically.

1. **Label the value, not the variable.** A local named `verified_path` holding a PSBT-sourced string is `V-PSBT`. Trace the assignment chain to its origin.
2. **Naming is not provenance.** `verified_*`, `is_mine`, `trusted_input`, `our_key`, `calc_address` are names. Only the assignment decides. This is the single most common misreading.
2b. **Trace to every consumer before concluding a constraint is absent.** A value that enters from the request is usually read in several places — a parser classification, a UI label, a re-derivation, a display. The constraint you are looking for may sit in any of them, or in a policy object, a descriptor, or a path schema inside the crypto library. **Resolve it the way the entropy chain is resolved: one `file:line` per hop, every consumer opened.** A verdict of "no constraint exists" is only credible once you can list the consumers you followed. Equally, finding *a* check at the first site you open does not end the enquiry — ask what that check constrains (rule 4).
3. **Deepest-resolved-origin rule.** The provenance is that of the deepest assignment you actually opened and read. If you stopped at a function boundary, the value is `UNRESOLVED`, never assumed `V-DEVICE`.
4. **A check is only as strong as its reference.** If the reference is `V-PSBT`/`V-HOST`, the comparison proves only that two attacker-supplied things agree. Record the decision as tautological regardless of how the comparison is written.
5. **A `V-DEVICE` reference binds only if the attacker cannot PREDICT it.** Provenance says where a value came from; it does not say whether the value is secret. The coordinator in a hardware-signer split legitimately holds the account xpub, and therefore also holds everything derivable from it: every non-hardened descendant key, every address at those paths, and the **master fingerprint**. A device that tests `psbt_fingerprint == my_own_fingerprint` is comparing a `V-PSBT` value against a `V-DEVICE` one and still constrains nothing — the attacker simply writes the right answer, which it read off the xpub you gave it.

   Before crediting any comparison as a promotion, ask **what the attacker can compute**:

   | Attacker holds | Can compute | Cannot compute |
   |---|---|---|
   | account xpub (baseline for any coordinator) | master fingerprint; every non-hardened descendant pubkey and address; any path *structure* it likes | anything requiring a hardened step below the account, i.e. the xprv |
   | a registered descriptor | the same for every cosigner xpub in it | a cosigner's private key |

   So `derivation-recompute` is a real promotion only where the recomputation depends on something the attacker cannot reproduce, and `user-confirmation` is real only where the human is shown something the attacker cannot make look right. Identifier matches — fingerprints, labels, account numbers — are **selectors, not proofs**. Say so explicitly rather than recording them as promotions.
5. **Promotion binds a request value to device state.** A `V-PSBT`/`V-HOST` reference is acceptable **only** if promoted, and the promotion must be cited with `file:line`. Closed vocabulary:

| Promotion | Meaning |
|---|---|
| `hash-binding` | The value is committed to by a hash the device recomputes — e.g. the txid recomputed from `non_witness_utxo` and matched against the input outpoint. This is how TX-03 is *correctly* solved |
| `derivation-recompute` | The path is re-derived from the device's own seed/xpub and **the device's result is used**, not the request's |
| `registered-policy-match` | Matched against a descriptor or wallet policy registered out-of-band — which is why TX-05 requires the device's own key to be in it |
| `chain-validation` | Validated against the node's own UTXO set (module E targets) |
| `user-confirmation` | Affirmatively confirmed by a human on the trusted display |
| `none` | Not promoted |

6. **Vendored code that ships is in scope**, per RUNBOOK Phase 1.
7. **Not every defect is a provenance defect.** TX-11 (bech32 vs bech32m selection) is spec conformance and part of TX-07 is arithmetic. Those entries are marked `model: catalogue-only` in §10 — do not invent a provenance label for them.

---

## §4 Decision lifecycle

A check performed at one stage and not re-checked at a later one is a time-of-check/time-of-use gap.

| Stage | What happens | Typical gap |
|---|---|---|
| `PARSE` | Request decoded into structures | Fields validated here, mutated later |
| `CLASSIFY` | Outputs labelled change / spend / data | **Classification before verification completes (TX-04)** |
| `DISPLAY` | Values rendered on the trusted display | Displayed value read from a different source than the signed one |
| `CONFIRM` | Human approves | Approval covers less than the user believes (TX-08) |
| `SIGN` | Digest computed and signed | Digest commits to different bytes than were displayed |
| `BROADCAST` | Transaction leaves the device | Still-modifiable fields change after display (TX-12) |

Record the stage of each decision. **A check at `PARSE` that is not re-established at `SIGN` does not protect the signature.**

---

## §5 Adversary access

Who can set the value, recorded per decision.

| Label | Meaning |
|---|---|
| `HOST-SETS` | The connected host / coordinator chooses it |
| `COSIGNER-SETS` | A cosigner in a multisig quorum chooses it |
| `USER-SETS` | The human chooses it on the device |
| `NONE` | No reachable interface sets it |

**The inverse note — this prevents a large false-positive class.** A host-supplied value that is *displayed but authorizes nothing* is not a finding. The defect requires the value to reach a **decision**: a classification, a gate, or a total. A coordinator that constructs a transaction and shows it to the user is doing its job; the question is always whether the *signer* re-establishes the claim on its own terms. See §12 on `device_role`.

---

## §6 Domain and coverage

A decision's `domain` is the set of items it is applied over. It is `total` when every item of its kind is covered, `partial` otherwise.

**Partition rule.** Where a branch chain classifies items, the branches must **partition** the set: every item lands in exactly one branch, and every branch does the accounting its siblings do. Any branch that removes an item from the accounting domain must be enumerated with `file:line` **and its economic effect stated**.

Worked on the miss-2 shape verbatim:

```python
if   out.script_pubkey.data[0] == OP_RETURN:  op_return_data = ...   # exits the domain
elif is_change:                               change_amount += out.value
else:                                         spend_amount  += out.value
```

The first branch consumes an output and never touches `.value`. The set `{outputs}` is partitioned three ways but only two ways *accounted*. The economic effect is that `sum(inputs) − sum(displayed outputs) − fee ≠ 0` and the user sees a smaller spend than the transaction makes.

**The independent invariant.** For any accounting decision, the strongest positive evidence is that the code asserts `sum(inputs) == sum(all outputs) + fee` over the *complete* output set. An implementation that computes this invariant cannot silently drop an output class.

Coverage defects in this catalogue: TX-02, TX-07, TX-10, TX-17.

---

## §7 Display completeness

"Shown to the user" is only a control if all of the following hold. TX-10, TX-11 and TX-15 live here.

- **Complete.** The entire value is rendered — a full address, not a prefix/suffix with an ellipsis. Chunked grouping is fine; truncation is not, unless a working full-view drill-down exists.
- **Unambiguous.** One consistent unit, stated. Fee shown as an absolute amount *and* a rate; mixing BTC and sats across screens is a defect.
- **From the signed bytes.** Rendered from the transaction being signed, never from a host-supplied display copy.
- **On the trusted display.** A value confirmed only in the companion app is `V-HOST` and authorizes nothing.
- **Not hideable.** A long field must not be able to conceal its tail behind scroll or whitespace.

---

## §8 Checks that look sufficient but are not

**This is the false-CLEAN detector.** Each row is a check that reads as verification while constraining less than it appears to. Before writing `CLEAN` for an entry that has a row here, your positive evidence must **exclude the residual gap, and you must say how** — that is the `residual_gap_excluded:` key in §11, and the validator enforces it.

| The check | What it appears to prove | What it actually proves | Residual gap | Entry |
|---|---|---|---|---|
| Derive an address from the PSBT-supplied path, compare to the output | the change belongs to us | the host's path and the host's output agree | nothing binds the path to device state | TX-01 |
| Test that path element `[-2] == 1` | this is a change address | that the second-to-last element is 1 — nothing about depth, account, or branch | fails in BOTH directions: `m/44'/0'/0'/127/1/0` (six levels) passes it and is labelled change; `m/44'/0'/0'/127/0` fails it and is labelled self-transfer — and a device that verifies both identically reassures the user either way | TX-01, TX-06, TX-17 |
| Slicing the last two elements as "change path" and treating the rest as the "wallet path" | the account is the wallet's own | nothing — an extra spliced level silently becomes part of the "wallet path" and is derived along with it | the deeper the path, the more of it the attacker controls unchallenged | TX-01, TX-06 |
| `if OP_RETURN:` / `if witness_utxo:` used to classify or branch | the field was handled | the field was *detected* | presence is not value-validation; classification is not accounting | TX-02, TX-03 |
| Match the device's own key inside a multisig redeem script at spend time | the wallet is ours | spending is safe (the redeem script is in the sighash) | **receiving is not protected** — receive/change addresses need registered-descriptor binding | TX-05 |
| Verify multisig change has the same quorum as the multisig inputs | change is ours | the quorum matches | inputs were never checked to be *homogeneous* — one injected foreign input defeats it | TX-04 |
| Trust `bip32_derivation` / `global_xpub` to mark an output owned | the output is ours | the coordinator says it is ours | any Updater can write those maps (BIP-174) | TX-16 |
| Show an abbreviated address | the user verified the destination | the user saw a prefix and a suffix | address grinding defeats prefix/suffix comparison | TX-10 |
| Sign whatever `sighash_type` the request sets, returning a valid signature | the signature is correct | the signature is valid for what the flag commits to | the flag may commit to far less than the user assumes | TX-08 |
| Recompute a taproot output key from the PSBT-supplied internal key | the output commits to our key | the supplied key and the supplied output agree | circular — the attacker supplied both key and "proof" | TX-09 |
| Rebuild a taproot output key from OUR derived internal key and the supplied script tree | the output is our change | our key can spend it | so can every leaf: an attacker puts our genuine internal key over a leaf that pays them. Only the wallet's own tree (descriptor, or equal to the tree on every input of ours) excludes that | TX-09 |
| Re-derive every key the request claims | the request is for this device's network | the claims are true | true claims can be for the other network; nothing in a transaction names it, so the coin type in the verified input paths must be compared with the device's setting | TX-14 |
| Require a hash-checked previous transaction (or taproot) before letting an input show where the wallet keeps its coins | the wallet put a coin there | a coin exists and pays our key | whoever holds the xpub can send dust to any unhardened path below it, and to any index, then spend it next to our coins | TX-33 |
| Derive an address at a high or non-standard index and call it owned | the funds are ours | the funds are derivable | derivable ≠ recoverable; the scanner defines reachability | TX-06, TX-17 |
| Sanity-check the fee magnitude | the fee is reasonable | the fee matches an expectation | an added input can be compensated by adjusting change | TX-04, TX-15 |
| Show a locktime value or an opaque script-hash output as "verified" | the user knows when funds unlock | the number/address was displayed — not whether consensus enforces it, nor that height-vs-time encoding matches intent; CLTV/CSV hides inside a P2WSH/P2SH address until decoded | display ≠ enforcement; absolute and relative encodings are asymmetric | TX-19, TX-20 |
| Compare a multisig change candidate's policy shape (type + m-of-n) against cosigners resolved from coordinator-supplied global xpubs | the change is ours | the quorum and type match — nothing verifies any of *our* keys is in the committed script | a repointed M-of-N of matching shape passes; only hashing the supplied witness/redeem script against the scriptPubKey AND testing our own derived keys against the committed script closes the gap | TX-21 |
| Trust `bip32_derivation` entries as proof an output pays us (single-sig) | the output is ours | the coordinator claims it is ours — the claim was never checked against what the output commits to | a repointed scriptPubKey passes every annotation-based check; rebuilding the script from our own derived key at the claimed path is the only binding test | TX-21, TX-16 |
| Record the first (or any) derivation entry found for an output and stop scanning | the annotations describe the output | one entry was present | surplus entries, decoy entries naming keys we own but absent from the committed script, and mixed ecdsa/taproot maps are never reconciled against what the script can use | TX-22 |
| Test `fingerprint == mine` to mark an output or input owned | the key is ours | the coordinator wrote a fingerprint that matches — it holds our xpub and writes the right answer | the claimed key material was never re-derived from our seed and compared; a foreign key planted under our fingerprint passes every annotation check | TX-23 |
| A UTXO field is present, so the input amount is known | the spent value is established | the field *parsed* — it was not cross-checked against its sibling form nor hash-bound to the previous txid | dual `witness_utxo`/`non_witness_utxo` may disagree, a legacy prev tx may not hash to its outpoint, or a v2 input may lack the outpoint entirely; presence is not agreement or completeness | TX-25, TX-26 |
| Refuse when a partial signature for "our" key is already present, with "our keys" taken from the input's derivation entries | no signature of ours was planted in the request | inputs that *declare* our fingerprint carry none | an input that pays our key but **omits** (or mislabels) its derivation entry is never examined; a check keyed on annotations is bypassed by leaving them out. Decide "ours" from the proven script and our own derived keys | TX-16, TX-23 |
| The PSBT parsed, so it is a valid container | the structure is well-formed | bytes were *read* — version, field size and amount sign were not validated | an unsupported global version, an uncapped oversized field, a negative amount, or a truncated buffer is interpreted instead of refused; every downstream check then runs on undefined meaning | TX-27 |

---

## §9 Catalogue

Reference these IDs from `tx-semantics.md`, findings and the report. Paste the definition verbatim when you assign one.

**P-18 — transaction & display integrity**
- `TX-01` change verification derives at a request-supplied path, so the comparison proves derivability rather than scan-policy membership
- `TX-02` an output class exits the accounting domain, so its value enters neither spend nor change totals
- `TX-03` segwit input amounts trusted from the request without hash-binding to the full previous transaction
- `TX-04` an output is classified as change before the input set is confirmed homogeneous
- `TX-05` multisig receive/change verified against a descriptor never bound to the device's own key
- `TX-09` taproot change accepted without recomputing the output key from a device-derived internal key and a fully enumerated script tree
- `TX-10` address display truncated or otherwise unable to distinguish a ground-collided address
- `TX-11` address encoding variant does not match the witness version it encodes
- `TX-12` request modifiability flags not re-locked after signing, so the broadcast transaction can differ from the displayed one
- `TX-13` multisig threshold, cosigner set, ordering or duplicates not verified against registered state
- `TX-15` fee displayed from a request-supplied figure or in inconsistent units rather than computed on-device
- `TX-19` transaction-level time-deferral not surfaced — an absolute nLockTime or relative BIP-68 nSequence deferral is hidden from the review screens, asserted without checking the nSequence gate that decides whether consensus enforces it at all, or only one locktime encoding is checked so the other is a free bypass
- `TX-20` script-level timelock not surfaced — an output locked by BIP-65 CLTV (absolute) or BIP-112 CSV (relative) shows only as an opaque P2WSH/P2SH address, hiding that consensus rejects any spend until the height/time condition is met
- `TX-21` change/self-transfer ownership not proven against the committed script — a derivation annotation (fingerprint/path) or supplied witness/redeem script claims an output is ours while the output's scriptPubKey commits to something else, or vice versa; the claim/commitment contradiction is never detected because ownership was decided from the annotation alone
- `TX-23` a derivation annotation names our master fingerprint or path but the claimed key material does not match what we would re-derive at that path, so an internally-plausible yet false ownership claim passes any check that compares only the fingerprint
- `TX-25` an input carries no usable UTXO description — neither witness_utxo nor non_witness_utxo in v0, or a BIP-370 v2 input missing its witness_utxo or previous outpoint — so the spent amount and outpoint are unverifiable
- `TX-26` an input's UTXO description is internally inconsistent or unbound to the chain — witness_utxo and non_witness_utxo present but disagreeing, a legacy non_witness_utxo that does not hash to the spent txid, or a legacy P2SH input carrying only a witness_utxo so its amount is unprovable
- `TX-28` an unaddressable destination — a witness version above one, or a bare multisig script with no address form — is treated as owned or change instead of being refused or shown raw
- `TX-29` the on-device accounting invariants are never asserted — negative fee, sub-dust output, or absurd fee magnitude pass because the code does not check sum(inputs) == sum(all outputs) + fee with fee >= 0 over the complete output set
- `TX-31` an input's claim on our key is accepted once the key re-derives, without checking that the script the input commits to actually spends with that key — a genuine key of ours attached to another party's coin (or a taproot internal key whose supplied merkle root does not tweak to the output key) is counted as our input, so change rules, input-side evidence and the can-this-seed-sign check are anchored on someone else's coin
- `TX-34` the parser reports the first problem it meets, so a deliberate minor defect (a stray false input claim, a surplus entry) placed ahead of a real attack makes the user see a mild 'transaction problem' instead of an attack warning
- `TX-35` a multisig descriptor supplied mid-flow is trusted to identify change without first proving it derives the inputs being spent, or in a form (multi(), a non-/{0,1}/* ending) that lets ordering or branch be swapped — a forged descriptor holding our key and the attacker's cosigners derives the attacker's lookalike change and labels it 'your change'

**P-17 — HD & seed standards**
- `TX-06` derivation path structure unconstrained — depth, change-branch value or index may deviate from the wallet's scan policy, permitting a ransom path
- `TX-14` signature not bound to a network or coin, permitting cross-network replay of an authorization
- `TX-17` an output treated as owned despite lying beyond the wallet's gap limit or on a non-standard branch
- `TX-18` derivation prefixes not constrained to hardened, in-scope subtrees, permitting cross-account or cross-app key use
- `TX-32` a claim on our master key itself (empty derivation path), or an input at a one-level path, is accepted as an ordinary key — no wallet spends or receives there, yet the signer signs an input built on it or treats the output as owned
- `TX-33` the change rules trust evidence taken from inputs that could be fabricated or planted — segwit v0 inputs described only by witness_utxo at more than one of our base paths license change at any of them, a real dust coin sent to our key at an unhardened path below the account does the same on any script type, or a gap limit measured from the largest input index lets one high-index input stretch it — so the coordinator chooses where our change lands

**P-16 — cryptographic primitive misuse**
- `TX-07` SIGHASH_SINGLE accepted when the input index has no corresponding output, producing a signature over a constant digest
- `TX-08` non-default sighash flags honoured without displaying or gating the reduced commitment they authorize

**P-23 — parser & interface surface**
- `TX-16` unknown, proprietary or unsolicited request metadata used for an ownership or authorization decision without a device-side fingerprint check
- `TX-22` derivation-path annotations not reconciled against what the script can use — surplus entries, decoy entries naming keys we own but absent from the committed script, or a scope populating both ecdsa and taproot derivation maps at once; the parser records whatever it finds instead of checking the annotation set is consistent with the output
- `TX-24` the PSBT's own identity metadata disagrees with itself — a global xpub relabelled to a foreign master fingerprint while its derivation entries keep the real one, or two scopes assigning different fingerprints to the same key — and the parser accepts the internally-inconsistent records
- `TX-27` the parser accepts a structurally-invalid container — an unsupported global version field (1 or 3), a truncated or oversized field, a negative output amount, or one outpoint spent by two inputs (consensus-invalid, and its amount counted twice into the fee) — instead of refusing it before any signing logic runs
- `TX-30` a key defined only by the OTHER PSBT version is honoured in this one — BIP-370 v2 keys carried in a v0 container, or a v0 global unsigned tx smuggled into a v2 one — so a scope the signature does not commit to decides what is displayed, classified as change, or enforced as a timelock
- `TX-36` an ownership or policy step fails open or crashes on unusual-but-valid input — an unguarded parse of a non-multisig witness/redeem script raises on honest transactions, or a bare except around cosigner resolution turns a bug into 'no cosigners supplied' — so the defence either never runs or silently degrades

**Escape hatch**
- `TX-GAP` no catalogue entry fits this shape; described in prose

### Notes on specific entries

**`TX-GAP` is the pressure valve.** When a real defect has no matching entry, use `TX-GAP` and describe the shape in one line — do **not** repurpose the nearest-looking ID. Silent repurposing corrupts every downstream aggregation that counts TX frequencies. The cell must open with the literal text `no catalogue entry fits this shape` followed by a one-line shape description. A `TX-GAP` shape that recurs across targets is the signal that the catalogue needs a new entry.

**`TX-01` versus `TX-17` versus `TX-06`.** All three concern paths, and they are distinct: `TX-01` is *binding* (the reference came from the request); `TX-17` is *reachability* (the index is outside the scan range); `TX-06` is *unboundedness* (no limit exists at all, enabling ransom). A target can have one without the others.

**`TX-03` and taproot.** BIP-341 commits to all input amounts and spent scriptPubKeys, so a taproot-only signer is not exposed. Do not report `TX-03` against a v1-only path.

**`TX-12` versus `TX-19`.** Both concern the broadcast transaction differing from what was shown, and they are distinct: `TX-12` is that the transaction is *mutated after signing* — a flag left unlocked lets the coordinator change the fee or an output post-signature, so the signature covers something other than what confirms. `TX-19` is that the transaction *as displayed and signed* is already deferred in time — nothing is mutated, the confirmation the user believes is immediate was never going to happen on the timeline they were shown. A target can have one without the other.

**`TX-19` versus `TX-20`.** Both are timelocks, and they differ in what the lock does to the funds: `TX-19` is *transaction-level* deferral — `nLockTime`/BIP-68 `nSequence` delay confirmation but the user can still double-spend before it happens; `TX-20` is a *script-level* fund lock — BIP-65 CLTV / BIP-112 CSV make consensus reject any spend until the height/time condition is met, so the funds are genuinely unspendable. A target can have one without the other.

**`TX-21` versus `TX-05` versus `TX-16`.** All three concern "is this output ours", and they are distinct: `TX-05` is *registration* (the descriptor was never bound to the device's key, so even honest-looking addresses are attacker-controlled); `TX-16` is *metadata trust* (unsolicited fields used for an ownership decision without a fingerprint check); `TX-21` is *claim/commitment contradiction* — the PSBT says one thing and the output commits to another. A device can pass TX-05's registration binding and still fall for TX-21, because the annotation it trusts was written by the same coordinator that repointed the script. The fix is not "check the fingerprint" (the attacker holds the xpub and writes the right answer — §3 rule 5) but **rebuild**: derive our own keys at each supplied path and test them against what the output actually commits to, or for single-sig rebuild the scriptPubKey from our derived key and compare bytes.

**`TX-30` versus `TX-27` versus `TX-16`.** All three are parser-surface entries and they fail on different things. `TX-27` is *malformation* — the container is not a valid PSBT at all (bad version number, truncated, oversized, negative amount) and must be refused before any signing logic runs. `TX-16` is *unknown* metadata — fields the spec does not define, whose correct handling is to carry them without letting them reach a decision. `TX-30` is neither: the container is structurally valid and the key is perfectly well defined — just by the version this container is not. A parser that ignores unknown keys (satisfying TX-16) can still honour a *known* `PSBT_IN_SEQUENCE` or `PSBT_GLOBAL_FALLBACK_LOCKTIME` read out of its own version's scope, which is exactly the gap. The fix is a version gate on the key type, not a fingerprint check and not a structural one.

**`TX-21` versus `TX-22`.** Both are defeated by trusting annotations over commitments, but they differ in what is wrong: `TX-21`'s annotation *contradicts* the committed script (the output does not pay us); `TX-22`'s annotations are *inconsistent with each other or with the script's capacity* (surplus entries, decoys, mixed maps) while at least one entry may still be genuine. A device that rebuilds per TX-21 but records only the first annotation found can still be steered by a TX-22 decoy placed ahead of the real entry.

**`TX-31` versus `TX-23` versus `TX-21`.** All three re-derive a claim. `TX-23` asks *is the claimed key ours* (the claim is false); `TX-21` asks *does this output commit to the key it claims* (output side); `TX-31` is the input-side counterpart of TX-21 — the key really is ours, but the input's committed script does not spend with it. A signer that passes TX-23 by re-deriving every claim still fails TX-31 if it never compares the re-derived key with the input's scriptPubKey or witness/redeem script; in taproot, comparing with `PSBT_IN_TAP_INTERNAL_KEY` is comparing one coordinator claim with another — rebuild the tweaked output key from the merkle root instead.

**`TX-33` versus `TX-17`.** `TX-17` asks whether the change index is reachable; `TX-33` asks whether the *evidence* the reachability rule measures against can be trusted. Segwit v0 signatures commit only to their own input, so any input described by witness_utxo alone may be a fabrication; taproot (all inputs committed) and inputs with a hash-checked non_witness_utxo cannot be. Neither proves that the *wallet* chose the coin: whoever holds the xpub can send a real one to any unhardened path below it. A target that bounds change by the largest input index, or lets change go to any base path its inputs show, has TX-33 even when its TX-17 check is otherwise sound.

**`TX-35` versus `TX-05`.** `TX-05` is a descriptor never bound to the device's own key. `TX-35` is a descriptor that does contain our key — so it passes TX-05 — but was never shown to describe the wallet being spent from. The binding that closes it is input-first: the descriptor must derive our inputs (which a forged one cannot) before it may judge any change output.

**`TX-34` is about the report, not the refusal.** The transaction is refused either way; the defect is that the severity the user sees can be chosen by the attacker. Look for a parser that raises on the first finding in a fixed order where some early checks are graded mild and some later ones are graded as attacks.

---

## §10 Entry detail

Injected per applicable entry. Each carries the fields an auditor needs to decide the entry without reading the whole file.

### TX-01 — bind change verification to device-held scan policy
- **Applies to:** all · **Trigger:** coordinator / PSBT · **model:** binding
- **Shape:** The device reads a derivation path from the request, derives the pubkey/address at that path, and confirms it equals the output's scriptPubKey. Because the path was attacker-supplied the match is guaranteed; the only policy gate is a shallow element test.
- **Why every crypto check still passes:** the address genuinely derives from the user's seed, so signature and derivation are valid — the output is *derivable* but not *recoverable within the wallet's scan policy*.
- **Detection — trace the path, do not judge one call site.** Does the wallet-path prefix used for derivation come from the request or from device-held/registered state? Compare the variable's **origin**, not the comparison itself. Then follow the path to *every* consumer — parser classification, label, re-derivation, display — one `file:line` per hop, the way the entropy chain is resolved, and state the structural constraint applied at each. A constraint may live somewhere you did not expect (a policy object, a descriptor, a path schema in the crypto library); only after tracing every consumer may you conclude none exists. See TX-06 for what "structural" means: depth, change-branch value, account, index.
- **Grep hints:** `is_change`, `bip32_derivation`, `derivation_path.split`, `wallet_path`, `calc_address`, `deriveChild`, `address_n`
- **Positive evidence required:** cite the device-held or registered value the path prefix is compared against (fingerprint + full prefix), and show account/coin-type indices are checked — not just the change/index element.
- **False-positive guard:** a device that first identifies the output as belonging to a *registered* wallet policy and only then derives within that policy's keychain is correct.
- **Precedent:** `confirmed` — SeedSigner `views/psbt_views.py` (calibration case). Related: Ledger LSB-004; Coldcard / BitBox keypath ransom.
- **Severity floor:** High — change to an unscanned but user-owned path is effectively ransomed.

### TX-02 — count every output's value, including value-bearing OP_RETURN
- **Applies to:** all · **Trigger:** coordinator / PSBT · **model:** coverage
- **Shape:** a branch chain classifies outputs and one branch captures data without accumulating `.value`, so the displayed spend understates what the transaction moves.
- **Why every crypto check still passes:** the transaction is well-formed and correctly signed; the field was *displayed* but its value was never *counted*.
- **Detection:** for each output-class branch confirm `.value` is accumulated on **every** path. Check for an independent `sum(inputs) == sum(outputs) + fee` invariant.
- **Grep hints:** `OP_RETURN`, `script_pubkey.data`, `op_return`, `\.value`, `elif.*change`
- **Positive evidence required:** show the accounting reconciles over the complete output set with OP_RETURN amounts included, **or** an explicit assertion that OP_RETURN value is zero. Consensus does not forbid a non-zero amount, and Bitcoin Core v30 relaxed OP_RETURN standardness — do not assume zero.
- **False-positive guard:** a parser that asserts OP_RETURN amount `== 0` and rejects non-zero is correct.
- **Precedent:** `confirmed` — SeedSigner `models/psbt_parser.py` (calibration case). psbt_faker oracle: XTRAS.OP_RETURN_BURN(_V2) (value-bearing OP_RETURN escaping the totals), XTRAS.OP_RETURN_DIRECT_PUSH (the directly-pushed payload form Bitcoin Core emits, which a decoder keyed to OP_PUSHDATA1 misses).
- **Severity floor:** Medium — displayed spend < actual spend, delta unbounded up to the input total.

### TX-03 — hash-bind segwit input amounts to the previous transaction
- **Applies to:** single-sig, multisig · **Trigger:** coordinator / host · **model:** binding
- **Shape:** the signer determines behaviour from the presence of `witness_utxo` and trusts its stated amount. BIP-143 commits each input's amount individually, so a coordinator can splice two separately-signed rounds into one transaction where every signature is valid and the combined fee is enormous.
- **Why every crypto check still passes:** each per-input signature is valid over the amount it committed to; the divergence is between displayed fee and real fee.
- **Detection:** does the signer require and hash the full `non_witness_utxo`, or trust `witness_utxo.amount`? For multi-round flows, does it refuse partial signing that could be spliced?
- **Grep hints:** `witness_utxo`, `non_witness_utxo`, `prevout`, `PSBT_IN_WITNESS_UTXO`
- **Positive evidence required:** cite the code path that fetches and hashes the full previous transaction for segwit inputs, **or** that the device is taproot-only.
- **False-positive guard:** a BIP-341 signer committing to all input amounts and scriptPubKeys does not need the previous transaction.
- **Precedent:** `confirmed` — reported by Saleem Rashid 2020-03-03; fixed Trezor 1.9.1 / 2.3.1. Affected all vendors; fixes differed (Trezor require-prev-tx, Coldcard opt-in). psbt_faker oracles: XTRAS.WITNESS_UTXO_MISMATCH, XTRAS.MISMATCHED_WITNESS_SCRIPT.
- **Severity floor:** High — entire input surplus divertible to fee.

### TX-04 — complete input-type consistency before labelling change
- **Applies to:** multisig, single-sig · **Trigger:** coordinator / PSBT · **model:** coverage
- **Shape:** the device checks a multisig change output has the same quorum as multisig inputs but never checks that *all inputs are the same type*. One injected foreign input makes a malicious change output match and be silently accepted. The fee change can be masked by adjusting the change value.
- **Why every crypto check still passes:** the change output is a valid script the user co-controls and signatures are valid; classification fired before the homogeneity predicate was evaluated.
- **Detection:** is the change decision made before or after the input set is confirmed homogeneous? Trace the **ordering** — the consistency check must gate the change label.
- **Grep hints:** `is_multisig`, `script_type`, `is_change`, `quorum`, `same.*type`
- **Positive evidence required:** show the code forces change display when any input differs in type, or aborts on mixed types.
- **False-positive guard:** a device that refuses mixed-script-type transactions entirely is correct.
- **Precedent:** `confirmed` — Marko Bencun (Shift) 2019-10-01, Trezor Model T, fixed 2.1.8. Trezor One unaffected. psbt_faker oracle: XTRAS.MIXED_INPUT_TYPES.
- **Severity floor:** High — all account funds except the send amount stealable.

### TX-05 — bind multisig receive/change to a registered descriptor containing the device's key
- **Applies to:** multisig · **Trigger:** coordinator / descriptor · **model:** binding
- **Shape:** at registration the device does not verify that one of the supplied cosigner xpubs is its own, so a coordinator can supply attacker-controlled xpubs and the device will display and "verify" fully attacker-controlled receive/change addresses.
- **Why every crypto check still passes:** the addresses are valid multisig addresses derivable from the supplied descriptor; the descriptor's *meaning* was never bound to the device.
- **Detection:** does registration assert the device's own key is a member, persist the full descriptor, and re-derive only from the persisted copy at spend and receive time?
- **Grep hints:** `register`, `cosigner`, `descriptor`, `wallet_policy`, `bsms`, `is_mine`
- **Positive evidence required:** cite (a) the registration code asserting the device's own xpub appears in the descriptor and (b) the spend/receive path deriving only from the persisted descriptor.
- **False-positive guard:** BIP-388 wallet-policy or BIP-129 BSMS registration that binds and persists is correct. Note the device's key being in the *spend* redeem script protects spending only — receiving still needs registered binding.
- **Precedent:** `confirmed` — Hugo Nguyen (Nunchuk) and benma (Shift) to Coinkite 2020-11-07; Coldcard ≤3.1.9 vulnerable, fixed 3.2.1 (2021-01-08).
- **Severity floor:** Critical — all funds received are attacker-controlled, silently.

### TX-06 — constrain the derivation path's STRUCTURE, not just its index
- **Applies to:** single-sig, multisig · **Trigger:** coordinator / host · **model:** binding
- **Shape:** the device accepts a path whose *structure* deviates from the wallet's scan policy and shows the output as owned. Normal wallet scanning never finds it, so the attacker ransoms the path. **The high-index case is the least likely variant.** For BIP44/49/84/86 the standard shape is exactly five levels, `m / purpose' / coin' / account' / change / index`, with `change ∈ {0, 1}`. Three ways to leave it, in rough order of likelihood:

  | Path | Standard? | Typical device reaction |
  |---|---|---|
  | `m/44'/0'/0'/1/0` | yes — change branch 1 | "Your Change", verified |
  | `m/44'/0'/0'/127/1/0` | **no — six levels**, an extra level spliced in | still "Your Change" (the *second-to-last* element is 1), verified |
  | `m/44'/0'/0'/127/0` | **no — change branch is 127** | "Self-Transfer", verified |
  | `m/44'/0'/0'/1/99999` | index far past the gap limit | "Your Change", verified (see TX-17) |
  | `m/84'/0'/7777'/1/0` | non-standard account | often caught only if the account is pinned |

  **Note both failure directions.** A test like `path[-2] == 1` mislabels the six-level case as change *and* mislabels the fifth-level-tampered case as self-transfer — and a device that verifies both the same way reassures the user either way. The label is cosmetic; the verification is what the user trusts.

  **Rank the variants by what the attacker can COMPUTE, not by how odd the path looks.** The device's check is a comparison: it re-derives an address from the claimed path and tests it against the output address already in the request. The attacker must therefore supply an output the device's own derivation will reproduce — so the attack is limited to paths whose addresses the attacker can compute in advance.

  A malicious coordinator holds the account xpub, e.g. `m/44'/0'/0'` — it needs that to build any PSBT at all, so this is the baseline threat model, not an extra precondition. From an xpub it can derive **every non-hardened descendant** and **no hardened one**:

  | Tampered path | Attacker can compute the address? | Outcome |
  |---|---|---|
  | `m/44'/0'/0'/127/1/0` — extra **non-hardened** level | **yes**, from the account xpub | address matches, device verifies it, "Your Change" — **silent success** |
  | `m/44'/0'/0'/1/99999` — index past the gap limit | yes | verified; recoverable only by widening the scan (TX-17) |
  | `m/44'/0'/127'/1/0` — extra **hardened** level | **no** — hardened derivation needs the xprv | derived address differs, comparison fails, device aborts — **loud failure** |

  So the realistic attack is **extra non-hardened levels spliced below the account**, and a report that illustrates this defect with a hardened example has demonstrated the variant that fails safely. Hardened tampering only becomes exploitable if the attacker separately obtained an xpub at that hardened prefix (a user who exported several accounts), which is a strictly stronger precondition.

  This is also why the missing check is **depth**, not "hardened notation": the standard shape is exactly five levels, and the attacker's whole capability lives in appending non-hardened ones. A device that splits the path as "everything before the last two" + "the last two" (`path[:-2]`, `path[-2:]`) and derives a fresh xpub at the first part accepts **any** prefix, of any depth, without ever comparing it to the wallet's own — see §8.
- **Why every crypto check still passes:** the address derives correctly from the seed and ownership is provable; *reachability by the user's scanner* is the missing property, and no cryptographic operation tests for it.
- **Detection — trace it, do not infer it from one site.** The path enters from the request (`bip32_derivations` or equivalent) and is consumed in several places: the parser's is-change classification, the view's label, the re-derivation, and the display. **Follow it end to end, one `file:line` per hop, exactly as the entropy chain is resolved**, and state at each hop what structural constraint is applied. A constraint may legitimately live in a place you did not expect — the parser, a policy object, the descriptor, a path schema in the crypto library, or the UI. Only after tracing every consumer may you conclude that none exists. Specifically ask: is the **depth** checked? Is the **change-branch value** restricted to 0/1? Is the **account** pinned to a registered one? Is the **index** bounded?
- **Grep hints:** `bip32_derivations`, `address_n`, `derivation`, `split("/")`, `len(path`, `depth`, `gap_limit`, `PathSchema`, `allowed_path`, `chunkify`
- **Positive evidence required:** cite the code that constrains depth AND change-branch value AND account, or the path-schema/registered-policy object that does it in one place. A check on the index alone is not sufficient, and a check on `path[-2]` alone constrains nothing structurally. If the trace shows no constraint anywhere, say so explicitly and name the consumers you followed.
- **Worked example must match the exploitable variant.** When you illustrate this defect, use a path the attacker could actually build — an extra **non-hardened** level such as `m/44'/0'/0'/127/1/0`. Do not illustrate it with an extra hardened level; that variant aborts (see the capability table above), and using it as the example understates a real defect while appearing to demonstrate it.
- **False-positive guard:** devices that display the full path and warn on non-standard paths behave correctly; a dismissible warning is a design tradeoff, not automatically this defect.
- **Precedent:** `confirmed` — Ledger LSB-004 (Sergey Lappo/Mycelium), fixed Nano S 1.5.5 / BTC app 1.3.3; Coldcard fixed 3.0.2 (TheCharlatan, Shift) with a documented keypath-tail-hiding demonstration; BitBox01 fixed 2019.
- **Severity floor:** High — funds unspendable without attacker cooperation.

### TX-07 — reject SIGHASH_SINGLE when the input index has no corresponding output
- **Applies to:** all (legacy inputs) · **Trigger:** PSBT / coordinator · **model:** catalogue-only
- **Shape:** in the legacy sighash algorithm, an input signed with SIGHASH_SINGLE whose index is ≥ the number of outputs produces the constant digest `uint256(1)` instead of an error. A signature over that predictable digest is replayable against unrelated UTXOs of the same key.
- **Why every crypto check still passes:** the signature is a valid ECDSA signature over the digest consensus actually used — the digest simply is not a hash of the intended transaction.
- **Detection:** for legacy inputs, does the signer refuse SIGHASH_SINGLE when `input_index >= num_outputs`?
- **Grep hints:** `SIGHASH_SINGLE`, `num_outputs`, `uint256(1)`, `one_hash`
- **Positive evidence required:** cite the guard aborting on the index-overflow condition, or that the device signs only segwit/taproot.
- **False-positive guard:** BIP-143 commits zeros instead and BIP-341 makes the case invalid — a segwit/taproot-only signer is not exposed.
- **Precedent:** `confirmed` — documented in the BIP-143 footnote and original Bitcoin Core `SignatureHash()`. **Do not cite CVE-2025-29774 for this** — see §14.
- **Severity floor:** High — signature forgery / cross-UTXO replay.

### TX-08 — display and gate non-default sighash flags
- **Applies to:** all · **Trigger:** PSBT / coordinator · **model:** binding
- **Shape:** the signer honours the request's `sighash_type` and returns a valid signature without surfacing that outputs (NONE), all-but-one output (SINGLE), or additional inputs (ANYONECANPAY) remain modifiable afterwards.
- **Why every crypto check still passes:** the signature is valid for exactly the bytes the flag commits to; the device did not communicate that the flag commits to *less* than the user assumes.
- **Detection:** does the signer reject non-default types by default, and when allowed, display the effective commitment?
- **Grep hints:** `sighash_type`, `SIGHASH_NONE`, `ANYONECANPAY`, `SIGHASH_DEFAULT`
- **Positive evidence required:** cite a default-reject gate plus display logic showing the effective commitment.
- **False-positive guard:** a device signing only SIGHASH_ALL/DEFAULT and rejecting the rest is correct.
- **Precedent:** `confirmed` — Ledger `app-bitcoin` sighash gating: non-default types rejected unless explicitly enabled in app settings; the changelog wording confirms earlier versions accepted them ungated.
- **Severity floor:** High — SIGHASH_NONE effectively authorizes "anyone redirect these funds".

### TX-09 — prove taproot change from a device-derived internal key and full script tree
- **Applies to:** taproot · **Trigger:** coordinator / PSBT · **model:** binding
- **Shape:** for a P2TR change output the device is handed the internal key and tree. Treating the output as change without recomputing the tweak from a *device-derived* internal key and a fully enumerated tree admits an output whose key-path or hidden leaf is attacker-controlled.
- **Why every crypto check still passes:** the output is a valid taproot output and the supplied fields are internally consistent; "derivable internal key" is weaker than "commits only to keys/scripts I control".
- **Detection:** does the device derive the internal key itself, recompute the tweak and merkle root, and reject any hidden or unverifiable tree? Then ask what the rebuild is taken to prove. Rebuilding the output key from *our* internal key and the *supplied* tree shows that our key can spend the output, not that nobody else can: an attacker can put our genuine internal key over a leaf that pays them. The leaves must be tied to the wallet, by a registered descriptor or by comparison with the tree the inputs commit to, with only the address index changed. If it is by comparison, it must hold for EVERY input of ours: one match is not enough, because the attacker can send dust to our key over their own leaf and spend it alongside our coins.
- **Grep hints:** `TAP_INTERNAL_KEY`, `TAP_TREE`, `merkle_root`, `taptweak`, `p2tr`
- **Positive evidence required:** cite code deriving the internal key from device state, recomputing tweak/merkle root, and asserting equality with the output scriptPubKey; and NUMS enforcement for key-path-only change.
- **False-positive guard:** BIP-86 key-path-only change where the device derives the internal key and enforces the NUMS-unspendable script path is correct. Showing script-tree change as an external payment is safe (over-warning): an observation, not a DEFECT, unless nothing tells the user why their change looks like a payment. A tree comparison must also bound its work: a merkle path that repeats one hash describes 2^128 leaves in a few kilobytes.
- **Precedent:** `theoretical` — no public exploit; grounded in BIP-341/BIP-371 field semantics and Coldcard's documented MUST-match checks. psbt_faker oracles: TX-09.attacker_internal_key, TX-09.hidden_taptree, TX-09.taptree_attacker_leaf (our internal key over the attacker's leaf), TX-09.taptree_extra_leaf (the wallet's own tree plus one leaf), TX-09.taptree_dust_supplies_template (a dust input vouches for the attacker's tree), TX-09.taptree_contradiction; TX-09.taptree_change_control is the honest negative.
- **Severity floor:** High — change to an unspendable or attacker taproot output.

### TX-10 — make address display a real control
- **Applies to:** all · **Trigger:** host / coordinator · **model:** coverage
- **Shape:** the destination or change address is shown abbreviated, so a ground address sharing the visible prefix/suffix passes the user's check.
- **Why every crypto check still passes:** the signed transaction pays exactly the address on screen; "shown to the user" did not mean "fully and unambiguously shown".
- **Detection:** is the entire address rendered (chunked, not truncated)? Can hidden characters or scroll conceal part of it? Is comparison done on-device?
- **Grep hints:** `truncate`, `ellipsis`, `chunkify`, `abbrev`, `\[:6\]`
- **Positive evidence required:** cite display code rendering the complete value, plus any anti-tamper mechanism.
- **False-positive guard:** full chunked display with the whole string present is correct even when visually grouped; truncation with a working full-view drill-down is not this defect.
- **Precedent:** `inferred` — EthClipper (arXiv 2108.14004) demonstrated address-verification evasion against hardware-wallet display; vendors acknowledged that users typically check only leading/trailing characters. Demonstrated on EVM addresses; the principle is chain-agnostic.
- **Severity floor:** High — full send amount to an attacker address that passed visual verification.

### TX-11 — enforce address encoding matching the witness version
- **Applies to:** taproot, single-sig · **Trigger:** coordinator / host · **model:** catalogue-only
- **Shape:** bech32 (segwit v0) and bech32m (v1+, BIP-350) confused, or an address-type downgrade accepted, so an output believed to be one script type is encoded or spent as another.
- **Why every crypto check still passes:** the witness program bytes and the signature are valid for the actual script; the encoding variant diverges from intent.
- **Detection:** does the encoder select bech32m iff witness version ≥ 1, and reject contradictions?
- **Grep hints:** `bech32m`, `bech32`, `witness_version`, `BIP350`
- **Positive evidence required:** cite the version-to-checksum selection and the reject path.
- **False-positive guard:** correct BIP-350 handling is not a defect.
- **Precedent:** `theoretical` — no disclosed theft; grounded in BIP-350 and known early-adoption interop bugs.
- **Severity floor:** Medium — unspendable change or misrouted funds.

### TX-12 — re-lock request modifiability after signing
- **Applies to:** all · **Trigger:** coordinator / PSBT · **model:** binding
- **Shape:** PSBT v2's `PSBT_GLOBAL_TX_MODIFIABLE` declares whether inputs/outputs may still be added. A signer that does not update or respect these flags can have the finished transaction's fee or output set changed after showing a "final" picture.
- **Why every crypto check still passes:** each signature is valid over what it committed to; ANYONECANPAY and the modifiable flags leave room for the broadcast transaction to differ without invalidating anything.
- **Detection:** after a non-ANYONECANPAY signature, is Inputs-Modifiable cleared? After non-NONE, Outputs-Modifiable? Does the fee display account for still-modifiable inputs?
- **Grep hints:** `TX_MODIFIABLE`, `inputs_modifiable`, `ANYONECANPAY`, `psbt_version`
- **Positive evidence required:** cite the flag-update logic per BIP-370 signer rules and the fee display's handling of modifiable inputs.
- **False-positive guard:** v0-only signers with a fixed global unsigned transaction are not exposed.
- **Precedent:** `theoretical` — BIP-370 signer rules; no disclosed device exploit for the display divergence.
- **Severity floor:** Medium — post-display fee/output mutation.

### TX-13 — verify threshold and cosigner-set integrity
- **Applies to:** multisig · **Trigger:** coordinator / descriptor · **model:** binding
- **Shape:** a device that does not fully verify the policy can accept a wrong threshold, duplicate cosigner keys, changed key order (for unsorted `multi`), or a substituted key — each yielding addresses the user "verifies" that weaken or hand over control.
- **Why every crypto check still passes:** every derived address is a valid script for the malicious policy; the policy's *meaning* — how many independent parties must agree — is corrupted.
- **Detection:** does the device display and persist threshold, full cosigner set and key order, reject duplicates, and re-derive from the persisted policy?
- **Grep hints:** `sortedmulti`, `threshold`, `cosigner`, `duplicate`, `key_order`
- **Positive evidence required:** cite threshold bounds, duplicate-key rejection, and ordering semantics tied to the descriptor type.
- **False-positive guard:** `sortedmulti` (BIP-67) deliberately reorders keys lexicographically — legitimate sorting is not a key-order attack.
- **Precedent:** `inferred` — enumerated in the Shift/Nunchuk multisig writeups (2020) alongside TX-05; no single dedicated advisory for the duplicate/threshold sub-cases. `confirmed` for two sub-shapes in SeedSigner (fixed upstream in SeedSigner/seedsigner#1087): change with BIP-67-unsorted keys (psbt_faker TX-13.reorder) and a mixed-path script whose keys sit at different address indices yet each trace to a global xpub (TX-13.mixed_path_change) were both shown as the user's change. Check that cosigner resolution withholds a mixed-path script and that unsorted keys are refused when only sortedmulti() is supported.
- **Severity floor:** High — reduced or bypassed authorization threshold.

### TX-14 — bind the signature to a network or coin
- **Applies to:** all · **Trigger:** PSBT / coordinator · **model:** binding
- **Shape:** Bitcoin's sighash contains no network identifier and networks share keys. A device signing a "testnet" request can produce a signature relevant on mainnet if key derivation was not network-segregated.
- **Why every crypto check still passes:** the signature is valid on whichever network it is broadcast to; nothing in the digest distinguishes them.
- **Detection:** does the device derive under the correct coin-type and refuse to reuse a mainnet key for a testnet-labelled request? Is the displayed network tied to the derivation rather than a request label? Compare two values explicitly: the network the device is set to (which chooses the address format on screen) and the coin type in the *verified* paths of the inputs it is about to sign (`0h` mainnet, `1h` test networks, for purposes 44/48/49/84/86/87). If nothing compares them, a device left on testnet shows a real mainnet spend with testnet addresses, and the user reviews it as play money. Re-deriving keys does not catch this, because every claim in the request is true.
- **Grep hints:** `coin_type`, `testnet`, `network`, `hrp`, `chain_params`
- **Positive evidence required:** cite coin-type enforcement per network and address-HRP checks against the active network.
- **False-positive guard:** a warning is a sufficient control, since some wallets use `0h` on every network, and paths with no coin type level (`m/0h`, BIP-45) say nothing about the network. Devices separating mainnet and testnet key spaces are correct; the replay only bites when a request supplies a mainnet coin-type under a testnet label, which folds into TX-01.
- **Precedent:** `theoretical` — known property of the absence of a network commitment in Bitcoin's sighash. psbt_faker oracles: TX-14.cross_net, XTRAS.NETWORK_HRP_MISMATCH (derivation coin-type is the only cross-network signal in PSBT bytes; both carry a false claim, so an ownership check refuses them without any network rule), TX-14.wrong_network_keys (every claim true, keys for the other network — only a network rule catches it); TX-14.no_coin_type_control is the negative.
- **Severity floor:** Medium — cross-network authorization of an unintended spend.

### TX-15 — display fee computed on-device, absolute and rate
- **Applies to:** all · **Trigger:** coordinator / PSBT · **model:** coverage
- **Shape:** the fee is taken from, or trivially derived with, coordinator-supplied numbers; or only a rate is shown; or units are mixed across screens.
- **Why every crypto check still passes:** the transaction is valid and the fee is whatever the constructed transaction says; the display failed to convey its magnitude.
- **Detection:** is the fee computed on-device as `sum(inputs) − sum(outputs)` from validated input amounts, shown as an absolute amount in one consistent unit plus a rate?
- **Grep hints:** `fee`, `fee_rate`, `sat/vB`, `psbt.fee`, `to_btc`
- **Positive evidence required:** cite the independent on-device computation and the unit-consistent display.
- **False-positive guard:** computing from validated inputs and showing absolute + rate is correct.
- **Precedent:** `inferred` — fee-magnitude divergence is the payload of TX-03; unit/display confusion is a known UX hazard without a dedicated advisory.
- **Severity floor:** Medium — overpayment to fee.

### TX-16 — treat unsolicited request metadata as untrusted
- **Applies to:** all · **Trigger:** PSBT / coordinator · **model:** binding
- **Shape:** a parser that trusts `bip32_derivation` / `global_xpub` to decide ownership without checking the master fingerprint against the device, or that acts on unknown/proprietary fields, can be steered into treating an attacker's output as owned.
- **Why every crypto check still passes:** the request is well-formed and the signature valid; the parser trusted metadata any coordinator can write.
- **Detection:** are master fingerprints checked against the device's own before an output is treated as owned? Are unknown fields ignored *safely* — never feeding authorization?
- **Grep hints:** `bip32_derivation`, `master_fingerprint`, `xfp`, `global_xpub`, `proprietary`
- **Positive evidence required:** cite the fingerprint check gating ownership decisions, and the handling of unknown fields.
- **False-positive guard:** ignoring unknown fields for *display* while never using them for authorization is correct.
- **Precedent:** `inferred` — the root mechanism behind TX-01 and TX-04; per BIP-174 any Updater can write these maps.
- **Severity floor:** High — ownership misclassification up to full output value.

### TX-17 — enforce gap-limit reachability, not mere derivability
- **Applies to:** single-sig, multisig · **Trigger:** coordinator / PSBT · **model:** coverage
- **Shape:** an output is confirmed owned because it derives from the seed, but its index lies beyond the wallet's gap limit or on a non-standard branch, so standard recovery will never discover it.
- **Why every crypto check still passes:** derivation and signature are valid; recoverability by normal scanning is the missing property.
- **Detection:** is the accepted index bounded by a gap limit relative to observed used indices, and is the branch a standard one of the registered account?
- **Grep hints:** `gap_limit`, `address_index`, `change_index`, `scan`
- **Positive evidence required:** cite the gap-limit bound and standard-branch check applied to change and self-transfer outputs.
- **False-positive guard:** accepting a modestly-ahead index within the gap limit is normal.
- **Precedent:** `inferred` — conceptually adjacent to Coldcard's "troublesome change outputs" heuristic, which the vendor itself describes as imperfect. `confirmed` for two sub-shapes (psbt_faker): a hardened address index on the change branch, which a check that masks the hardened bit reads as a small index (TX-17.hardened_index), and an output that is *not* change — a payment to another quorum holding our key — at a branch nobody scans (TX-17.ms_foreign_quorum_bad_branch). Apply the path rules to every output that pays our key, change or not, and refuse a hardened index. `confirmed` also for a gap limit measured across branches (psbt_faker TX-17.change_behind_receive, _far; _control is the negative): wallets that mostly receive run their receive branch far ahead of their change branch (a real wallet: receive at 152, change at 6), so a bound taken from a receive input's index lets change land ~100 past anything the change branch has used, with no forged input. Measure the bound per branch, from 0 when no input is on the change output's branch; BIP-44's gap of 20 is the natural warning threshold (the SeedSigner fork warns past 20 and refuses past a configurable 100). For comparison, Trezor's change detector bounds the address index at 1,000,000 and does not measure it against the inputs at all.
- **Severity floor:** Medium — change unreachable by recovery.

### TX-18 — enforce hardened, in-scope derivation prefixes
- **Applies to:** all · **Trigger:** host / coordinator · **model:** binding
- **Shape:** an app permitting arbitrary or non-hardened derivation prefixes can be induced to derive outside the intended account subtree, blurring which account authorized a spend.
- **Why every crypto check still passes:** derivation is valid BIP-32; the isolation boundary between accounts was not enforced.
- **Detection:** does the app restrict signing and derivation to hardened whitelisted prefixes matching the active account, rejecting out-of-scope paths?
- **Grep hints:** `hardened`, `0x80000000`, `purpose`, `allowed_prefix`, `PathSchema`
- **Positive evidence required:** cite the prefix whitelist or hardening enforcement.
- **False-positive guard:** enforcing standard BIP-44/49/84/86 hardened prefixes is correct.
- **Precedent:** `confirmed` (defensive) — Ledger describes its hardened-prefix enforcement as defence-in-depth against a theoretical cross-application key-leakage risk, not a fix for an active vulnerability; Trezor restricts to known paths.
- **Severity floor:** Medium — cross-scope key use / authorization-scope bypass.

### TX-19 — surface transaction-level time-deferral (nLockTime / BIP-68 nSequence), and check it is enforced
- **Applies to:** all · **Trigger:** coordinator / PSBT · **model:** coverage
- **Shape:** a transaction defers confirmation via `nLockTime` (absolute) or BIP-68 `nSequence` (relative) and the review screens do not convey it; or only one `nLockTime` encoding is checked, so the unchecked encoding is a free bypass; or a locktime is asserted without checking the `nSequence` gate that decides whether consensus enforces it at all; or, in PSBTv2, the effective lock time comes from per-input `PSBT_IN_REQUIRED_TIME_LOCKTIME` / `PSBT_IN_REQUIRED_HEIGHT_LOCKTIME` fields (BIP-370 'Determining Lock Time') rather than a global value, and the display reads only the fallback/global field.
- **Why every crypto check still passes:** the signature is valid over exactly the displayed transaction. The user authorized a spend they believe is immediate; the deferral lives in fields the display omitted. Unlike script-level timelocks (TX-20), these do not lock the funds — the user can still double-spend before confirmation, so the harm is a surprise at broadcast/confirmation time rather than an unspendable output.
- **Detection:** are **both** `nLockTime` encodings handled — block height below 500,000,000 and unix timestamp at or above it? Is a block height rendered in terms the user can act on, given the device has no chain tip? Are BIP-68 relative timelocks (tx version ≥ 2, `nSequence` bit 31 clear, low 16 bits non-zero) reported distinctly from RBF rather than collapsed into it? Is `nLockTime` treated as inert when every input is `0xffffffff`? For PSBTv2, is the effective lock time resolved per BIP-370 — all inputs carrying a required *time* → max of those; all carrying a required *height* → max of those; mixed time/height across inputs → invalid; none → `PSBT_GLOBAL_FALLBACK_LOCKTIME` — and does the display reflect that resolved value rather than only the fallback?
- **Grep hints:** `nLockTime`, `nSequence`, `SEQUENCE_LOCKTIME`, `bip68`, `0xfffffffe`, `0xffffffff`, `500000000`, `required_time_locktime`, `required_height_locktime`, `fallback_locktime`
- **Positive evidence required:** cite the handling of each encoding, the relative-timelock decode, and the sequence-finality gate. A device with no clock must show its work — cite how a height is made interpretable (a shipped block-height anchor, a chain tip, or an explicit refusal to interpret).
- **False-positive guard:** anti-fee-sniping sets `nLockTime` to roughly the current height on ordinary transactions, so a non-zero locktime is **not** by itself suspicious; `0xfffffffd` is the modern default sequence, so RBF signalling alone is not a defect. Reporting either as a finding is wrong. A single line stating the fact is sufficient coverage; an interstitial on every transaction is a UX defect in its own right.
- **Precedent:** `inferred` — BIP-68 (relative lock-time) and BIP-125 (opt-in RBF) define the semantics; no public advisory covers a signer failing to display them, and the two-encoding asymmetry is the shape most likely to be missed. psbt_faker oracles: TX-19.relative_blocks/_time(_V2), XTRAS.RBF_SIGNAL (relative hold vs the RBF flag).
- **Severity floor:** Medium — funds deferred for the lock duration but still double-spendable until confirmation; High where the deferral exceeds a year.

### TX-20 — surface script-level timelocks (CLTV / CSV), and check they are enforced
- **Applies to:** all · **Trigger:** coordinator / PSBT · **model:** coverage
- **Shape:** an output is locked by a script opcode — BIP-65 `OP_CHECKLOCKTIMEVERIFY` (absolute, block height or unix time) or BIP-112 `OP_CHECKSEQUENCEVERIFY` (relative) — and the review screens show only the opaque P2WSH/P2SH address without decoding the lock; or the lock's encoding is misread (height vs time), so the displayed unlock point is wrong.
- **Why every crypto check still passes:** the signature is valid over exactly the displayed transaction, and the output script is a perfectly valid program. The difference from TX-19: consensus *rejects* any spend until the height/time condition is met — these funds are genuinely locked, not merely deferred-and-double-spendable. A device that shows only the address hides the lock entirely.
- **Detection:** does the decoder unwrap P2WSH/P2SH outputs and surface `OP_CHECKLOCKTIMEVERIFY`/`OP_CHECKSEQUENCEVERIFY` with their target (height vs time for CLTV; relative blocks vs time for CSV)? Is a block height rendered in terms the user can act on, given the device has no chain tip? Are absolute (CLTV) and relative (CSV) locks reported distinctly from transaction-level `nLockTime`/BIP-68 deferral?
- **Grep hints:** `checklocktimeverify`, `checksequenceverify`, `OP_CLTV`, `OP_CSV`, `cltv`, `bip65`, `bip112`
- **Positive evidence required:** cite the script-decode path that surfaces each opcode and its target, and how a height is made interpretable (a shipped block-height anchor, a chain tip, or an explicit refusal to interpret).
- **False-positive guard:** a timelocked output shown with its decoded lock ("locked until height N / date D") is correct behaviour; the defect is hiding it behind an opaque address. A single line stating the fact is sufficient coverage; an interstitial on every transaction is a UX defect in its own right.
- **Precedent:** `inferred` — BIP-65 (CLTV) and BIP-112 (CSV) define the semantics; no public advisory covers a signer failing to decode and display them, and the height-vs-time encoding asymmetry is the shape most likely to be missed.
- **Severity floor:** High — funds locked and unspendable until the condition is met; consensus enforces it, so a hidden lock means the user authorizes an output they believe is immediately spendable.

### TX-21 — prove change ownership by rebuilding from device-derived keys, not annotations
- **Applies to:** single-sig, multisig (taproot with caveat) · **Trigger:** coordinator / PSBT · **model:** binding
- **Shape:** the device decides an output is "change" or "self-transfer" from the request's own annotations — `bip32_derivation` fingerprints/paths, supplied witness/redeem scripts, global xpubs — without ever checking that what the annotation *claims* agrees with what the output *commits to*. Four shapes: (a) single-sig change whose scriptPubKey was repointed at a stranger's key while the derivation entry still claims us; (b) the inverse — a genuine self-pay whose fingerprint was relabelled foreign, steering parsers that trust the annotation over the commitment; (c) multisig change whose witness/redeem script and scriptPubKey were replaced with a stranger's M-of-N of matching shape while the entries still claim our cosigner seat; (d) the same with only the scriptPubKey repointed, so the supplied script no longer hashes to the committed program.
- **Why every crypto check still passes:** the signatures are valid over what they commit to and every annotation is well-formed BIP-174/371 metadata any Updater may write; the divergence is between the claim ("this pays you") and the commitment (the scriptPubKey bytes), and no cryptographic operation compares them.
- **Detection:** for each output labelled change/self-transfer, does the device *rebuild*? Single-sig: derive our key at the claimed path and compare the rebuilt scriptPubKey byte-for-byte with the committed one — never trust a supplied pubkey. Multisig: hash the supplied witness/redeem script against the scriptPubKey first, then test that at least one key derived from this seed appears in the committed script — deriving at **every** supplied path so participation is proven independently of claimed fingerprints (a relabelled entry must not hide our seat). A claim/commitment contradiction in *either* direction — claims-us-pays-other or pays-us-claims-other — must refuse with a high-severity warning.
- **Grep hints:** `bip32_derivations`, `witness_script`, `redeem_script`, `_parse_outputs`, `change_data`, `is_change`, `policy_shape`, `tap_bip32_derivations`
- **Positive evidence required:** cite the rebuild — single-sig scriptPubKey reconstruction from a device-derived key; multisig hash-of-supplied-script vs committed program plus our-key-in-committed-script. A fingerprint comparison alone is not sufficient: the attacker holds the account xpub and writes the right answer (§3 rule 5).
- **False-positive guard:** an output that pays a multisig we are NOT in, honestly annotated by the coordinator with per-cosigner entries (Bitcoin Core emits this when it knows the recipient wallet's internals), is an external spend: display as destination, no alarm. A signer that alarms there over-warns on honest metadata; a signer that labels it "change" has this defect in its other direction. Taproot caveat: signers that cannot yet verify taproot script trees (PSBT_OUT_TAP_TREE unparsed) should at minimum not label unverifiable taproot outputs as change — SeedSigner exempts such mismatches as external spend until tree parsing lands.
- **Precedent:** `confirmed` (fix shipped, no public exploit) — SeedSigner PR #1032 "[security] Verify that change outputs actually pay this seed" (internal scan + Red Team disclosure; new exceptions `PSBTOutputOwnershipContradictionError`, plus the surplus/mixed-map errors of TX-22).
- **Severity floor:** Critical — the full change amount is diverted to an attacker output the user believes is their own.

### TX-22 — reconcile derivation annotations against what the script can use
- **Applies to:** single-sig, multisig · **Trigger:** coordinator / PSBT · **model:** binding (parser surface)
- **Shape:** the parser records whatever derivation entries it finds without checking that the annotation set is consistent with the output: a single-sig output carrying two `bip32_derivation` entries; a P2TR output claiming two internal keys with no script tree; an output or input scope populating BOTH ecdsa and taproot derivation maps (no script can use both key forms); or a multisig change whose annotations name more keys than the committed script contains — including decoy entries naming keys *we own* at adjacent paths that are absent from the script, inserted first or last to test which entry the parser records.
- **Why every crypto check still passes:** each individual annotation is well-formed and several may be genuine; nothing tests the set as a whole against the committed script, so the extra entries ride along unexamined — and whichever entry the parser happens to record first determines what it later "verifies".
- **Detection:** for each scope: does the parser bound the annotation count by what the script can use (single-sig ≤ 1 ecdsa entry; taproot exactly one internal-key claim absent a matching tree; never both maps in one scope)? Does it verify that *every* annotated key is actually present in the committed script? A decoy that verifies against our seed but is absent from the script is a provable self-contradiction and must refuse.
- **Grep hints:** `bip32_derivations`, `tap_bip32_derivations`, `PSBT_OUT_TAP_BIP32_DERIVATION`, `len(.*derivations)`, `surplus`
- **Positive evidence required:** cite the count/consistency check per script type, and the every-key-in-committed-script verification for multisig.
- **False-positive guard:** a taproot output with one internal-key entry plus legitimate leaf-key entries matching an enumerated tree is correct — BIP-371 permits multiple derivation entries when the tree justifies them. The defect is annotations that exceed what the committed script can use, or that contradict it.
- **Precedent:** `confirmed` (fix shipped) — SeedSigner PR #1032 (`PSBTSurplusDerivationPathsError`, `PSBTMixedDerivationPathTypesError`).
- **Severity floor:** Medium — primarily a parser-integrity defect; exploitable where the first-recorded entry drives an ownership decision that TX-21's rebuild would otherwise catch.

### TX-23 — re-derive every claim that names our fingerprint, and compare key material
- **Applies to:** single-sig, multisig · **Trigger:** coordinator / PSBT · **model:** binding
- **Shape:** the parser reads a `bip32_derivation` entry whose master fingerprint equals the device's own (or whose path lies in our account subtree) and treats that as proof the key — input or output, ecdsa or taproot — is ours. It never re-derives the key at the claimed path and compares the bytes. The coordinator holds our xpub, so it can write a fingerprint that matches; what it cannot forge is a private-key-derived public key below a hardened step, but on non-hardened paths — and for the taproot internal key it supplies itself — it can plant a foreign key under our fingerprint while leaving the genuine entry untouched.
- **Why every crypto check still passes:** the signature and derivation are valid for whatever key the scope actually commits to; the defect is that the *label* "ours / change" was decided from an annotation whose fingerprint matches, not from re-derived key material. A `fingerprint == mine` test compares a V-PSBT value against a V-DEVICE one and constrains nothing (§3 rule 5) — the attacker simply writes the right answer it read off our xpub.
- **Detection:** for every derivation entry naming our master fingerprint (or lying in our account subtree), re-derive the public key from the device seed at the claimed path and compare it to the key the scope actually uses — x-only coordinates for taproot. A mismatch is a forged claim: refuse, or at minimum do not label the output as change / do not treat the input as ours. Cite the re-derivation-and-compare site; "fingerprint matches" alone is not positive evidence.
- **Grep hints:** `bip32_derivation`, `master_fingerprint`, `xfp`, `tap_internal_key`, `re-deriv`, `derive`
- **Positive evidence required:** cite the code that re-derives each claimed key from the device seed and compares key material (not fingerprint) before crediting ownership, for both ecdsa and taproot scopes.
- **False-positive guard:** a genuine change output whose annotation names our fingerprint AND whose re-derived key matches is correct — this entry fires only on the mismatch. Do not report an honest annotation that verifies cleanly; that is the negative control.
- **Precedent:** `confirmed` — psbt_faker TX-23.forged_output_claim(_V2), TX-23.forged_input_claim(_V2), TX-23.forged_taproot_claim (re-derivation proves each claim false).
- **Severity floor:** High — a forged change label is silent fund loss; the user signs believing an output returns to them.

### TX-24 — cross-check every fingerprint record against every other record naming the same key
- **Applies to:** multisig · **Trigger:** coordinator / PSBT · **model:** binding
- **Shape:** the PSBT carries identity records that contradict each other: a `PSBT_GLOBAL_XPUB` entry relabelled to a foreign master fingerprint while the corresponding `bip32_derivation` entries keep the real one, or two scopes assigning different fingerprints to the same key. The parser accepts the internally-inconsistent set because it validates each record in isolation and never reconciles them against one another.
- **Why every crypto check still passes:** each individual record is well-formed; nothing tests that the records agree with each other, so a relabelled global xpub rides along unexamined and can later seed an ownership or cosigner-set decision built on the wrong fingerprint.
- **Detection:** for every key named in more than one place (global xpub + derivation entries, input scope + output scope), collect all fingerprints assigned to it and require they agree; treat an all-zero fingerprint as "unknown" (exempt) rather than a value. Any disagreement is a self-contradiction the parser must refuse before any ownership decision consumes the records.
- **Grep hints:** `global_xpub`, `psbt_global_xpub`, `master_fingerprint`, `xfp`, `fingerprint`
- **Positive evidence required:** cite the reconciliation that compares all fingerprint records naming the same key and refuses on disagreement (with the all-zero exemption).
- **False-positive guard:** an all-zero (unknown) fingerprint is legitimate where a coordinator omits it — do not report the absence of a fingerprint as a contradiction; only a genuine mismatch between two non-zero values is.
- **Precedent:** `confirmed` — psbt_faker TX-24.xpub_fingerprint_mismatch (upstream SeedSigner #1040).
- **Severity floor:** Medium — parser-integrity defect; exploitable where the wrong fingerprint later drives a cosigner-set or ownership decision.

### TX-25 — require a complete UTXO description before accounting or signing
- **Applies to:** single-sig, multisig · **Trigger:** coordinator / PSBT · **model:** binding
- **Shape:** an input carries no usable UTXO data at all: neither `witness_utxo` nor `non_witness_utxo` in a v0 PSBT, or a BIP-370 v2 input missing its `witness_utxo`, or a v2 input that has a `witness_utxo` but no previous txid / output index. With nothing to read the spent amount and outpoint from, fee and ownership are unverifiable — yet the parser proceeds to classify, display and sign.
- **Why every crypto check still passes:** there is no signature over a wrong amount because there is no amount; the defect is that the device signs (or displays a fee for) an input whose value it never established, so any downstream total is built on an unproven figure.
- **Detection:** before accounting or signing, assert each input has a complete UTXO description: v0 requires `witness_utxo` (segwit) or `non_witness_utxo`; v2 requires `witness_utxo` plus the previous outpoint. Refuse an input that lacks it rather than defaulting its amount to zero or skipping it from the totals.
- **Grep hints:** `witness_utxo`, `non_witness_utxo`, `previous_txid`, `output_index`, `prevout`
- **Positive evidence required:** cite the per-input completeness check (and the v2 outpoint requirement) that runs before fee/ownership accounting.
- **False-positive guard:** a taproot-only signer may legitimately omit `non_witness_utxo` because BIP-341 commits all amounts — do not report that as incomplete; the entry is about having *no* usable UTXO description at all.
- **Precedent:** `confirmed` — psbt_faker XTRAS.MISSING_UTXO, XTRAS.MISSING_UTXO_V2, XTRAS.V2_MISSING_PREVOUT.
- **Severity floor:** High — an unprovable input amount makes the displayed fee and every total built on it meaningless.

### TX-26 — hash-bind the UTXO to the chain and reconcile dual forms against each other
- **Applies to:** single-sig, multisig · **Trigger:** coordinator / PSBT · **model:** binding
- **Shape:** an input's UTXO description is present but wrong or unbound: `witness_utxo` and `non_witness_utxo` both supplied yet disagreeing in amount or script; a legacy `non_witness_utxo` whose bytes do not hash to the spent txid (so it describes a different previous transaction); or a legacy P2SH input carrying only a `witness_utxo`, where a legacy signature commits to no amount and the value is therefore unprovable.
- **Why every crypto check still passes:** each field individually parses; nothing cross-checks the two UTXO forms against one another, nor recomputes the previous txid from `non_witness_utxo` and matches it to the outpoint, so a spliced or edited previous transaction is accepted at face value.
- **Detection:** when both UTXO forms are present, require they agree (amount and scriptPubKey for the spent vout); recompute the txid from every `non_witness_utxo` and match it to the input's previous outpoint; refuse a legacy P2SH input that offers only a witness_utxo. Cite each cross-check — presence of a field is not agreement with its sibling or with the chain.
- **Grep hints:** `witness_utxo`, `non_witness_utxo`, `txid`, `hash`, `previous_txid`, `vout`
- **Positive evidence required:** cite the dual-form reconciliation, the prev-tx txid recompute-and-match, and the legacy-P2SH-requires-full-prev-tx rule.
- **False-positive guard:** a segwit v0 input that carries only `witness_utxo` (no `non_witness_utxo`) is the normal BIP-174 shape — TX-26 fires on *disagreement* or an *unbound* prev tx, not on the absence of one form where the other suffices; that absence is TX-03/TX-25 territory.
- **Precedent:** `confirmed` — psbt_faker XTRAS.WITNESS_NONWITNESS_MISMATCH, XTRAS.PREV_TX_TXID_MISMATCH(_V2), XTRAS.LEGACY_P2SH_WITNESS_ONLY (upstream SeedSigner #995/#977).
- **Severity floor:** High — a prev tx that does not hash to its txid is the BIP-143 amount-binding attack: the signed fee differs from the on-chain one.

### TX-27 — refuse structurally-invalid containers before any signing logic runs
- **Applies to:** single-sig, multisig · **Trigger:** coordinator / PSBT · **model:** catalogue-only
- **Shape:** the parser accepts a container that is not a valid PSBT: a global version field set to a value other than 0 or 2 (1 is reserved, 3 undefined); a buffer truncated mid-section; an oversized field (a multi-megabyte `witness_script`) with no allocation cap; a negative output amount; two conflicting records for the same field in one scope; or a non-minimal key-length prefix. It proceeds to interpret the bytes instead of failing closed at parse time.
- **Why every crypto check still passes:** there is nothing to sign yet — the defect is upstream, in accepting malformed input. A parser that partially reads a truncated PSBT, or that treats version 1 as v0, hands later stages a structure whose meaning is undefined, so every downstream "check" runs on garbage.
- **Detection:** at parse time: validate the global version against {0, 2} and refuse anything else; enforce field-size / allocation caps; reject negative amounts; and fail closed (clear error, no partial accept) on a truncated or otherwise malformed buffer. Cite the version check, the size cap, and the fail-closed path.
- **Grep hints:** `tx_version`, `psbt_global_tx_version`, `version`, `witness_script`, `amount`, `parse`
- **Positive evidence required:** cite the version whitelist, the allocation/size cap, the non-negative amount check, and the fail-closed behaviour on malformed input.
- **False-positive guard:** a reference parser that already rejects these (e.g. embit refusing a truncated PSBT or a duplicated key) satisfies the entry — report against the *target's* parser layer, not an external library it does not ship; per FINDING_TEMPLATE the absence finding must be checked at the library layer via deps.py.
- **Precedent:** `confirmed` — psbt_faker XTRAS.DUPLICATE_OUTPOINT(_V2), XTRAS.UNSUPPORTED_PSBT_VERSION(_V2), XTRAS.TRUNCATED_PSBT, XTRAS.HUGE_WITNESS_STACK, XTRAS.NEGATIVE_AMOUNT, ENC-07.duplicate_conflicting_utxo, ENC-08.nonminimal_keylen.
- **Severity floor:** High — a parser that does not fail closed on malformed input is the gateway every other semantic check depends on.

### TX-28 — refuse or show raw any destination that has no address form
- **Applies to:** single-sig, multisig · **Trigger:** coordinator / PSBT · **model:** binding
- **Shape:** an output pays a script that cannot be expressed as a standard address: witness version above one (currently unspendable by anyone, no address encoding), or a bare multisig script with no P2SH/P2WSH wrapper. The device nonetheless classifies it as owned or change and renders it in the change/owned total instead of refusing it or showing the raw script.
- **Why every crypto check still passes:** the output is a valid scriptPubKey; nothing tests that it is *addressable* before deciding ownership, so an unspendable or wrapper-less destination is folded into "your change" and the user believes funds return to a wallet they can actually use.
- **Detection:** before crediting an output as owned/change, confirm its witness version is one the device can address (v0/v1 with a known program) and that multisig outputs are wrapped (P2SH/P2WSH), not bare. Refuse an unaddressable destination as change; at minimum render the raw script and do not label it owned.
- **Grep hints:** `witness_version`, `witver`, `bare_multisig`, `scriptPubKey`, `is_mine`, `change`
- **Positive evidence required:** cite the addressability/witness-version gate that runs before an output is labelled owned or change.
- **False-positive guard:** a standard P2WSH multisig (wrapped) or a v0/v1 native segwit output is addressable and correct — this entry fires only on witver>1 or bare-multisig destinations, not on ordinary wrapped multisig change.
- **Precedent:** `confirmed` — psbt_faker XTRAS.ANYONE_CAN_SPEND_OUTPUT(_V2), XTRAS.BARE_MULTISIG_OUTPUT(_V2).
- **Severity floor:** Medium — mislabelled unspendable change; the funds are not stolen but the user is told they return to a wallet that cannot receive them.

### TX-29 — assert the accounting invariants on-device over the complete output set
- **Applies to:** single-sig, multisig · **Trigger:** coordinator / PSBT · **model:** coverage
- **Shape:** the device displays a fee and totals but never asserts the invariants that make them meaningful: it does not check `sum(inputs) == sum(all outputs) + fee` with `fee >= 0`, so a negative fee (outputs exceed inputs), a sub-dust output, or an absurd fee magnitude (most of the input value going to the miner) all pass and are shown as if legitimate.
- **Why every crypto check still passes:** each amount is a valid integer and the signature covers the bytes; nothing tests that the *relationship* between inputs, outputs and fee is one a real transaction can have, so impossible or extreme accounting is rendered without a sanity gate.
- **Detection:** on-device, over the complete output set (not a host-supplied figure): assert `sum(inputs) == sum(all outputs) + fee` and `fee >= 0`; flag sub-dust outputs; and surface an unusual fee magnitude for explicit confirmation rather than accepting it silently. Cite the invariant assertion — displaying a number is not checking it.
- **Grep hints:** `fee`, `dust`, `sum(`, `inputs`, `outputs`, `amount`
- **Positive evidence required:** cite the on-device invariant assertion (complete-set sum, non-negative fee) and the dust/abnormal-magnitude handling.
- **False-positive guard:** a legitimately high fee the user explicitly confirmed is not a defect — the entry is about the *absence of any invariant check*, not about a particular fee value; a coordinator that constructs transactions may produce unusual fees by design, so judge the signer's gate, not the host's choice (§12 device_role).
- **Precedent:** `confirmed` — psbt_faker XTRAS.NEGATIVE_FEE(_V2), XTRAS.DUST_OUTPUT, XTRAS.HUGE_FEE(_V2).
- **Severity floor:** High — a negative or spliced fee is direct fund loss; the independent invariant (§6) is the strongest positive evidence an output class was not silently dropped.

### TX-30 — gate every key type on the container's own PSBT version
- **Applies to:** single-sig, multisig · **Trigger:** coordinator / PSBT · **model:** binding
- **Shape:** a key type defined only by the other PSBT version is parsed and acted on. In a v0 container: BIP-370 output keys `PSBT_OUT_AMOUNT`/`PSBT_OUT_SCRIPT` (0x03/0x04), `PSBT_IN_SEQUENCE` (0x10), `PSBT_IN_PREVIOUS_TXID`/`PSBT_IN_OUTPUT_INDEX` (0x0e/0x0f), or `PSBT_GLOBAL_FALLBACK_LOCKTIME` (0x03) — none of which the v0 signature commits to, because in v0 all of that lives in the global unsigned tx. In the other direction: a v2 container smuggling a `PSBT_GLOBAL_UNSIGNED_TX` that disagrees with its own scopes, or v2 outpoint fields contradicting the `witness_utxo`. A related shape is an output scope beyond the global tx's vout count, carrying v2 keys for an output that does not exist in the transaction being signed.
- **Why every crypto check still passes:** the container is structurally valid, every field parses, and each key is a real, spec-defined key — just from the version this container is not. Nothing cross-checks key type against the container's version, so a scope the signature never commits to supplies the amount, script, sequence, outpoint or locktime that the device displays, classifies as change, or enforces. The user approves the injected scope; the signature covers the global unsigned tx.
- **Detection:** **look upstream of the PSBT library before concluding the gate is absent.** The refusal is often not in the module that builds the transaction model but in a framing or pre-parse layer that runs on the raw bytes first and rejects the container before the library sees it — a reject-code enum plus a byte-scanner, frequently in its own file (`psbt_framing.py`, `psbt_frame.c`, `container_check`), and visible in the UI as a named refusal screen. Searching only the parser and then the library beneath it is how this entry gets reported as a DEFECT against a target that refuses correctly. Grep the reject/error enum and the transport entry point, not just the model builder. Then: at parse time, gate key types on the global version: in v0 refuse (do not merely ignore) v2-only key types in global, input and output scopes; in v2 refuse `PSBT_GLOBAL_UNSIGNED_TX`. Refuse an output scope index beyond the global tx's vout count. Where both a v2 field and its v0 source exist, the global unsigned tx is authoritative and disagreement is a refusal, not a preference. Cite the version gate — ignoring an out-of-version key is not the same as refusing it, and a field that is ignored by the parser may still be read by display code.
- **Grep hints:** `PSBT_OUT_AMOUNT`, `PSBT_IN_SEQUENCE`, `PSBT_GLOBAL_FALLBACK_LOCKTIME`, `previous_txid`, `output_index`, `unsigned_tx`, `psbt_version`, `0x03`, `0x10`
- **Positive evidence required:** cite the per-scope version gate (the check that rejects a v2-only key type in a v0 container, and `PSBT_GLOBAL_UNSIGNED_TX` in a v2 one) and the vout-count bound on output scopes.
- **False-positive guard:** before reporting a DEFECT, show that no pre-parse layer refuses the container — cite the transport entry point and the reject-code enum you searched, or the grep that found neither. A target can carry a complete refusal (a `WRONG_VERSION_FIELD` reject raised on the raw bytes, surfaced as its own error screen) in a module the parser never mentions, and reporting the parser's silence as the device's silence is the documented miss for this entry. Separately: a parser that carries genuinely *unknown* key types without letting them reach a decision is satisfying TX-16 and is not this entry — TX-30 fires on keys the spec defines for the *other* version. A device that only ever emits and accepts one version, and refuses the other outright at the version field, is correct: cite that refusal rather than reporting a missing per-key gate.
- **Precedent:** `confirmed` — psbt_faker ENC-01.v2_keys_in_v0, ENC-02.v2_sequence_in_v0, ENC-03.v2_keys_hide_change, ENC-04.scope_beyond_tx, ENC-05.v0_tx_in_v2, ENC-06.v2_outpoint_conflict, ENC-09.v2_prevtxid_in_v0, ENC-10.v2_global_locktime_in_v0.
- **Severity floor:** High — ENC-03 makes an attacker's output pose as our change, and ENC-10 shows the user a timelock of height 800,000 while the signature commits to an nLockTime of 0; both are approved-one-thing/signed-another with no cryptographic tell.

### TX-31 — check every input claim against the script the input commits to
- **Applies to:** single-sig, multisig, taproot · **Trigger:** coordinator / PSBT · **model:** binding
- **Shape:** an input's derivation entry names a key the device really derives, so re-deriving the claim succeeds, but the input's scriptPubKey (or its supplied witness/redeem script, already hash-checked) does not spend with that key. In taproot the same shape is an internal-key claim whose supplied `PSBT_IN_TAP_MERKLE_ROOT` does not tweak it into the output key, or a claim whose only appearance is a key in a script-tree leaf.
- **Why every crypto check still passes:** the claimed key is genuinely ours and every hash checks out; the signer simply never asks whether *this coin* is locked to that key. Counting the input as ours anchors change rules and input-side evidence (account prefix, address index) on another party's coin, and lets a decoy satisfy a "this seed can sign" gate.
- **Detection:** after re-deriving each claim, rebuild what the input commits to — single-sig: the scriptPubKey from the derived key; multisig: the key among the committed script's keys; taproot: the output key from the derived internal key tweaked by the supplied merkle root (empty if none). A claim that re-derives but is not committed to must be refused, not merely skipped. Leaf-only taproot claims must be refused unless script-path spends are supported.
- **Grep hints:** `bip32_derivations`, `taproot_bip32_derivations`, `tap_merkle_root`, `taproot_internal_key`, `script_pubkey`, `sign_with`, `can_sign`
- **Positive evidence required:** cite the comparison of each verified input claim with the input's committed script, and the taproot tweak rebuild.
- **False-positive guard:** a claim whose fingerprint is not ours is another party's business (collaborative spends); and an internal-key claim with *no* merkle root supplied, which a script tree may tweak, is an omitted optional field — dropping such a claim is correct, refusing the psbt is not required.
- **Precedent:** `confirmed` — psbt_faker TX-31.decoy_input_claim(_V2), TX-31.taproot_wrong_merkle_root, TX-31.taproot_leaf_only_input; the SeedSigner fork before its 0.8.8 merge dropped decoy claims only from its evidence and compared taproot claims against `PSBT_IN_TAP_INTERNAL_KEY` (fixed upstream in SeedSigner/seedsigner#1060).
- **Severity floor:** High — input-side evidence decides where change is allowed to go; a decoy input moves that decision to the coordinator.

### TX-32 — refuse claims at paths too short for any wallet
- **Applies to:** single-sig, multisig · **Trigger:** coordinator / PSBT · **model:** binding
- **Shape:** a derivation entry claims our master key itself (an empty path) or an input sits at a one-level path such as `m/0`. The key really is ours; no wallet ever receives or spends there.
- **Why every crypto check still passes:** the path re-derives and the signature is valid; libraries such as embit sign an input built on the master key without complaint.
- **Detection:** after re-deriving, refuse an empty path anywhere and a path shorter than branch + index on inputs. Check that the length test runs on the *verified* path, not the claimed one.
- **Grep hints:** `len(path)`, `derivation`, `path_to_str`, `master`, `root`
- **Positive evidence required:** cite the minimum-length check on verified derivation paths.
- **False-positive guard:** a short path on another party's entry is not ours to judge; a deliberately configured single-key "bare" wallet (rare) is a product decision to document, not a parser defect.
- **Precedent:** `confirmed` — psbt_faker TX-32.master_key_claim(_V2), TX-32.one_level_input_claim (fixed upstream in SeedSigner/seedsigner#1060).
- **Severity floor:** Medium — the master key's exposure in a signed input and coins at unscannable paths, not direct theft.

### TX-33 — take change-rule evidence only from inputs that cannot be fabricated or planted
- **Applies to:** single-sig (all script types), multisig (segwit v0) · **Trigger:** coordinator / PSBT · **model:** binding
- **Shape:** the rules that decide where change may go are measured against the inputs — their base paths (account) and address indices. A BIP-143 signature commits only to its own input, so a coordinator can add its own coin and describe it with a witness_utxo that pays one of our keys at a base path or index of its choosing. With witness-only inputs at two of our base paths, change may be allowed at either; with a gap limit measured from the largest input index, one fake input at index 50,000 lets change sit at 9,000 unnoticed. The input does not even have to be fake. Anyone holding the account xpub can derive our keys at any *unhardened* path below it and send real dust there: a genuine coin at `m/84h/0h/0h/7/0/3`, spent next to the wallet's own, puts the base path `m/84h/0h/0h/7` among 'the paths our inputs show', and change to `m/84h/0h/0h/7/1/5` passes. This works on every script type, with every previous transaction supplied.
- **Why every crypto check still passes:** the fabricated input re-derives and its script matches the claim; our signature on it is junk, but the coordinator signs that coin itself, and our genuine inputs' signatures stay valid.
- **Detection:** for segwit v0 single-sig, refuse our inputs at more than one base path unless every one has a hash-checked non_witness_utxo. Measure any change-index bound from evidence a fabrication cannot raise: the smallest relevant input index, or only inputs whose description is proven (non_witness_utxo, or an all-taproot transaction). Check each base path's window against that base path's own inputs. For planted coins, proof that the input exists settles nothing, so look for two further rules. (1) Base path: strip the trailing unhardened levels from each of our inputs' base paths to get the hardened account; if two of our inputs share an account but sit at different base paths, change that goes to an unhardened one must be flagged, naming the path. Comparing the inputs with each other needs no list of standard paths and leaves alone a custom wallet that lives entirely at one odd path. (2) Index: a bound measured from the HIGHEST input index can be raised by adding an input, whether fake or planted, so there must also be one measured from the LOWEST, which adding inputs can only lower.
- **Grep hints:** `gap`, `lookahead`, `max_input_index`, `min(`, `base_path`, `prefix`, `witness_utxo`, `non_witness_utxo`
- **Positive evidence required:** cite the mixed-base-path refusal, what happens when a *genuine* input sits at an unhardened base path below our account, and the source of the index bound (which inputs feed it, and whether it takes the lowest or the highest).
- **False-positive guard:** taproot inputs and inputs with a verified non_witness_utxo cannot be fabricated without invalidating the transaction — but do not mark this entry CLEAN on that alone, since they can still be planted. Hardened levels are out of an xpub holder's reach, so inputs from two hardened accounts are not planted this way, and multi-account spends that carry previous txs (Bitcoin Core's own) are legitimate. A warning, rather than a refusal, for a wide window is a defensible UX choice — judge whether the silent range is bounded. BIP-45 multisig has an honest unhardened level in its base path.
- **Precedent:** `confirmed` — psbt_faker TX-33.mixed_base_paths(_V2) (refused upstream since SeedSigner/seedsigner#1073); TX-33.fake_input_stretches_gap (fabricated input on the receive branch) is accepted silently by SeedSigner 0.8.8 and was by its fork until the fork measured the gap limit per branch (2026-11-30), which now refuses it; TX-33.fake_change_input_stretches_gap moves the fabricated input onto the change branch and is still accepted silently by both — closing it needs the change branch's index from an input that cannot be fabricated; TX-33.mixed_base_paths_with_prev_txs is the negative control. Planted coins: TX-33.dust_licenses_odd_change_path and _taproot (base path), TX-33.dust_change_input_stretches_gap_far and TX-33.fake_change_input_stretches_gap_far (index; a bound from the lowest input index flags both); negatives: TX-33.custom_base_path_control (a wallet wholly at one odd path) and TX-33.dust_spent_normal_change_control (dust spent, change to the normal path).
- **Severity floor:** High — the coordinator picks a destination the user's wallet never scans; recovery needs a manual rescan, and a ransom-style "pay to learn the path" is possible.

### TX-34 — report the most serious finding, not the first
- **Applies to:** single-sig, multisig · **Trigger:** coordinator / PSBT · **model:** catalogue-only
- **Shape:** checks run in a fixed order and the first failure is what the user sees. Some early checks grade their findings mild (an unsignable false input claim, a malformed annotation); some later checks catch attacks (an output that claims our key and pays someone else). A psbt carrying both shows the mild screen.
- **Why every crypto check still passes:** the transaction is refused either way, so tests that only assert "refused" pass; the defect is in what the user is told — a user shown "transaction problem" retries with another coordinator export instead of treating the coordinator as compromised.
- **Detection:** list the refusal severities in parse order. If a mild finding can be raised before an attack-grade check runs, the code must hold mild findings until the attack checks complete (and must not let a held finding weaken those checks).
- **Grep hints:** `raise`, `held`, `RejectCode`, `severity`, `DireWarning`, `Warning`
- **Positive evidence required:** cite where milder findings are deferred, or show that every attack-grade check runs before any mild refusal.
- **False-positive guard:** a check whose later counterpart depends on data the mild finding invalidated (e.g. change rules that need the discarded input) may legitimately report the mild finding; say which.
- **Precedent:** `confirmed` — psbt_faker TX-34.attack_masked_by_input_claim(_V2): the SeedSigner fork before its 0.8.8 merge reported the input claim; upstream's held findings (SeedSigner/seedsigner#1060) report the attack.
- **Severity floor:** Medium — no funds move, but the user's threat assessment is chosen by the attacker.

### TX-35 — prove a multisig descriptor against the inputs before it judges change
- **Applies to:** multisig · **Trigger:** coordinator / PSBT / descriptor import · **model:** binding
- **Shape:** the user loads a descriptor mid-flow (QR, card, file) to verify multisig change, and the signer accepts any descriptor that derives the change output. A compromised coordinator shows the user a descriptor holding the user's real key alongside the attacker's cosigners, and builds the "change" from it; or it supplies `multi()` / a non-`/{0,1}/*` form so ordering or branch can be swapped.
- **Why every crypto check still passes:** the descriptor contains our key (passing TX-05), the change output genuinely derives from it, and our key is genuinely in the script. Only the inputs — which a forged descriptor cannot derive — tell the wallets apart.
- **Detection:** when a descriptor arrives, first refuse unsupported forms (not sortedmulti, keys not ending `/{0,1}/*`), then require that it derives every input this seed owns, and only then compare change outputs. Check *every* entry path into the parser that accepts a descriptor (pre-loaded state, re-parse, card import), not just the scan path; a mismatch must not offer "skip verification" as an equal choice.
- **Grep hints:** `descriptor.owns`, `multisig_descriptor`, `verify_multisig`, `sortedmulti`, `is_sorted`, `allowed_derivation`
- **Positive evidence required:** cite the input-first descriptor check on each path a descriptor can enter, and the form check.
- **False-positive guard:** another party's inputs in a collaborative spend are not the descriptor's to derive; an honest multi() wallet refused as unsupported is a product limitation, not a defect.
- **Precedent:** `confirmed` — the SeedSigner fork before its 0.8.8 merge labelled a forged-descriptor lookalike output as the user's change (regression test `test__verify_multisig_descriptor__refuses_a_forged_descriptor`); upstream verifies on arrival since SeedSigner/seedsigner#1087.
- **Severity floor:** Critical — change paid to an attacker-controlled quorum is displayed as verified own change.

### TX-36 — make ownership and policy steps fail closed, and never crash on valid input
- **Applies to:** single-sig, multisig · **Trigger:** coordinator / PSBT · **model:** catalogue-only
- **Shape:** two mirror-image faults in the same steps. Fail-open: a bare `except` around cosigner resolution or policy parsing turns an internal bug, a hardened index or a mixed-path script into "no cosigners supplied", and the check it guards degrades silently. Fail-crash: an unguarded parse (e.g. calling a multisig parser on every output's witness/redeem script) raises on honest transactions with a timelocked or non-multisig script, so the signer cannot sign ordinary payments and refuses malicious ones only by accident.
- **Why every crypto check still passes:** nothing is mis-signed; the defence either never runs or runs on degraded data, and crash-on-input is usually mistaken for "refused".
- **Detection:** for every `try` in an ownership/policy step, list what it catches — it should catch exactly the "optional data absent" conditions and nothing else. Feed the parser outputs with a CLTV/CSV witness script, a stray non-multisig redeem script, and a bare-multisig scriptPubKey, and an INPUT locked by a non-multisig witness script paying a P2WSH address with no script supplied: each must parse or be refused with a reason, never raise.
- **Grep hints:** `except:`, `except Exception`, `_parse_multisig`, `Not a multisig script`, `ValueError`, `get_policy`, `cosigners`
- **Positive evidence required:** cite the narrowed exception types and the guarded script parse.
- **False-positive guard:** a top-level handler that turns unexpected exceptions into a refusal screen is defence in depth, not this entry — the entry is about the inner step that decides ownership.
- **Precedent:** `confirmed` — SeedSigner upstream 0.8.8 raises `ValueError("Not a multisig script")` from `_get_policy` on psbt_faker NORMAL-2_wrapped, TX-20.cltv_time, TX-20.cltv_height, TX-20.csv_relative and XTRAS.NESTED_CHANGE_NO_REDEEM (all honest); the mirror case is XTRAS.TIMELOCK_SCRIPT_INPUT, an honest spend FROM a non-multisig P2WSH, where 'same script type as the inputs, so maybe change' led a parser to read a script that a payee's address never comes with; and the fork's pre-0.8.8 `_get_policy` swallowed every exception in cosigner resolution.
- **Severity floor:** Medium — denial of service on honest transactions, or a silently disabled check.

---

## §11 Required output format (`audit-notes/tx-semantics.md`)

> **This skeleton is the schema.** Keep every table valid GFM — header row **plus** a `|---|` delimiter row.

**All 36 entries must appear in `## Applicability`.** Entry blocks are written **only for applicable entries**. **This pass writes no findings** — defects become `TXL-01…TXL-nn` leads for the deep dives. Leads are `TXL-*`, never `E-*`: that namespace already belongs to the entropy pass and both artifacts are read together.

**A `CLEAN` verdict is a claim that must be paid for.** For any entry you mark `CLEAN`, the validator requires: a `positive_evidence` citation that resolves against the pinned tree; a `reference_provenance` of `V-DEVICE`/`V-DERIVED`/`V-USER` **or** a cited `promotion`; `domain: total` or an enumerated `partial` with its economic effect; a verbatim quote bound to the decision site; and, where §8 lists a residual gap for that entry, a statement of how your evidence excludes it. Absence of a found exploit is not evidence of absence.

**`UNVERIFIED` is not an escape hatch.** It must name the missing artifact. A run that marks most applicable entries `UNVERIFIED` while the relevant code is present and readable is a failed run, not a cautious one.

**Two keys make the reader do the work that severity depends on** (§3 rule 5):

- **`attacker_capability:`** — what the attacker must be able to *compute or supply* to reach this, measured against the baseline of a coordinator holding the account xpub. If the answer is "something only the xprv holder could produce", the attack is unreachable and the entry is not a DEFECT at that severity, however wrong the code looks. Writing this line is what separates the non-hardened path splice (computable, silent success) from the hardened one (not computable, safe abort), and what stops an identifier the attacker already holds — a fingerprint, an account number — from being recorded as a promotion.
- **`failure_direction:`** — does the flaw make the device **under-warn** (accept or bless something it should question — the direction that loses funds) or **over-warn** (reject or flag something legitimate — a usability defect)? State it explicitly. A check that only ever fails *closed* cannot be the mechanism of a theft, and a defect written up in the wrong direction sends the fix at the wrong target.

Where the exploit needs the attacker to find a colliding or lookalike value — a truncated address, a similar amount — **state the work required**. Seven leading and seven trailing bech32 characters is ~70 bits; that is not an attack, it is a compounding factor for some other defect, and should be filed as one.

````markdown
# Transaction Semantics (binding & coverage): <target>
- Commit: <40-char sha>  Date: <YYYY-MM-DD>  Origin: <remote url>  Module: <A-E>

## Applicability
| TX id | Applies | Basis | Evidence |
|---|---|---|---|
| TX-01 | yes | psbt-parser-present | src/psbt_parser.py:112 |
| TX-09 | no | absent | tokens[taproot, p2tr, bip341, schnorr] — 0 hits |

## Decision inventory
| # | Decision | Site file:line | Subject | Reference | Ref provenance | Promotion | Domain | Verdict |
|---|---|---|---|---|---|---|---|---|
| D-01 | change-is-mine | src/psbt_views.py:410 | output scriptpubkey | address derived from wallet_path | V-PSBT | none | total | DEFECT |

## Entry detail
<One '### Entry TX-nn' block per APPLICABLE entry. Every key required; use
'none found' where nothing exists. A fenced verbatim quote inside the block is
safe and is checked byte-for-byte against the pinned tree.>

### Entry TX-01 — change-path binding
- verdict: DEFECT
- decision_site: src/psbt_views.py:410
- subject: change output scriptpubkey
- reference: address derived from request-supplied wallet_path
- reference_provenance: V-PSBT
- promotion: none
- promotion_site: none found
- domain: total
- domain_escapes: none found
- positive_evidence: none found
- residual_gap_excluded: n/a — verdict is DEFECT
- attacker_capability: coordinator holds the account xpub (baseline) — it can compute every non-hardened descendant address, so it can build a matching output at m/44'/0'/0'/127/1/0; it cannot compute a hardened variant
- failure_direction: under-warns — the device shows a verified "Your Change" for an output the wallet will never rescan
- false_positive_guard: device is a signer, not a coordinator
- severity_floor: High
- lead: TXL-01

```python src/psbt_views.py:386-390
<verbatim lines from the pinned tree>
```

## Defects observed
| TX id | Catalogue definition (verbatim) | Site file:line | Status | Principle | Severity floor | Lead |
|---|---|---|---|---|---|---|

## Open leads for Phase 3
| Lead | Question to resolve | Files to open | Why it matters |
|---|---|---|---|
| TXL-01 | … | … | … |

## Contested design choices
| TX-Q id | Observation | Site file:line | Positions |
|---|---|---|---|

## Unresolved / missing artifacts

## Verdict block
```json
{"target":"<repo>","commit":"<40-char sha>","commit_date":"<YYYY-MM-DD>",
 "device_role":"signer|coordinator|watch-only|both",
 "psbt_versions":["v0"],"script_types":["p2wpkh","p2wsh"],
 "applicable":["TX-01"],"not_applicable":["TX-09"],
 "clean":[],"defect":["TX-01"],"unverified":[],
 "decisions_inventoried":12,"unbound_decisions":["src/psbt_views.py:410"],
 "leads":["TXL-01"],"contested":[],"unresolved":[]}
```
````

---

## §12 Mitigating factors — downgrade and annotate, never silently drop

**This audit is consumed by a human reviewer or a more capable agent, so a false positive is cheap and a miss is not.** These guards therefore do *not* tell you to stay silent. Each names a factor that, **where you have confirmed it applies to this target**, reduces a finding to `Info` — and you must say so, citing the evidence that the factor holds.

The distinction that matters: **over-reporting is fine, mis-describing is not.** "Truncated address display; mitigated — the flow routes unconditionally to a full-address view at `views/x.py:179`, severity Info" is useful to a reviewer. "Address display truncated (High)" when a mandatory full view exists wastes their time and costs the whole report credibility. State what you verified and what you inferred.

Downgrade to `Info` with the mitigation cited (do not drop):

- **A coordinator legitimately holds `V-HOST` references.** Specter Desktop, Sparrow and similar *construct* transactions — that is their job. The binding rule applies to the component that **authorizes**. Set `device_role` accordingly and judge a coordinator on whether it gives the signer what the signer needs, not on whether it trusts its own input.
- **Watch-only targets** authorize nothing; most entries are N/A with that reason.
- **A `SIGHASH_ALL`-only signer** cannot have a TX-08 defect.
- **Truncated display with a working full-view drill-down** is not TX-10.
- **`sortedmulti` key reordering** is BIP-67 behaving correctly, not TX-13.
- **Taproot-only signers** are not exposed to TX-03 or TX-07.
- **RFC 6979 deterministic nonces** are correct and out of scope here — that is P-16 and the entropy pass.
- **A contested design choice is not a defect.** See §15 — report as OBSERVATION, ceiling Info.

**Reachability is part of the claim.** Before writing DEFECT, state the path that REACHES the code: the guard three lines up, the caller that only runs under a test flag, the screen the flow always routes through next. A real run reported a Mersenne-Twister call whose seeding line sits behind `if self.rand_seed is not None`, three lines below a source comment reading "ONLY USED BY THE SCREENSHOT GENERATOR". The quote was accurate; the reachability was not checked. Report it if you are unsure — but say which it is.

---

## §13 Principle and sweep mapping

| Entries | Principle | Sweeps |
|---|---|---|
| `TX-01`, `TX-02`, `TX-03`, `TX-04`, `TX-05`, `TX-09`, `TX-10`, `TX-11`, `TX-12`, `TX-13`, `TX-15`, `TX-19`, `TX-20`, `TX-21`, `TX-23`, `TX-25`, `TX-26`, `TX-28`, `TX-29`, `TX-31`, `TX-34`, `TX-35` | **P-18** transaction & display integrity | SW-18 |
| `TX-06`, `TX-14`, `TX-17`, `TX-18`, `TX-32`, `TX-33` | **P-17** HD & seed standards | SW-17 |
| `TX-07`, `TX-08` | **P-16** cryptographic primitive misuse | SW-16 |
| `TX-16`, `TX-22`, `TX-24`, `TX-27`, `TX-30`, `TX-36` | **P-23** parser & interface surface | SW-23 |
| `TX-GAP` | whichever principle the described shape violates — **state it explicitly in the row**; `TX-GAP` never maps by default | the sweep for that principle |

**No new principle or sweep family is introduced by this file.** See `ex-js-18` for the host-side PSBT BAD/GOOD contrast, `ex-java-16` for host-supplied nonce material, and `ex-c-23` for the air-gap parser surface.

---

## §14 Standards & precedent

| Area | Reference | Confidence |
|---|---|---|
| PSBT structure and the Updater trust model | BIP-174; BIP-370 (v2, `TX_MODIFIABLE` signer rules) | confirmed |
| PSBTv2 lock-time resolution | BIP-370 'Determining Lock Time' (`PSBT_IN_REQUIRED_TIME_LOCKTIME`, `PSBT_IN_REQUIRED_HEIGHT_LOCKTIME`, `PSBT_GLOBAL_FALLBACK_LOCKTIME`) | confirmed |
| Sighash algorithms | BIP-143 (segwit v0, incl. the `SIGHASH_SINGLE` index-overflow footnote); BIP-341/342 (taproot, commits all input amounts and scriptPubKeys) | confirmed |
| Derivation standards | BIP-32/44/49/84/86; BIP-388 wallet policies; BIP-129 BSMS | confirmed |
| Address encoding | BIP-350 (bech32m for witness v1+) | confirmed |
| Multisig key ordering | BIP-67 (`sortedmulti`) | confirmed |
| Timelock semantics | BIP-65 (CLTV), BIP-68 (relative lock-time / `nSequence`), BIP-112 (CSV), BIP-125 (opt-in RBF) | confirmed |
| Segwit fee-overpayment attack | Saleem Rashid, 2020-03-03; fixed Trezor 1.9.1 / 2.3.1; affected all vendors, fixes differed | confirmed |
| Mixed-input change theft | Marko Bencun (Shift), 2019-10-01; Trezor Model T fixed 2.1.8 | confirmed |
| Multisig xpub substitution | Hugo Nguyen (Nunchuk) + benma (Shift) to Coinkite 2020-11-07; Coldcard fixed 3.2.1 | confirmed |
| Keypath ransom | Ledger LSB-004; Coldcard fixed 3.0.2; BitBox01 fixed 2019 | confirmed |
| Address-display evasion | EthClipper (arXiv 2108.14004) — demonstrated on EVM, principle chain-agnostic | inferred |

**Citation warning — do not repeat this error.** Multiple SEO and AI-generated crypto blogs claim **CVE-2025-29774** is a Bitcoin "Phantom Signature Attack" involving SIGHASH_SINGLE multisig theft. **This is false.** CVE-2025-29774 is an XML-signature-verification bypass in the `xml-crypto` npm library, unrelated to Bitcoin. TX-07 is sourced to the BIP-143 footnote and Bitcoin Core's `SignatureHash()` instead. Verify any CVE before citing it; a fabricated reference poisons every report that inherits it.

**Citation discipline:** verify clause numbers against the current revision before quoting. Cite the document plus the named mechanism rather than an unverified section number.

---

## §15 Contested design choices (`TX-Q1` … `TX-Q6`)

These are **genuinely unsettled between vendors**. Report them as an `OBSERVATION` carrying the `TX-Qn` id, with a **severity ceiling of Info**. Reporting a contested choice as a defect is itself an error — it burns reviewer trust and buries the real findings.

| id | Question | Competing positions |
|---|---|---|
| `TX-Q1` | How strict should change-path heuristics be? | Warn-and-allow (Coldcard's overridable "troublesome change") vs hard-reject. Whether a dismissible warning counts as a control is itself contested |
| `TX-Q2` | Should non-default sighash flags ever be signable on a consumer device? | Default-reject-with-opt-in (Ledger) vs never vs needed for PayJoin/collaborative flows |
| `TX-Q3` | What must descriptor registration bind, and for how long? | BIP-388 wallet policies vs BIP-129 BSMS differ on encryption, token exchange and what persists. Whether a device may derive change from an unregistered coordinator-supplied descriptor at all is contested |
| `TX-Q4` | Hardened notation and per-node paths in policies | `h` vs `'` acceptance; Trezor forbids per-node paths in multisig change and receive; policy-string malleability is acknowledged as unresolved |
| `TX-Q5` | Is requiring the full previous transaction for segwit inputs the right long-term answer? | Trezor's always-require (which breaks BIP-174's recommendation) vs Coldcard's opt-in vs relying on taproot's commitment and deprecating v0 fee validation |
| `TX-Q6` | How should batched/partial signing be surfaced? | Refuse to partially sign what cannot be fully accounted (preventing signature splicing) vs support flexible multi-round flows |
