# Remaining batch labelling report

Repository: crypto-wallet-audit-skill

Completed: b007 and b012-b048 (38 batches). Labels use input order and chunks of at most 75 rows. b048 is unsplit; all other requested batches use part1 and part2.

Read atlas/LABELLING.md and atlas/work/rules_digest.md in full before labelling. Used rationale, subject, code_files and lang; did not run git show. Wrote only under atlas/labels/.

Total rows: 5569. Chunks: 75. Low-confidence rows: 55. Rows with shape other: 174. Distinct verbatim new_shape proposals: 55.

| Coverage | Rows |
| --- | ---: |
| covered | 2249 |
| partial | 2510 |
| gap | 766 |
| out-of-scope | 44 |

## Calibration pilot: b012

2 chunks, 150 rows, 11 shape-other rows. Coverage: 51 covered, 75 partial, 21 gap, 3 out-of-scope.

## Validation

Every batch passed input/output row counts, JSON parsing, exact 13-field schema, position-matched full commit SHA, ASCII, mechanism/avoid length limits, legal category and category-specific shape, legal coverage and detection values, specific named rule references for covered rows, sweep consistency, required weakening kinds, and new_shape presence for shape other. Duplicate-SHA category/shape/coverage conflicts were reconciled.

## Per-batch completion

| Batch | Chunks | Rows | Covered | Partial | Gap | Out-of-scope | Other | Low |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| b007 | 2 | 150 | 77 | 67 | 6 | 0 | 5 | 0 |
| b012 | 2 | 150 | 51 | 75 | 21 | 3 | 11 | 5 |
| b013 | 2 | 150 | 49 | 64 | 37 | 0 | 3 | 3 |
| b014 | 2 | 150 | 66 | 44 | 39 | 1 | 1 | 6 |
| b015 | 2 | 150 | 79 | 47 | 23 | 1 | 7 | 1 |
| b016 | 2 | 150 | 58 | 66 | 25 | 1 | 18 | 1 |
| b017 | 2 | 150 | 73 | 58 | 18 | 1 | 4 | 5 |
| b018 | 2 | 150 | 42 | 61 | 47 | 0 | 11 | 2 |
| b019 | 2 | 150 | 66 | 68 | 16 | 0 | 10 | 0 |
| b020 | 2 | 150 | 62 | 54 | 32 | 2 | 7 | 0 |
| b021 | 2 | 150 | 97 | 45 | 7 | 1 | 1 | 0 |
| b022 | 2 | 150 | 77 | 68 | 4 | 1 | 6 | 0 |
| b023 | 2 | 150 | 50 | 80 | 15 | 5 | 5 | 1 |
| b024 | 2 | 150 | 41 | 78 | 24 | 7 | 8 | 1 |
| b025 | 2 | 150 | 61 | 74 | 14 | 1 | 9 | 6 |
| b026 | 2 | 150 | 69 | 73 | 7 | 1 | 5 | 2 |
| b027 | 2 | 150 | 61 | 77 | 12 | 0 | 0 | 3 |
| b028 | 2 | 150 | 66 | 77 | 7 | 0 | 2 | 0 |
| b029 | 2 | 150 | 59 | 80 | 10 | 1 | 1 | 0 |
| b030 | 2 | 150 | 69 | 75 | 5 | 1 | 4 | 2 |
| b031 | 2 | 150 | 61 | 70 | 19 | 0 | 6 | 0 |
| b032 | 2 | 150 | 72 | 66 | 12 | 0 | 0 | 0 |
| b033 | 2 | 150 | 70 | 65 | 15 | 0 | 2 | 0 |
| b034 | 2 | 150 | 57 | 57 | 36 | 0 | 11 | 0 |
| b035 | 2 | 150 | 71 | 57 | 22 | 0 | 5 | 0 |
| b036 | 2 | 150 | 49 | 70 | 31 | 0 | 3 | 0 |
| b037 | 2 | 150 | 53 | 72 | 23 | 2 | 4 | 1 |
| b038 | 2 | 150 | 59 | 62 | 26 | 3 | 0 | 1 |
| b039 | 2 | 150 | 60 | 71 | 18 | 1 | 5 | 1 |
| b040 | 2 | 150 | 49 | 85 | 12 | 4 | 4 | 1 |
| b041 | 2 | 150 | 49 | 84 | 15 | 2 | 0 | 1 |
| b042 | 2 | 150 | 57 | 72 | 21 | 0 | 0 | 3 |
| b043 | 2 | 150 | 47 | 83 | 17 | 3 | 1 | 1 |
| b044 | 2 | 150 | 51 | 69 | 29 | 1 | 1 | 1 |
| b045 | 2 | 150 | 58 | 73 | 18 | 1 | 4 | 1 |
| b046 | 2 | 150 | 58 | 59 | 33 | 0 | 3 | 0 |
| b047 | 2 | 150 | 52 | 58 | 40 | 0 | 6 | 5 |
| b048 | 1 | 19 | 3 | 6 | 10 | 0 | 1 | 1 |

## All low-confidence rows

| Batch | Input row | Commit | Category | Coverage |
| --- | ---: | --- | --- | --- |
| b012 | 40 | ef7c58cf8ff2a2f5fb23886a4d0f3c7084b43197 | memory-safety | partial |
| b012 | 48 | 54805459464f1aaebd499a609cab04fc35349dc0 | memory-safety | partial |
| b012 | 53 | e1d098dfd5212ca4167714855149e36927c9b368 | memory-safety | partial |
| b012 | 54 | c0b3f258323600a83cdc7db50134d99cd4c0a246 | release-supply-chain | partial |
| b012 | 60 | dc92c215f6a0fe50ba109b61e8cb5a1eb536cf2e | boot-update | partial |
| b013 | 134 | 9b189a908e91683b6d5749fb94f06182a0ebb9bd | review-sign-binding | partial |
| b013 | 138 | bd72d4141d289948e6d239a2147d5a2ba99a3fe1 | tx-bitcoin | partial |
| b013 | 145 | e0e6761fcf95139085fd066dfd01cbbd696e7e79 | authz-pin | partial |
| b014 | 70 | 2d2153baa05e80b30f04898a248bd244bf9fc202 | tx-other-chains | gap |
| b014 | 72 | 7be96a7802e8c005812f1ceb91b4fb801dc38e27 | display-integrity | covered |
| b014 | 74 | b0abf99b7eddd8a6399c7063c42fc60068d99944 | display-integrity | covered |
| b014 | 104 | d5469f8b9fcb298abd9ea954f6a52d08d5f7b19e | tx-other-chains | gap |
| b014 | 115 | 7e68784a3a5ca891a1bb22b50945c982b607f84b | display-integrity | covered |
| b014 | 116 | ae9ce4c0a3474a037157ff8088a742113e29993a | tx-other-chains | gap |
| b015 | 94 | 3fc793ce450c5e4f01c5b0c6782613b0cc60d771 | secret-lifetime | partial |
| b016 | 48 | e7f4d92fbb4261dd5c48f0922e5c617ec2967c5b | session-workflow-mode | gap |
| b017 | 1 | 25b2fcdeb8bdae765f1b8c9025d8a83400c19683 | attack-surface | partial |
| b017 | 45 | 76c336939db6fe012f52f267f99a9127ce9ab092 | parser-resource | partial |
| b017 | 57 | 0e307df488fa68606b8bf8d0921f171c63c63738 | persisted-state | gap |
| b017 | 148 | f8db6726259836444be6b217a8a5bf50e8ee4683 | tx-bitcoin | partial |
| b017 | 150 | 2d23f0aae73e3e1a35367a97f2c4239375bb0055 | parser-resource | covered |
| b018 | 93 | 7fdb07d393328eb3ac4191ced4ed7c9e12c0503d | tx-other-chains | gap |
| b018 | 103 | ae4d2cad1d7b90e76244e935854f4ae746f7c22e | display-integrity | partial |
| b023 | 102 | b7a14dbf6a35fd033ccc3843937f21abf13a93e6 | persisted-state | gap |
| b024 | 135 | 7bb5fb6b7d8ffc165c63a3c64b7e519f5d24a64a | memory-safety | covered |
| b025 | 10 | 9fe930b4a2c261a5c7d44405aa047668ff708116 | tx-bitcoin | partial |
| b025 | 20 | 4a60c88debb1ca7f1f3d9ca8ab9453b8f6c2e01f | tx-bitcoin | partial |
| b025 | 21 | 619528dcfb850b33ca4247d88637204dd9c2517c | tx-bitcoin | partial |
| b025 | 24 | 96b0979ab61fe42ea176a4a32b1e7ef73fb9bd90 | tx-bitcoin | partial |
| b025 | 113 | 6adafdecfc9bcbc23d41d2e9f19b4bd34a2ee33c | entropy | partial |
| b025 | 114 | e60a3c33bc9ea7aed37ba4b3463ffd74dfaa5a20 | entropy | partial |
| b026 | 85 | 66c0f670f89b7c4caa2d7f2c6b1b408010177119 | parser-resource | covered |
| b026 | 91 | 6e3a5d8f64e97a8bfd4a9b20a0157e27324659ad | authz-pin | partial |
| b027 | 117 | f857fce920cf9489546f61a9776499687d78c216 | crypto-protocol | covered |
| b027 | 121 | 83caecdaa9da0e1fc3337a3597d4ae0129ea5164 | crypto-protocol | covered |
| b027 | 125 | 040ef81b3ee762d400360c2946008b072550e856 | parser-resource | covered |
| b030 | 11 | 1a1fa0409d737a18406a683b1f1826c37ee2ad0a | crypto-protocol | partial |
| b030 | 81 | 5315f490a0612ed86efc35d7ccbb23de94c4f8ff | crypto-protocol | partial |
| b037 | 1 | 64584e271c2f7febe714131bd8e334496602af68 | tx-bitcoin | partial |
| b038 | 138 | 181fd1c6013d9ffdb11f11cd1aabaaa897845148 | tx-bitcoin | partial |
| b039 | 140 | 88a9574e57809d7631cfe78f765299b30278d6f1 | crypto-protocol | partial |
| b040 | 104 | d334b920732b7269618e2269df1cf31d15ef22e0 | boot-update | partial |
| b041 | 73 | ad73e41080bab2b10b325336ccc00dd355ccc39e | session-workflow-mode | gap |
| b042 | 77 | 50b57d6ce370e628123ac176bf420392ff1810e2 | session-workflow-mode | gap |
| b042 | 83 | 023bfb23d8637e24e146642ebf628876394fa8d5 | persisted-state | gap |
| b042 | 143 | edae5ae8700a5637aa529d8db2f86ea2083f3166 | memory-safety | partial |
| b043 | 37 | 5782cb9e5437b44743de4f70129cb335d14c36ab | physical-hardware | partial |
| b044 | 115 | e0cdde38fa527f60457c149752c7984894e46a50 | tx-other-chains | gap |
| b045 | 121 | a7832552574171f593a5a5be9087c91461c6139f | secret-lifetime | partial |
| b047 | 20 | ee17cccd8b25a034451499b900d40e5b95ae492a | tx-other-chains | gap |
| b047 | 32 | 228cfd6b82212cd278004cc50296168d7ed554c8 | tx-bitcoin | partial |
| b047 | 139 | 11ea5156f91ca77f318874b9423e61d2cb04b00b | tx-other-chains | gap |
| b047 | 145 | 9fa22b8edd334accdafbe992f145a334a7b1a4ac | tx-other-chains | gap |
| b047 | 149 | 76c5831b83f4f60ceb68cc9b26409b730979a461 | tx-other-chains | gap |
| b048 | 11 | 2958d15bf09f555d0d3cd46175b7e35851425657 | tx-bitcoin | partial |

## All new_shape proposals, verbatim

Distinct full strings are listed once; wording variants with the same slug are retained. Locations identify every row using that exact proposal.

input-script-binding: A claimed input derivation is not checked against the script of the output actually being spent.

Locations: b007:1, b037:27

recursion-depth: Host-controlled recursive policy structures exhaust the call stack without a depth limit.

Locations: b007:3

display-remanence: Sensitive display contents remain observable after a workflow or boot transition.

Locations: b007:47

credential-display-leak: Authentication entry reveals secret characters through visible hints or UI feedback.

Locations: b007:94, b016:49, b016:51, b019:113, b019:114, b019:116, b019:118, b019:120, b019:121, b020:93, b024:116

shoulder-surfing-exposure: Secret display workflows expose complete credentials without protective reveal behavior.

Locations: b007:108, b023:3, b023:47, b023:49, b023:50, b023:105, b024:16, b024:106

format-string: Untrusted format strings or variadic format mismatches can disclose or corrupt native memory.

Locations: b012:16, b012:17, b012:18, b012:20, b019:125, b047:84

evm-address-checksum: Ethereum address presentation omits or miscomputes the chain's address checksum.

Locations: b012:21, b046:118, b046:121, b047:14

pointer-type-mismatch: Pointer casts hide incompatible resource types and unsafe native accesses.

Locations: b012:24

demo-mode-spend-policy: Demonstration mode permits real external spending unless explicitly restricted.

Locations: b012:30, b012:84

hash-serialization-width: Compiler-dependent field widths change the transaction hash or signing preimage.

Locations: b012:35, b012:44

optional-signing-field-default: Missing optional request fields leave zero or stale values in the signed transaction.

Locations: b012:104

stable-device-fingerprint: External interfaces disclose immutable hardware identifiers that permit persistent tracking.

Locations: b013:3

plaintext-recovery-entry: A protected recovery workflow accepts plaintext seed words through a host-visible input channel.

Locations: b013:30

message-prefix-serialization: Message-signing prefixes or lengths are encoded incorrectly or selected without a valid coin header.

Locations: b013:95

undefined-return-value: A non-void native function omits a return value, leaving callers with undefined results.

Locations: b014:126, b015:48, b016:130, b020:12

signing-preimage-serialization: Transaction fields are encoded or hashed incorrectly when constructing the signing preimage.

Locations: b015:31, b015:33, b015:64, b015:114, b015:138, b017:18, b020:132, b025:10, b025:21, b025:24, b025:69, b025:70, b048:11

type-confusion: Shared or incorrectly typed native storage is interpreted as an incompatible object.

Locations: b015:76, b016:91, b016:92, b016:95, b016:107, b020:29

credential-policy-weak: Credential setup accepts inputs that bypass required length or format restrictions.

Locations: b016:5, b016:31, b022:7

allocator-boundary: Hostile-input processing uses memory allocation without a clearly bounded ownership domain.

Locations: b016:30

uninitialized-pointer: Native code writes through a pointer without initialized valid backing storage.

Locations: b016:36, b018:65, b018:67

resource-leak: Repeated hostile-input workflows retain allocations and eventually exhaust memory.

Locations: b016:84, b016:85, b016:87, b016:89, b016:105, b016:106, b016:108, b017:147, b018:89, b018:108, b018:122, b019:70, b020:38, b022:18

message-signing-payload: Message-signing code alters or incorrectly parses the payload before hashing it.

Locations: b017:148, b017:149, b019:123

derivation-standard-implementation: A key-derivation mode lacks a dedicated standards-conformant implementation.

Locations: b018:1, b018:9, b018:19, b019:35, b020:119, b020:124

import-authentication: Persisted imported data is accepted without verifying its required origin signature.

Locations: b018:24, b018:37, b018:62

unaligned-access: Native code performs typed accesses without satisfying the required alignment.

Locations: b021:54

dust-output-policy: Output validation uses an incorrect minimum relay dust threshold.

Locations: b022:66

watchdog-recovery: Runtime hangs or allocation exhaustion lack an enforced watchdog recovery path.

Locations: b022:139, b022:149, b022:150

kdf-cost-bound: Untrusted KDF iteration parameters exceed supported encoding or computational limits.

Locations: b024:5, b024:7

address-legibility: Address presentation lacks visual grouping or contrast needed for reliable human comparison.

Locations: b024:17, b025:9, b025:13, b025:55

credential-length-disclosure: Secret entry and preview interfaces expose the length of passwords or encryption keys.

Locations: b024:29

raw-hash-message-signing: A message-signing interface signs opaque transaction-like digests without contextual warning.

Locations: b024:47

message-signature-encoding: Message or possession-proof signatures use the wrong recovery metadata or wire encoding.

Locations: b025:56

keyslot-context-clobber: Shared key objects are overwritten by another signing context or scratch nonce.

Locations: b026:37, b026:50, b026:55

display-remanence: Sensitive pixels remain visible after a workflow or process terminates.

Locations: b026:102, b028:46, b030:130

automatic-secret-display: Seed creation displays a transferable secret without a separate reveal action.

Locations: b026:104

automatic-secret-display: Loaded secret credentials are exposed without a separate reveal action.

Locations: b028:42

message-hash-encoding: Message-signing preimages encode lengths or domain fields incorrectly.

Locations: b029:66

signing-preimage-alias: Output serialization overwrites message bytes before their signing hash is computed.

Locations: b030:17

retry-delay-enforcement: Authentication retry delays can be bypassed or do not follow the intended backoff policy.

Locations: b030:59, b035:55

credential-display-leak: Secret credential entry is exposed by visible terminal or screen feedback.

Locations: b030:94

alignment-fault: Native typed accesses violate alignment requirements and fault or invoke undefined behavior.

Locations: b031:59, b031:60, b031:61, b031:139, b034:57, b035:50, b035:95

format-string: Untrusted format directives disclose or corrupt native memory through variadic formatting.

Locations: b031:143, b031:147

amount-quantization: Floating-point parsing or conversion changes exact amounts passed to transaction signing.

Locations: b033:4

authenticator-counter-state: Authentication signature counters are lost, disabled or restored incorrectly, weakening clone detection.

Locations: b033:117, b035:17, b035:86, b036:31, b036:87

chain-address-checksum: Account address presentation omits or miscomputes its chain-specific checksum.

Locations: b034:43, b034:44, b034:49, b034:58, b034:59, b034:63

automatic-secret-display: Seed-generation internals are exposed without the required backup workflow.

Locations: b034:111, b034:112, b034:113, b034:114

protocol-security-status: A protocol response asserts a user-verification property that the authenticator does not enforce.

Locations: b036:39

credential-length-ceiling: Authentication unnecessarily limits PIN or wipe-code length and reduces usable credential entropy.

Locations: b037:88, b037:89, b037:91

secret-display-exposure: Secret values are shown without an explicit policy to minimize their visible exposure.

Locations: b039:67, b039:68, b039:90, b039:91, b039:92, b043:133

predictable-code-layout: Predictable native code or metadata placement weakens memory-layout hardening.

Locations: b040:77

memory-region-overlap: Incorrect fixed-region boundaries overlap code, storage or sensitive memory.

Locations: b040:113, b040:142, b040:147

credential-length-leak: Protocol field lengths reveal secret credential length unless padded.

Locations: b044:136

allocation-leak: Failure paths leak per-request allocations until hostile traffic exhausts memory.

Locations: b045:11, b045:80, b045:81

shamir-share-validation: Non-SLIP39 secret sharing accepts inconsistent share lengths or reconstruction parameters.

Locations: b045:147, b046:105

allocation-leak: Repeated malformed requests retain allocated memory because cleanup is skipped.

Locations: b047:136, b047:137, b047:143, b047:147

