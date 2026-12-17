#!/usr/bin/env python3
"""Build scorecard/items.json: labelled real defects from the June-October 2026
hardening commits of the audited wallets (checkouts in $WALLET_TARGETS_DIR,
or --targets).

Sources, both independent reviews of the same commits:
  - the codex review's interpretation groups (interpretations.tsv + its ledger)
  - the second review (security-hardening-report-2026-10-23.md), for the fixes
    codex did not adjudicate; those are listed in SUPPLEMENT below in our words.

Each item is one defect (or one tightly related cluster) with its fix commits,
the pre-fix commit, the files the fix changed, a category from TAXONOMY, a
severity, and where the label came from. Git is only read.

    python build_items.py [--codex DIR] [--targets /path/to/targets]
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import subprocess
from pathlib import Path

csv.field_size_limit(10**9)
HERE = Path(__file__).resolve().parent

TAXONOMY = {
    "tx-bitcoin": "Bitcoin transaction semantics, policy and accounting",
    "tx-other-chains": "Signing semantics for non-Bitcoin chains (EVM, Solana, Cosmos, ...)",
    "display-integrity": "What the user sees differs from what is signed or true",
    "security-claims": "A screen or document claims a security property the code does not deliver",
    "review-sign-binding": "The approved object can change, or be re-parsed, before signing",
    "session-workflow-mode": "Sessions, concurrent workflows, duress/decoy/temporary modes, stale authorization",
    "authz-pin": "PIN, 2FA, consent and authorization gates",
    "fail-open": "A check exists but decides nothing: assert-only, ignored result, missing return, stub, inverted compare",
    "entropy": "Entropy sources, health, mixing and seed generation",
    "secret-lifetime": "Secrets left in memory, logs or storage",
    "memory-safety": "Native bounds, overflow and lifetime defects",
    "parser-resource": "Parser strictness and resource exhaustion on hostile input",
    "hostile-peripheral": "Responses from a secure element, co-processor, card or radio trusted without checks",
    "isolation": "Kernel, syscall, secure-monitor, IPC and task isolation",
    "crypto-protocol": "Primitive misuse, side channels, curve and nonce handling, secure channels",
    "derivation-identity": "Seed, passphrase and derivation correctness (the right wallet)",
    "persisted-state": "Stored settings, backups, migrations and restore trust",
    "boot-update": "Bootloader, firmware update and anti-rollback",
    "release-supply-chain": "Release signing, verification tooling and build supply chain",
    "attack-surface": "Interfaces, radios and debug paths left enabled",
}

# First match wins; checked against the review's interpretation text.
RULES = [
    ("security-claims", r"misleading verification|explain that an encrypted backup|false claim|security plan"),
    ("review-sign-binding", r"staged|time-of-check|between review and signing|carry checked|substitut(ed|ion) upload|write counter|lease"),
    ("isolation", r"secure-monitor|syscall|smcall|unprivileged|ipc|task ids|kernel"),
    ("session-workflow-mode", r"duress|delta mode|temporary wallet|serialize hww|session|workflow|reconnect|lockscreen|race"),
    ("tx-other-chains", r"eip-?712|ethereum|evm|solana|tendermint|cosmos|thorchain|mayachain|binance|eos|ripple|monero|zcash|pczt|liquid|asset summar|arweave|avalanche|tron|stellar|canton|cardano|erc-?20|eip7702|nip44|eip1581|chain id|sui|ton\b"),
    ("release-supply-chain", r"release|reproducib|ci/|ci |secret scanner|gpg|supply-chain|build hashes|compiler image|polyfill|signing flow|docs?/build|ant xml"),
    ("boot-update", r"firmware header|bootloader|anti-rollback|downgrade|secure version|firmware-upgrade|update state|image bounds|fit/rootfs|monotonic counter|firmware length|firmware writes"),
    ("entropy", r"entropy|rng|random|dice|drbg|noise"),
    ("hostile-peripheral", r"secure-element response|optiga|nrf|t=1|smartcard|misbehaving card|wireless coprocessor|co-processor|atecc"),
    ("crypto-protocol", r"constant-time|blind|invalid-curve|curve|low-order|nonce|schnorr|musig|authenticated encryption|chacha|aes|certificate|challenge|secure channel|scv2|ecdh|tweak|side.?channel"),
    ("secret-lifetime", r"zeroiz|wipe|erase|residu|scrub|secret cop|cleanup|clear|log"),
    ("fail-open", r"fail closed|fail-open|fallible|explicit|ignored|assert"),
    ("authz-pin", r"pin|2fa|permission|authoriz|lockout|login|advancedmode|confirmation"),
    ("tx-bitcoin", r"psbt|change|utxo|input amount|fee|sighash|multisig|cosigner|op_return|locktime|taproot|wallet-policy|descriptor|segwit|outpoint|bip21|bip322|silent-payment|prevout|replacement"),
    ("display-integrity", r"display|review|render|truncat|glyph|utf-?8|text|escape"),
    ("derivation-identity", r"passphrase|mnemonic|seed length|derivation|slip39|codex32|bip39"),
    ("persisted-state", r"stor|settings|backup|restore|migration|persist|corrupt"),
    ("parser-resource", r"bound|recursion|exhaust|resource|parse|parsing|cbor|qr|ur\b|bbqr|fragment|json|limit"),
    ("memory-safety", r"buffer|overflow|out-of-bounds|lifetime|uninitiali|memory-safety|heap|stack"),
    ("attack-surface", r"disable|reset|radio|wi-fi|usb|interface|exposed"),
]

# Corrections after reading the groups (codex group number -> category).
OVERRIDES = {
    3: "crypto-protocol", 5: "secret-lifetime", 6: "session-workflow-mode", 7: "display-integrity",
    8: "memory-safety", 9: "display-integrity", 11: "parser-resource", 12: "entropy",
    13: "review-sign-binding", 14: "memory-safety", 15: "attack-surface", 16: "review-sign-binding",
    17: "review-sign-binding", 18: "review-sign-binding", 19: "memory-safety", 20: "boot-update",
    23: "crypto-protocol", 24: "parser-resource", 26: "tx-bitcoin", 27: "tx-bitcoin",
    28: "session-workflow-mode", 29: "secret-lifetime", 30: "session-workflow-mode",
    31: "session-workflow-mode", 32: "parser-resource", 33: "display-integrity",
    34: "authz-pin", 35: "derivation-identity", 36: "session-workflow-mode", 38: "authz-pin",
    39: "memory-safety", 41: "parser-resource", 43: "tx-bitcoin", 44: "persisted-state",
    45: "fail-open", 46: "memory-safety", 47: "boot-update", 48: "fail-open", 50: "authz-pin",
    51: "secret-lifetime", 53: "memory-safety", 54: "parser-resource", 55: "display-integrity",
    56: "boot-update", 57: "attack-surface", 58: "parser-resource", 60: "memory-safety",
    61: "secret-lifetime", 62: "memory-safety", 63: "hostile-peripheral", 64: "crypto-protocol",
    71: "secret-lifetime", 74: "tx-bitcoin", 75: "display-integrity", 77: "release-supply-chain",
    78: "entropy", 80: "attack-surface", 85: "session-workflow-mode", 86: "parser-resource",
    88: "parser-resource", 89: "persisted-state", 90: "release-supply-chain", 94: "boot-update",
    95: "memory-safety", 96: "derivation-identity", 97: "display-integrity", 98: "persisted-state",
    100: "tx-bitcoin", 103: "crypto-protocol", 104: "crypto-protocol", 105: "crypto-protocol",
    106: "secret-lifetime", 107: "parser-resource", 108: "crypto-protocol", 112: "release-supply-chain",
    113: "release-supply-chain", 114: "authz-pin", 118: "parser-resource", 119: "attack-surface",
    120: "boot-update", 125: "authz-pin", 126: "crypto-protocol", 128: "tx-other-chains",
    130: "isolation", 131: "isolation", 132: "hostile-peripheral", 133: "hostile-peripheral",
    134: "hostile-peripheral", 135: "memory-safety", 136: "isolation", 137: "boot-update",
    138: "crypto-protocol", 139: "crypto-protocol", 140: "entropy", 145: "authz-pin",
    146: "memory-safety", 148: "secret-lifetime", 149: "persisted-state", 151: "parser-resource",
    152: "authz-pin", 153: "release-supply-chain", 154: "security-claims", 155: "parser-resource",
    156: "memory-safety", 157: "parser-resource", 158: "memory-safety", 159: "parser-resource",
    160: "memory-safety", 161: "tx-bitcoin", 162: "memory-safety", 163: "memory-safety",
    164: "memory-safety", 165: "entropy", 166: "crypto-protocol", 167: "parser-resource",
    168: "crypto-protocol", 169: "memory-safety", 170: "secret-lifetime", 171: "memory-safety",
    2: "tx-bitcoin", 4: "parser-resource", 10: "parser-resource", 68: "display-integrity",
    72: "tx-other-chains", 73: "tx-other-chains", 82: "tx-other-chains", 83: "tx-other-chains",
    92: "tx-bitcoin", 117: "tx-bitcoin", 121: "release-supply-chain", 127: "crypto-protocol",
    129: "attack-surface", 141: "tx-bitcoin", 147: "review-sign-binding", 150: "entropy",
}

# Severity from the second review's grading where it gave one (codex grades none).
SEVERITY_OVERRIDES = {
    16: "critical", 19: "critical", 20: "critical", 102: "critical", 108: "critical", 126: "critical",
    17: "high", 28: "high", 30: "high", 38: "high", 50: "high", 68: "high", 69: "high", 70: "high",
    92: "medium", 121: "low", 129: "medium", 105: "high", 103: "high", 104: "high",
}

# Commits a review classed as fixes that are not: coldcard 542dcd32 is titled
# "revert SSSP bypass PIN login" and removes a guard (by design; see REGRESSIONS).
NOT_FIXES = {"542dcd32"}

# Not defects: plans, a mis-titled diff, a documented limitation, a policy history.
EXCLUDE = {59: "planning documents, not implemented controls", 66: "diff does not change the digest",
           110: "documented limitation, not a fix", 109: "factory-reset policy history, not a fix"}

HIGH = r"bypass|key recovery|fund|theft|stack overflow|heap over|rce\b|signature verification|2fa|toctou|time-of-check|substitut|forg|hidden|hide|conceal|fail-open|unsigned|downgrade|wrong wallet|private key"
LOW = r"denial-of-service|\bdos\b|exhaust|crash|abort|panic|cpu|resource|reproducib|docs|ci "

# Fixes the second review found that codex did not adjudicate (or got wrong).
# (id, project, commit prefixes, category, severity, title in our words)
SUPPLEMENT = [
    ("trezor-monero-sweep-alias", "trezor-firmware", ["11c2dedfdb", "18507cfc19"], "tx-other-chains", "high",
     "Monero sweep: a host could alias the exempted change address onto a paying output, making funds unspendable"),
    ("trezor-ble-frame-underflow", "trezor-firmware", ["57ed7d9473"], "memory-safety", "high",
     "BLE write thread: a frame shorter than the address prefix underflowed into a ~64 KB memcpy from a 254-byte buffer"),
    ("trezor-nrf-auth-zero-frame", "trezor-firmware", ["a3fd85a0e6"], "hostile-peripheral", "high",
     "nRF service callbacks: a zero-length frame could mark auth data valid with a zeroed MAC (boot-gating auth)"),
    ("trezor-nrf-spi-bounds", "trezor-firmware", ["18cfaccbe5", "c1b9a5beb9", "fd866b0aa0", "11d1d414ef"],
     "hostile-peripheral", "medium", "SPI frames between MCU and nRF trusted their claimed lengths in both directions"),
    ("trezor-translations-underflow", "trezor-firmware", ["fa008a3bc6"], "memory-safety", "medium",
     "Translations blob offset validation underflowed and could approve out-of-bounds slices"),
    ("trezor-eth-staking-chainid", "trezor-firmware", ["7241477826", "b41173f31c"], "tx-other-chains", "high",
     "ETH unstake/claim: chain id not pinned and msg.value not forced to zero (cross-chain replay)"),
    ("trezor-erc20-swap-value", "trezor-firmware", ["eefd32c3cf"], "tx-other-chains", "medium",
     "SLIP-24 ERC-20 swaps accepted a non-zero ETH value"),
    ("trezor-solana-counts-assert", "trezor-firmware", ["5c7fde0c38"], "fail-open", "high",
     "Solana account counts were only asserted, so release builds could show a writable signer as read-only"),
    ("trezor-approot-downgrade", "trezor-firmware", ["4a9cf168a3"], "boot-update", "medium",
     "A signed app-root packet could be replayed to restore an older external applet"),
    ("trezor-protobuf-keys", "trezor-firmware", ["e05fcc98a8", "e1c22f5874"], "parser-resource", "medium",
     "Protobuf decoder accepted malformed field keys and uvarints that do not fit u64"),
    ("trezor-insecure-prng-guards", "trezor-firmware", ["16e23d3439", "4f8f458601", "99b9edadd5"], "entropy", "medium",
     "Nothing stopped the insecure rand fallback linking into production, and strong-RNG failure did not halt"),
    ("trezor-consteq-rework", "trezor-firmware", ["09864cb2dd"], "crypto-protocol", "medium",
     "Ad-hoc memcmp of secrets (tags, checksums, PIN/config) instead of a hardened constant-time compare"),
    ("jade-genesis-no-return", "Jade", ["56e130b0"], "fail-open", "high",
     "PSET genesis mismatch set an error message but signing continued (cross-network signing)"),
    ("jade-only-if-silent-flag", "Jade", ["76d26502"], "fail-open", "high",
     "|| instead of && in the only_if_silent check guarding master-blinding-key exposure"),
    ("jade-asset-precision-oob", "Jade", ["fd0f625d"], "memory-safety", "medium",
     "Host asset precision stored unbounded and used to index a 9-entry table"),
    ("jade-error-fallthroughs", "Jade", ["7fb5e90e", "1d0ff454", "5e9b791e", "b467fb5a"], "fail-open", "medium",
     "Error paths that logged and continued: handshake-key store, descriptor check, QR export, fmemopen"),
    ("kern-pin-init-ignored", "Kern", ["ea66257"], "fail-open", "critical",
     "pin_init() result ignored: a failed init booted a PIN-protected device past its PIN gate"),
    ("kern-network-switch-passphrase", "Kern", ["5ef4db5"], "derivation-identity", "high",
     "Switching mainnet/testnet silently dropped the BIP39 passphrase and opened the wrong wallet"),
    ("kern-descriptor-reload", "Kern", ["093fc40"], "persisted-state", "medium",
     "Descriptor registry not reloaded after key replacement, though ownership checks depend on it"),
    ("bitbox02-atecc-lengths", "bitbox02-firmware", ["4a5929d86"], "hostile-peripheral", "medium",
     "ATECC response counts trusted, driving CRC/length logic over out-of-bounds data"),
    ("bitbox02-rtt-production", "bitbox02-firmware", ["14fb98611"], "attack-surface", "medium",
     "RTT debug channel allowed in production builds"),
    ("bitbox02-backup-fields", "bitbox02-firmware", ["1b828ff4f", "7e8cdb5f2"], "persisted-state", "low",
     "Malformed backup fields and non-printable legacy device names accepted"),
    ("bitbox02-antiklepto-host", "bitbox02-firmware", ["a7283ae10", "52d72f419"], "crypto-protocol", "medium",
     "Host library did not validate anti-klepto signatures or require anti-klepto firmware"),
    ("coldcard-se1-nonce-reuse", "coldcard-firmware", ["4e7755b5"], "crypto-protocol", "high",
     "SE1 check nonce reused the PIN digest, so the check value reused its keystream"),
    ("coldcard-usb-kbd-password", "coldcard-firmware", ["627ca44f"], "attack-surface", "low",
     "USB keyboard password typing possible while the user had USB disabled"),
    ("coldcard-wif-dup-restart", "coldcard-firmware", ["8a9e8e35"], "persisted-state", "low",
     "WIF duplicate detection broken after restart"),
    ("keepkey-solana-cu-fee", "keepkey-firmware", ["02ed403d"], "tx-other-chains", "medium",
     "Solana fee screen assumed the compute-unit cap and overstated the fee up to 7x"),
    ("keepkey-idle-clock-race", "keepkey-firmware", ["9c94ac54"], "session-workflow-mode", "low",
     "Idle-clock update raced the button ISR, delaying auto-lock"),
    ("keepkey-715-review", "keepkey-firmware", ["421dc78f"], "session-workflow-mode", "medium",
     "U2F presence on press only, gameable deferred auto-lock, THORChain router not pinned per chain"),
    ("keystone3-sui-stub", "keystone3-firmware", ["7842e4321"], "fail-open", "critical",
     "SUI request validation returned success before any check ran"),
    ("keystone3-ton-first-message", "keystone3-firmware", ["3bb83d975"], "tx-other-chains", "high",
     "TON review showed only messages[0]; further transfers were hidden"),
    ("keystone3-dice-rolls", "keystone3-firmware", ["7bc4d7d8d"], "entropy", "medium",
     "Dice-roll entropy accepted far fewer rolls than a 256-bit seed needs"),
    ("keystone3-qr-batch-preflight", "keystone3-firmware", ["0e3f42326"], "review-sign-binding", "medium",
     "QR batch display path skipped the batch preflight the signing path relies on"),
    ("keystone3-se-pages-reuse", "keystone3-firmware", ["11ed27b30"], "secret-lifetime", "medium",
     "Secure-element pages holding RSA primes reused"),
    ("keystone3-lock-race", "keystone3-firmware", ["4bc897981"], "session-workflow-mode", "medium",
     "Lock-screen password/fingerprint unlock race"),
    ("kiss-noise-source-off", "kiss-signer", ["43a9e24f"], "entropy", "high",
     "Bootloader left the noise source off, so esp_fill_random was pseudo-random"),
    ("kiss-segwit-fee-underreport", "kiss-signer", ["85f390da"], "tx-bitcoin", "high",
     "Two-session segwit attack: the fee shown could be lower than the fee paid"),
    ("kiss-dice-judged", "kiss-signer", ["e4ab703b"], "entropy", "medium",
     "Dice seeds accepted on roll count alone, with no pattern or entropy judgement"),
    ("kiss-verify-hides-address", "kiss-signer", ["ed5ef6c3"], "display-integrity", "high",
     "Verify screen hid address and fee when flagged; UR decoder heap over-read"),
    ("kiss-duress-door-timing", "kiss-signer", ["cc77aa0d"], "session-workflow-mode", "high",
     "Only the decoy door waited 900 ms, so timing revealed which wallet opened"),
    ("kiss-caution-orphan-screen", "kiss-signer", ["cd3dbb3b"], "display-integrity", "medium",
     "Acknowledging a caution orphaned the verify screen, which a stale transaction later uncovered"),
    ("kiss-i18n-stack-smash", "kiss-signer", ["7c221bdd"], "memory-safety", "medium",
     "Stack overflow in Cyrillic translation buffers"),
    ("kiss-external-review-round", "kiss-signer", ["5d9c1930"], "crypto-protocol", "high",
     "Premature erase, BIP375 k-order, BIP341 sighash byte and NVS wipe residue"),
    ("kiss-unsigned-release-lane", "kiss-signer", ["240f31d8", "622767ab"], "release-supply-chain", "high",
     "Encrypted lane shipped unsigned images with verification on; SHA256SUMS format defeated sha256sum -c"),
    ("kiss-duress-unreachable", "kiss-signer", ["b4ad58dc", "46a63905"], "session-workflow-mode", "medium",
     "Configured duress gesture unreachable, or its setup silently skipped"),
    ("kiss-staged-storage-cancel", "kiss-signer", ["1c6d40fe"], "persisted-state", "medium",
     "Cancelled restore left the staged storage mode for the next setup"),
    ("kiss-security-plan-backwards", "kiss-signer", ["f3418c07"], "security-claims", "medium",
     "Published security plan described the duress gestures backwards"),
    ("kiss-wipe-tool-offset", "kiss-signer", ["7f9166ce"], "release-supply-chain", "medium",
     "Wipe-verification tool read a stale NVS offset and reported erased while words remained"),
    ("satochip-signmessage-chunk", "satochip", ["81654cb"], "crypto-protocol", "high",
     "signMessage chunk size unvalidated: the signature could cover stale APDU buffer bytes"),
    ("satochip-default-pin", "satochip", ["2344385", "c539384"], "authz-pin", "medium",
     "Public default PIN 'Muscle00'; PUK unblock burned a PUK try on every attempt"),
    ("seedsigner-p2pkh-verify", None, ["493f211f"], "tx-bitcoin", "high",
     "Legacy P2PKH single-sig address verification and derivation were wrong"),
    ("seedsigner-cleartext-pin-log", None, ["91771279"], "secret-lifetime", "medium",
     "Cleartext PIN and pairing password printed to the console"),
    ("seedsigner-cached-pin-card", None, ["abb476f6"], "authz-pin", "high",
     "Cached PIN sent to an unconfirmed card UID"),
    ("seedsigner-foreign-wordlist", None, ["d98ab2d3"], "derivation-identity", "medium",
     "A foreign-language mnemonic was silently mis-decoded"),
    ("seedsigner-seed-not-persisted", None, ["551cf66f"], "persisted-state", "medium",
     "A newly created seed was never persisted"),
    ("seedsigner-keycard-pubkey-import", None, ["99936131"], "derivation-identity", "medium",
     "Keycard seed import passed a public key, corrupting non-hardened derivations"),
    ("seedsigner-wildcard-addresses", None, ["76f12c94"], "display-integrity", "medium",
     "SeedKeeper descriptor wildcards not normalized, so receive and change showed identical addresses"),
    ("krux-cif-overflow", "krux", ["8090ac73"], "memory-safety", "medium",
     "Oversized CIF camera frame overflowed a 48 KB scratch buffer"),
    ("krux-negative-amount", "krux", ["c7e48ae1"], "display-integrity", "low",
     "Negative amounts rendered wrongly by format_btc"),
    ("leek-xpub-stack", "leek-btc-signer", ["fb770e2"], "memory-safety", "low",
     "xpub export overflowed the UI task stack and rebooted the board"),
]

# Defects INTRODUCED by a commit and still present at the reviewed HEAD.
# (id, project, commit prefix, category, severity, title)
#
# coldcard 542dcd32 was listed here until 2026-11-02 and is by design. It reverts
# the loop that made the SSSP second prompt demand a secret-loading PIN, but a
# bypass-PIN session keys settings with the zero key (nvstore.set_key), so its
# sssp_spending_policy('en', set_value=False) never reaches the master-keyed
# policy, and the next real login re-hobbles. The revert's own tests assert the
# empty-wallet landing. Two of three diff reviews and a hand check agree.
REGRESSIONS = []


def git(repo, *a):
    return subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "protocol.allow=never",
                           "-C", str(repo), *a], capture_output=True, text=True,
                          encoding="utf-8", errors="replace")


SKIP = re.compile(r"(^|/)(tests?|testing|fixtures?|docs?|\.github)/|\.(md|txt|po|pot|svg|png|lock)$|CHANGELOG")


def changed_files(repo, cid):
    out = git(repo, "diff", "--name-only", f"{cid}^1", cid).stdout.split()
    return [f for f in out if not SKIP.search(f)][:40]


def resolve(repo, short):
    r = git(repo, "rev-parse", "--verify", "--quiet", f"{short}^{{commit}}")
    return r.stdout.strip() or None


def date_of(repo, cid):
    return git(repo, "show", "-s", "--format=%cI", cid).stdout.strip()


def severity_of(text):
    t = text.lower()
    if re.search(HIGH, t):
        return "high"
    if re.search(LOW, t):
        return "low"
    return "medium"


def category_of(text):
    t = text.lower()
    for cat, pat in RULES:
        if re.search(pat, t):
            return cat
    return "parser-resource"


def item_from(repo, iid, project, shorts, category, severity, title, source, kind="fix", notes=""):
    fixes = []
    for s in shorts:
        cid = resolve(repo, s)
        if cid:
            msg = git(repo, "show", "-s", "--format=%B", cid).stdout.strip()
            msg = re.sub(r"\n?(Co-Authored-By|Signed-off-by|Change-Id):.*", "", msg).strip()
            fixes.append({"commit": cid, "date": date_of(repo, cid), "message": msg[:900]})
    if not fixes:
        return None
    fixes.sort(key=lambda f: f["date"])
    first = fixes[0]["commit"]
    pre = git(repo, "rev-parse", f"{first}^1").stdout.strip()
    files = sorted({f for x in fixes for f in changed_files(repo, x["commit"])})
    return {"id": iid, "project": project, "kind": kind, "category": category,
            "severity": severity, "title": title, "fix_commits": fixes,
            "pre_fix_commit": pre if kind == "fix" else None,
            "introduced_by": first if kind == "regression" else None,
            "files": files, "source": source, "notes": notes}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--codex", default=os.environ.get("ATLAS_CODEX_DIR", "codex-review"))
    ap.add_argument("--targets", default=os.environ.get("WALLET_TARGETS_DIR", "targets"))
    ap.add_argument("--out", default=str(HERE / "items.json"))
    a = ap.parse_args()
    targets = Path(a.targets)
    groups = list(csv.DictReader(open(f"{a.codex}/interpretations.tsv", encoding="utf-8"), delimiter="\t"))
    items, skipped = [], []
    for gi, g in enumerate(groups, 1):
        if gi in EXCLUDE:
            skipped.append((gi, EXCLUDE[gi]))
            continue
        loc = g["repository"]
        project = loc.split("__")[0]
        repo = targets / Path(*loc.split("__"))
        if not (repo / ".git").exists() and not (repo / ".git").is_file():
            skipped.append((gi, f"no checkout at {repo}"))
            continue
        text = g["interpretation"]
        cat = OVERRIDES.get(gi) or category_of(text)
        sev = SEVERITY_OVERRIDES.get(gi) or severity_of(text)
        component = None if loc == project else loc.split("__", 1)[1].replace("__", "/")
        # One item per fix commit: a group often bundles unrelated fixes, and an
        # audit that found one of them must not score the same as one that found
        # all or none. Cherry-picks (same subject) collapse into one item.
        by_subject = {}
        for c in [c.strip() for c in g["commits"].split(",") if c.strip()]:
            if any(c.startswith(x) for x in NOT_FIXES):
                continue
            cid = resolve(repo, c)
            if not cid:
                continue
            subj = git(repo, "show", "-s", "--format=%s", cid).stdout.strip()
            if subj.lower().startswith("merge"):
                continue
            by_subject.setdefault(re.sub(r"\W+", " ", subj.lower()).strip(), []).append((c, subj))
        if not by_subject:
            skipped.append((gi, "commits not resolvable"))
            continue
        for k, (key, commits) in enumerate(sorted(by_subject.items(), key=lambda kv: kv[1][0][0])):
            suffix = "" if len(by_subject) == 1 else chr(ord("a") + k) if k < 26 else str(k)
            it = item_from(repo, f"codex-{gi:03d}{suffix}", project, [c for c, _s in commits],
                           cat, sev, commits[0][1], {"review": "codex", "group": gi},
                           notes=(f"dependency: {component}. " if component else "")
                           + f"group context: {text[:400]}")
            if it:
                it["component"] = component
                items.append(it)
    for iid, project, shorts, cat, sev, title in SUPPLEMENT:
        cands = [project] if project else ["seedsigner-shieldsigner", "seedsigner-stock"]
        it = None
        for p in cands:
            it = item_from(targets / p, iid, p, shorts, cat, sev, title, {"review": "second"})
            if it:
                break
        (items.append(it) if it else skipped.append((iid, "commits not resolvable")))
    for iid, project, short, cat, sev, title in REGRESSIONS:
        it = item_from(targets / project, iid, project, [short], cat, sev, title,
                       {"review": "second", "corrects": "codex group 34 read this revert as a fix"},
                       kind="regression")
        if it:
            items.append(it)
    doc = {"version": 1, "taxonomy": TAXONOMY,
           "severity_weights": {"critical": 8, "high": 4, "medium": 2, "low": 1},
           "generated_from": ["codex interpretations (171 groups)", "second review supplement",
                              "regressions"],
           "items": items, "skipped": skipped}
    Path(a.out).write_text(json.dumps(doc, indent=1), encoding="utf-8")
    from collections import Counter
    print(len(items), "items;", len(skipped), "skipped")
    print(Counter(i["category"] for i in items).most_common())
    print(Counter(i["severity"] for i in items))


if __name__ == "__main__":
    main()
