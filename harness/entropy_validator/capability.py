"""Capability probe: the applicability floor for the transaction-semantics pass.

The agent decides which TX entries apply, but it may not shrink the set below
what the code visibly contains. This module scans the pinned worktree for
literal tokens and returns the entries that are therefore *forced applicable*.

Marking a forced entry N/A is TXA-NA-CONTRADICTED, quoted with the hit.

Deliberately literal substring matching, never regex: the agent writes absence
claims in ripgrep syntax and the validator evaluates them in Python, so a regex
flavour mismatch would silently pass a false absence claim. Short tokens in
an absence claim must also stand as their own word (see _word_hit).
"""

from __future__ import annotations

from dataclasses import dataclass, field

#: token -> entries forced applicable when the token appears anywhere in the tree.
PROBES: dict[str, tuple[str, ...]] = {
    "psbt": ("TX-01", "TX-02", "TX-10", "TX-15", "TX-16"),
    "partiallysignedtransaction": ("TX-01", "TX-02", "TX-10", "TX-15", "TX-16"),
    "taproot": ("TX-06", "TX-09", "TX-18"),
    "p2tr": ("TX-06", "TX-09", "TX-18"),
    "bip341": ("TX-06", "TX-09", "TX-18"),
    "schnorr": ("TX-09",),
    "multisig": ("TX-05", "TX-13", "TX-21"),
    "descriptor": ("TX-05", "TX-13"),
    "cosigner": ("TX-05", "TX-13"),
    "sortedmulti": ("TX-05", "TX-13"),
    "sighash": ("TX-07", "TX-08"),
    "bech32": ("TX-11",),
    "tx_modifiable": ("TX-12",),
    # global version field must be validated against {0, 2} (TX-27) and re-locked (TX-12)
    "psbt_global_tx_version": ("TX-12", "TX-27"),
    "tx_version": ("TX-27",),
    # unaddressable destinations — witness version above one, or bare multisig (TX-28)
    "witness_version": ("TX-28",),
    "bare_multisig": ("TX-28",),
    "coin_type": ("TX-14", "TX-18"),
    "testnet": ("TX-14",),
    "gap_limit": ("TX-17",),
    "witness_utxo": ("TX-03", "TX-25", "TX-26", "TX-29"),
    "non_witness_utxo": ("TX-03", "TX-25", "TX-26", "TX-29"),
    # previous outpoint / prev-tx handling — completeness (TX-25) and hash-binding (TX-26)
    "previous_txid": ("TX-25", "TX-26"),
    "prevout": ("TX-25", "TX-26"),
    "op_return": ("TX-02",),
    "is_change": ("TX-01", "TX-04", "TX-21"),
    # a derivation entry naming our fingerprint must be re-derived and compared (TX-23)
    "bip32_derivation": ("TX-01", "TX-16", "TX-21", "TX-22", "TX-23"),
    # fingerprint records that must reconcile with each other (TX-24) and our own (TX-23)
    "master_fingerprint": ("TX-23", "TX-24"),
    "global_xpub": ("TX-24",),
    "psbt_global_xpub": ("TX-24",),
    # transaction-level time-deferral (nLockTime / BIP-68 nSequence) — TX-19
    "nlocktime": ("TX-19",),
    "nsequence": ("TX-19",),
    "sequence_locktime": ("TX-19",),
    "bip68": ("TX-19",),
    # PSBTv2 per-input / global lock-time fields (BIP-370 'Determining Lock Time') — TX-19
    "required_time_locktime": ("TX-19",),
    "required_height_locktime": ("TX-19",),
    "fallback_locktime": ("TX-19",),
    # script-level fund lock (CLTV / CSV) — TX-20
    "checklocktimeverify": ("TX-20",),
    "checksequenceverify": ("TX-20",),
    "op_cltv": ("TX-20",),
    "op_csv": ("TX-20",),
    "cltv": ("TX-20",),
    "bip65": ("TX-20",),
    "bip112": ("TX-20",),
}

#: A target with none of these has no signing surface at all; the whole pass
#: may legitimately be skipped.
SIGNING_SURFACE = ("psbt", "sighash", "witness_utxo", "partiallysignedtransaction",
                   "bip32_derivation", "signtransaction", "sign_tx")

#: Paths whose hits do not count — docs, tests and translation catalogues
#: describe rather than implement. Translations matter: a UI string mentioning
#: "multisig" would otherwise force an entry applicable and hand the auditor a
#: .pot line as its evidence. The probe is a floor, so it rests on code only;
#: the agent may still mark such an entry applicable on its own judgement.
#: matched against any path SEGMENT, so a top-level 'docs/' is caught as well
#: as a nested 'src/docs/' (a leading-slash substring would miss the former).
EXCLUDE_DIRS = ("test", "tests", "docs", "doc", "examples", "fixtures",
                "l10n", "locale", "locales", "translations")
#: matched as a substring of the whole relative path
EXCLUDE_PARTS = ("test_", "_test.")
#: matched against the file suffix
EXCLUDE_SUFFIX = (".md", ".rst", ".txt", ".pot", ".po", ".json", ".lock",
                  ".pdf", ".png", ".jpg", ".svg", ".bin", ".so", ".a")

MAX_BYTES = 2_000_000


@dataclass
class Capability:
    forced: dict[str, list[str]] = field(default_factory=dict)   # TX id -> [hits]
    tokens_seen: dict[str, str] = field(default_factory=dict)    # token -> first hit
    has_signing_surface: bool = False

    @property
    def forced_ids(self) -> set[str]:
        return set(self.forced)


def _countable(rel: str) -> bool:
    low = rel.lower()
    segments = low.split("/")
    if any(seg in EXCLUDE_DIRS for seg in segments[:-1]):
        return False
    if any(part in low for part in EXCLUDE_PARTS):
        return False
    return not any(low.endswith(sfx) for sfx in EXCLUDE_SUFFIX)


def probe(index, max_files: int = 4000) -> Capability:
    """Scan the RepoIndex for the literal tokens above.

    `index` is a citations.RepoIndex (already built over the pinned worktree,
    so this adds no extra walk — only content reads, which are cached there).
    """
    cap = Capability()
    scanned = 0
    for rel in index.paths:
        if scanned >= max_files:
            break
        if not _countable(rel):
            continue
        lines = index.lines(rel)
        if lines is None:
            continue
        scanned += 1
        blob = "\n".join(lines).lower()
        if len(blob) > MAX_BYTES:
            blob = blob[:MAX_BYTES]
        for token, ids in PROBES.items():
            if token in blob and token not in cap.tokens_seen:
                # record the first hit as a quotable location
                for n, line in enumerate(lines, start=1):
                    if token in line.lower():
                        cap.tokens_seen[token] = f"{rel}:{n}"
                        break
                else:
                    cap.tokens_seen[token] = rel
                for tid in ids:
                    cap.forced.setdefault(tid, []).append(
                        f"{token} @ {cap.tokens_seen[token]}")
        if not cap.has_signing_surface:
            cap.has_signing_surface = any(t in blob for t in SIGNING_SURFACE)
    return cap


#: Absence-claim tokens this short or shorter must stand as their own word.
#: keepkey's TX-23 claim `xfp — 0 hits` was "refuted" by `txfp`, a CAN-bus
#: parameter in a vendored libopencm3 header, and the gate never passed. A long
#: token embedded in a longer identifier is still a real hit
#: (`fingerprint` in `master_fingerprint`), so only short ones are bounded.
SHORT_TOKEN_MAX = 4


def _word_hit(line: str, token: str) -> bool:
    """`token` (lowercase) occurs in `line` as its own word.

    An underscore, any non-alphanumeric, or a camelCase hump is a boundary:
    `master_xfp`, `getXfp` and `xfpValue` count; `txfp` and `TXFP` do not.
    Still a literal scan, never a regex, for the reason the module gives.
    """
    low = line.lower()
    i = low.find(token)
    while i != -1:
        j = i + len(token)
        before = i == 0 or not line[i - 1].isalnum() or (
            line[i].isupper() and line[i - 1].islower())
        after = j >= len(line) or not line[j].isalnum() or (
            line[j].isupper() and line[j - 1].islower())
        if before and after:
            return True
        i = low.find(token, i + 1)
    return False


def refute_absence(index, tokens: list[str], max_files: int = 4000
                   ) -> list[str]:
    """Re-run an agent's `tokens[a, b, c] — 0 hits` absence claim.

    Returns the hits that refute it (empty list == the claim stands). Literal,
    case-insensitive substring matching — see the module docstring — with
    tokens of SHORT_TOKEN_MAX characters or fewer required to stand alone.
    """
    hits: list[str] = []
    toks = [t.strip().lower() for t in tokens if t.strip()]
    if not toks:
        return hits
    scanned = 0
    for rel in index.paths:
        if scanned >= max_files or hits:
            break
        if not _countable(rel):
            continue
        lines = index.lines(rel)
        if lines is None:
            continue
        scanned += 1
        for n, line in enumerate(lines, start=1):
            low = line.lower()
            for t in toks:
                if t in low and (len(t) > SHORT_TOKEN_MAX or _word_hit(line, t)):
                    hits.append(f"{t} @ {rel}:{n}")
                    break
            if hits:
                break
    return hits
