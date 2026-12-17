#!/usr/bin/env python3
"""validate_repo.py — consistency checks for the crypto-wallet-security-audit skill.

Run from anywhere:  python tests/validate_repo.py
Exit code 0 = all checks passed; 1 = failures (printed to stdout).

Checks:
  1. Every sweep recipe's regex compiles.
  2. P-01..P-26 exist in PRINCIPLES.md and SW-01..SW-26 in REGEX_SWEEPS.md.
  3. Every example ID (ex-c-01, ex-java-08b, ...) referenced anywhere exists
     as a section header in an EXAMPLES_*.md file.
  4. Every principle references at least one example and one sweep.
  5. All 41 target devices appear in DEVICE_PROFILES.md.
  6. Smoke test: each sweep family has >=1 pattern matching the curated
     example corpus (proves recipes hit the BAD snippets they teach).
  7. ENTROPY_TAXONOMY.md §9 catalogue: ids unique, id letter matches its
     layer section, §9 <-> §13 closure both ways.
  8. ENTROPY_TAXONOMY.md §11 skeleton: parses, every table has a delimiter
     row, and the column sets the validator enforces are intact (the spec is
     the schema — keep it machine-parseable).
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "harness"))

ROOT = Path(__file__).resolve().parent.parent
errors = []


def err(msg):
    errors.append(msg)


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


# ---------------------------------------------------------------- 1. regexes
sweeps = read("reference/REGEX_SWEEPS.md")

# group recipe lines per SW section
sw_recipes = {}  # sw_num -> list of (pattern, ignore_case)
current = None
for line in sweeps.splitlines():
    m = re.match(r"^### SW-(\d+)", line)
    if m:
        current = int(m.group(1))
        sw_recipes[current] = []
        continue
    if line.startswith("rg ") and current is not None:
        pm = re.search(r"'([^']+)'", line)
        if not pm:
            err(f"SW-{current:02d}: recipe without quoted pattern: {line}")
            continue
        icase = bool(re.search(r"\s-i(\s|$)|-ni(\s|$)", line))
        sw_recipes[current].append((pm.group(1), icase))

for sw, pats in sw_recipes.items():
    for pat, _ in pats:
        try:
            re.compile(pat)
        except re.error as e:
            err(f"SW-{sw:02d}: pattern does not compile: {pat!r}: {e}")

# ------------------------------------------------- 2. principle/sweep coverage
principles = read("reference/PRINCIPLES.md")
for i in range(1, 27):
    if f"### P-{i:02d}" not in principles:
        err(f"PRINCIPLES.md missing section P-{i:02d}")
    if i not in sw_recipes or not sw_recipes[i]:
        err(f"REGEX_SWEEPS.md missing recipes for SW-{i:02d}")

# ------------------------------------------------------- 3. example ID x-refs
defined_ids = set()
example_files = ["EXAMPLES_C.md", "EXAMPLES_PYTHON.md", "EXAMPLES_RUST.md",
                 "EXAMPLES_JS_TS.md", "EXAMPLES_JAVA.md"]
corpus = {}
for f in example_files:
    text = read(f"reference/{f}")
    corpus[f] = text
    defined_ids.update(re.findall(r"^###\s+(ex-[a-z]+-[0-9a-z]+)\b", text, re.M))

all_md = list(ROOT.rglob("*.md"))
referenced = set()
for p in all_md:
    referenced.update(re.findall(r"\b(ex-[a-z]+-[0-9a-z]+)\b",
                                 p.read_text(encoding="utf-8")))
for rid in sorted(referenced - defined_ids):
    err(f"referenced example ID not defined in any EXAMPLES file: {rid}")

# ------------------------------------- 4. each principle has example + sweep ref
for sec in re.split(r"^### ", principles, flags=re.M)[1:]:
    pid = sec[:5]
    if not re.search(r"\bex-[a-z]+-", sec):
        err(f"{pid}: no example reference")
    if "SW-" not in sec:
        err(f"{pid}: no sweep reference")

# ------------------------------------------------------ 5. device coverage (41)
DEVICES = [
    "Ledger Nano S", "Ledger Nano X", "Keepkey", "Trezor One", "Trezor Model T",
    "Coldcard Mk4", "Safepal S1", "Bitbox02", "SecuX W20", "Trezor Safe 3",
    "CoolWallet S", "Ellipal Titan 1.0", "Keystone Pro (Bitcoin Only)",
    "Keystone Pro (Multicoin)", "Jubiter Blade 2", "Ledger Nano S Plus",
    "Cypherock X1", "Ellipal Titan Mini", "Coolwallet Pro", "Blockstream Jade",
    "Onekey Classic", "Onekey Touch", "Keystone 3 Pro", "Tangem Wallet",
    "Ellipal Titan (2.0)", "Satochip", "Foundation Passport", "Coldcard Q",
    "Trezor Safe 5", "Tapsigner", "Safepal X1", "Ledger Flex",
    "Blockstream Jade Plus", "Onekey Pro", "Ellipal X Card", "Ngrave Zero",
    "Bitbox02 Nova", "Trezor Safe 7", "ERA Wallet", "Ledger Nano Gen5",
    "Keycard Shell",
]
DIY_DEVICES = [
    "SeedSigner", "SeedSigner (Satochip + ERT)", "Krux", "Specter DIY",
    "Specter DIY (Shield)", "piTrezor", "KeyFlint", "Kern", "Status Keycard",
]
SOFTWARE_DEVICES = [
    "Bitcoin Core", "Electrum", "Sparrow", "Wasabi", "Specter Desktop",
    "Feather Wallet", "Monero GUI", "Bisq", "MyCrypto", "Frame (floating)",
    "Nunchuk", "Blockstream Green", "Cake Wallet", "BlueWallet", "Zeus",
    "Samourai", "Rabby", "MetaMask",
]
profiles_norm = re.sub(r"[^a-z0-9]", "", read("reference/DEVICE_PROFILES.md").lower())
for dev in DEVICES + DIY_DEVICES + SOFTWARE_DEVICES:
    needle = re.sub(r"[^a-z0-9]", "", dev.lower())
    if needle not in profiles_norm:
        err(f"device missing from DEVICE_PROFILES.md: {dev}")

# ------------------------------------------------------- 6. smoke-test corpus
REQUIRED_HITS = {
    1: ["EXAMPLES_C.md"], 2: ["EXAMPLES_C.md"], 3: ["EXAMPLES_PYTHON.md"],
    4: ["EXAMPLES_C.md", "EXAMPLES_PYTHON.md"], 5: ["EXAMPLES_C.md"],
    6: ["EXAMPLES_C.md", "EXAMPLES_JAVA.md", "EXAMPLES_JS_TS.md"],
    7: ["EXAMPLES_C.md"],
    8: ["EXAMPLES_C.md", "EXAMPLES_RUST.md", "EXAMPLES_JAVA.md"],
    9: ["EXAMPLES_C.md"], 10: ["EXAMPLES_C.md"], 11: ["EXAMPLES_C.md"],
    12: ["EXAMPLES_PYTHON.md"], 13: ["EXAMPLES_PYTHON.md"], 14: ["EXAMPLES_C.md"],
    15: ["EXAMPLES_C.md", "EXAMPLES_JS_TS.md"], 16: ["EXAMPLES_C.md"],
    17: ["EXAMPLES_PYTHON.md"], 18: ["EXAMPLES_JS_TS.md"], 19: ["EXAMPLES_C.md"],
    20: ["EXAMPLES_C.md"], 21: ["EXAMPLES_C.md"], 22: ["EXAMPLES_C.md"],
    23: ["EXAMPLES_C.md"], 24: ["EXAMPLES_JAVA.md"],
    25: ["EXAMPLES_JS_TS.md"],
    26: ["EXAMPLES_JS_TS.md", "EXAMPLES_PYTHON.md", "EXAMPLES_JAVA.md"],
}
for sw, files in REQUIRED_HITS.items():
    for f in files:
        text = corpus[f]
        hit = any(
            re.search(pat, text, re.IGNORECASE if ic else 0)
            for pat, ic in sw_recipes.get(sw, [])
        )
        if not hit:
            err(f"SW-{sw:02d}: no recipe pattern matches {f} (expected a hit "
                f"on the BAD examples)")

# --------------------------------- 7+8. ENTROPY_TAXONOMY catalogue & skeleton
# The entropy validator parses §9/§11 as its schema, so the spec must stay
# machine-parseable; these checks are the spec side of that contract.
try:
    from entropy_validator import taxonomy as ev_taxonomy

    spec = read("reference/ENTROPY_TAXONOMY.md")
    try:
        catalogue = ev_taxonomy.parse_catalogue(spec)
    except ev_taxonomy.TaxonomyError as e:
        catalogue = None
        for msg in e.errors:
            err(f"§9 catalogue: {msg}")
    try:
        skel = ev_taxonomy.parse_skeleton(spec)
        # delimiter rows: parse_skeleton raises on any missing one
        ANCHORS = {
            "Entropy source inventory": {
                "id", "layer", "source_symbol", "file_line", "claimed_bits",
                "credited_bits", "consumers"},
            "Chain: mnemonic / seed generation": {
                "num", "source_id", "hop", "op", "layer", "file_line",
                "width_in", "width_out"},
            "Mixing & combiners": {
                "file_line", "input_ids", "combiner", "combined_width_in",
                "width_out"},
            "Degradation matrix": {"source_id", "failure_mode"},
            "Failure modes observed": {
                "fm_id", "layer", "file_line", "catalogue_definition",
                "severity_floor"},
        }
        for section, cols in ANCHORS.items():
            got = set(skel.tables.get(section, []))
            missing = cols - got
            if missing:
                err(f"§11 table '{section}' lost column(s) the validator "
                    f"requires: {sorted(missing)}")
        if not {"input_ids", "combiner", "combined_width_in", "width_out",
                "ordering_binding", "independence", "degenerate_input_check",
                "external_entropy_role", "commitment", "reveal"
                } <= set(skel.site_keys):
            err("§11 '### Site' bullet block lost key(s) the validator "
                "requires")
        if not {"commit", "commit_date", "seed_chain"} <= set(skel.verdict_keys):
            err("§11 verdict block lost key(s) the validator requires")
        if not skel.comparison_keys:
            err("§11 comparison-row JSON did not parse")
        # spec/code drift: the runtime parse must match the import-time anchor
        if skel.tables != ev_taxonomy.REQUIRED_COLUMNS:
            err("§11 column sets differ from the validator's import-time "
                "REQUIRED_COLUMNS anchor (restart the validator process / "
                "check for a parse regression)")
    except ev_taxonomy.TaxonomyError as e:
        for msg in e.errors:
            err(f"§11 skeleton: {msg}")
except ImportError as e:
    err(f"cannot import harness/entropy_validator: {e}")

# ------------------------------- 9+10. TX_SEMANTICS catalogue & skeleton
# Same contract as 7+8, for the transaction-semantics spec.
tx_catalogue = None
try:
    from entropy_validator import txtaxonomy as ev_tx

    tx_spec = read("reference/TX_SEMANTICS.md")
    try:
        tx_catalogue = ev_tx.parse_tx_catalogue(tx_spec)
        # every non-GAP entry needs the §10 metadata the phase brief relies on
        for tid, ent in sorted(tx_catalogue.items()):
            if tid == "TX-GAP":
                continue
            if not ent.model:
                err(f"§10 {tid}: no 'model:' (binding|coverage|catalogue-only)")
            if not ent.severity_floor:
                err(f"§10 {tid}: no 'Severity floor:'")
            if not ent.precedent_confidence:
                err(f"§10 {tid}: precedent lacks a confirmed/inferred/"
                    f"theoretical marker — an unmarked precedent invites "
                    f"fabricated citations")
    except ev_tx.TaxonomyError as e:
        for msg in e.errors:
            err(f"TX §9 catalogue: {msg}")

    # §8 residual gaps must reference only real ids, and cover the two
    # calibration cases that motivated the whole pass
    gaps = ev_tx.parse_residual_gaps(tx_spec)
    if tx_catalogue:
        for tid in gaps:
            if tid not in tx_catalogue:
                err(f"TX §8 residual-gap row references unknown id {tid}")
    for tid in ("TX-01", "TX-02"):
        if tid not in gaps:
            err(f"TX §8 must carry a residual-gap row for {tid} — it is the "
                f"false-CLEAN detector for the calibration cases")

    if len(ev_tx.parse_contested(tx_spec)) < 1:
        err("TX §15 contested design choices parsed to nothing")

    try:
        tx_skel = ev_tx.parse_tx_skeleton(tx_spec)
        TX_ANCHORS = {
            "Applicability": {"tx_id", "applies", "basis", "evidence"},
            # 'Site file:line' normalises to file_line, which is what makes
            # citations.check_required_citations enforce a citation per row.
            "Decision inventory": {
                "num", "decision", "file_line", "subject", "reference",
                "ref_provenance", "promotion", "domain", "verdict"},
            "Defects observed": {
                "tx_id", "catalogue_definition", "file_line", "status",
                "principle", "severity_floor"},
        }
        for section, cols in TX_ANCHORS.items():
            missing = cols - set(tx_skel.tables.get(section, []))
            if missing:
                err(f"TX §11 table '{section}' lost column(s) the validator "
                    f"requires: {sorted(missing)}")
        need_keys = {"verdict", "decision_site", "reference_provenance",
                     "promotion", "promotion_site", "domain", "domain_escapes",
                     "positive_evidence", "residual_gap_excluded", "lead"}
        if not need_keys <= set(tx_skel.entry_keys):
            err(f"TX §11 '### Entry' block lost key(s) the validator requires: "
                f"{sorted(need_keys - set(tx_skel.entry_keys))}")
        if not {"commit", "commit_date", "device_role", "applicable",
                "clean", "defect", "unverified"} <= set(tx_skel.verdict_keys):
            err("TX §11 verdict block lost key(s) the validator requires")
        if tx_skel.tables != ev_tx.REQUIRED_TX_COLUMNS:
            err("TX §11 column sets differ from the validator's import-time "
                "REQUIRED_TX_COLUMNS anchor")
    except ev_tx.TaxonomyError as e:
        for msg in e.errors:
            err(f"TX §11 skeleton: {msg}")
except ImportError as e:
    err(f"cannot import harness/entropy_validator.txtaxonomy: {e}")

# ------------------------------------------------------------------- report
if errors:
    print(f"FAILED: {len(errors)} problem(s)")
    for e in errors:
        print(" -", e)
    sys.exit(1)
fm_note = f", {len(catalogue)} FM catalogue entries" if catalogue else ""
tx_note = f", {len(tx_catalogue)} TX catalogue entries" if tx_catalogue else ""
print(f"OK: {sum(len(v) for v in sw_recipes.values())} sweep recipes, "
      f"{len(defined_ids)} examples, 26 principles, "
      f"{len(DEVICES)}+{len(DIY_DEVICES)}+{len(SOFTWARE_DEVICES)} devices"
      f"{fm_note}{tx_note} — all checks passed")
