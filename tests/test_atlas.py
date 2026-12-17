#!/usr/bin/env python3
"""The defect atlas must stay consistent with the catalogue it judges.

Every label points at a rule of this skill (`P-NN.slug`, `TX-NN`, `FM-XX`).
When a principle bullet is renamed or a TX entry renumbered, the labels go
stale silently, and COVERAGE.md goes on counting defects as covered by a rule
that no longer exists. The digest the harness injects is capped per section,
must have a section for every principle so umbrella extracts never come back
empty by accident, and must never show the model its own target's fixes.
"""

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402

ATLAS = ROOT / "atlas"
TAX = json.loads((ATLAS / "taxonomy.json").read_text(encoding="utf-8"))
ROWS = [json.loads(ln) for ln in (ATLAS / "defects.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
WILD = (ROOT / "reference" / "WILD_DEFECTS.md").read_text(encoding="utf-8")
PRINCIPLES = (ROOT / "reference" / "PRINCIPLES.md").read_text(encoding="utf-8")
TX = set(re.findall(r"^- `(TX-\d+)`", (ROOT / "reference" / "TX_SEMANTICS.md").read_text(encoding="utf-8"), re.M))
FM = set(re.findall(r"^- `(FM-[A-Z]\d+)`", (ROOT / "reference" / "ENTROPY_TAXONOMY.md").read_text(encoding="utf-8"), re.M))
P_IDS = re.findall(r"^### (P-\d+)", PRINCIPLES, re.M)
COVERAGE = {"covered", "partial", "gap", "out-of-scope", "n/a"}


class TestRows(unittest.TestCase):
    def test_every_row_has_a_known_class_and_verdict(self):
        cats = TAX["categories"]
        for r in ROWS:
            with self.subTest(r["id"]):
                self.assertIn(r["category"], cats)
                self.assertIn(r["coverage"], COVERAGE)
                self.assertIn(r["source"], ("commit", "external-audit"))

    def test_ids_are_unique(self):
        ids = [r["id"] for r in ROWS]
        self.assertEqual(len(ids), len(set(ids)))

    def test_rule_refs_resolve(self):
        """A ref to a renamed bullet or a renumbered entry is a stale label."""
        rules = set(TAX["rules"])
        for r in ROWS:
            for ref in r.get("rule_refs") or []:
                with self.subTest(r["id"], ref=ref):
                    ok = (ref in rules or ref in TX or ref in FM or ref in ("TX-GAP", "FM-GAP")
                          or ref in P_IDS)
                    self.assertTrue(ok, f"{r['id']}: unknown rule ref {ref}")

    def test_named_rules_point_at_existing_principles(self):
        for rule in TAX["rules"]:
            self.assertIn(rule.split(".")[0], P_IDS, rule)

    def test_sweeps_named_by_labels_exist(self):
        sweeps = set(re.findall(r"^### (SW-\d+)", (ROOT / "reference" / "REGEX_SWEEPS.md").read_text(encoding="utf-8"), re.M))
        for r in ROWS:
            if r.get("sweep"):
                self.assertIn(r["sweep"], sweeps, r["id"])

    def test_external_audit_rows_carry_their_source(self):
        ext = [r for r in ROWS if r["source"] == "external-audit"]
        self.assertTrue(ext)
        for r in ext:
            self.assertTrue(r["url"].startswith("https://"), r["id"])
            self.assertIn(r["detectability"], ("source-visible", "needs-hardware", "physical-only"))


class TestWildDigest(unittest.TestCase):
    def test_a_section_for_every_principle(self):
        self.assertEqual(sorted(re.findall(r"^### (P-\d+)", WILD, re.M)), sorted(P_IDS))

    def test_sections_stay_small(self):
        for pid in P_IDS:
            with self.subTest(pid):
                self.assertLessEqual(len(A.extract_sections(WILD, [pid])), 2000)

    def test_target_and_its_forks_are_dropped(self):
        lines = [ln for ln in WILD.splitlines() if ln.startswith("- [")]
        repos = {re.match(r"- \[([^\]]+)\]", ln).group(1) for ln in lines}
        self.assertTrue(repos, "digest has no exemplars")
        ids = P_IDS
        for repo in repos:
            with self.subTest(repo):
                kept = A.wild_defects_for(WILD, ids, [repo])
                self.assertNotIn(f"- [{repo}]", kept)
        fams = [set(g) for g in TAX["fork_families"]]
        for fam in fams:
            present = fam & repos
            if len(present) > 1:
                one = sorted(present)[0]
                kept = A.wild_defects_for(WILD, ids, [one])
                for other in present:
                    self.assertNotIn(f"- [{other}]", kept, f"fork {other} of {one} leaked")

    def test_bench_target_names_match(self):
        """Bench targets are extracted as <name>@<commit>; origins name the upstream."""
        names = A.target_repo_names(Path("/cache/Jade@6cdc9494abcd"), "https://github.com/Blockstream/Jade.git", [])
        self.assertIn("Jade", names)
        names = A.target_repo_names(Path("/x/firmware"), "git@github.com:Coldcard/firmware.git", [])
        self.assertIn("coldcard-firmware", [n.lower() for n in names])


class TestRender(unittest.TestCase):
    def test_render_is_deterministic(self):
        """The committed documents are exactly what render produces from the committed inputs."""
        before = {p: p.read_text(encoding="utf-8") for p in
                  (ATLAS / "COVERAGE.md", ROOT / "reference" / "DEFECT_ATLAS.md", ROOT / "reference" / "WILD_DEFECTS.md")}
        subprocess.run([sys.executable, "build.py", "render"], cwd=ATLAS, check=True, capture_output=True)
        for p, text in before.items():
            with self.subTest(p.name):
                self.assertEqual(p.read_text(encoding="utf-8"), text, f"{p.name} is stale: run atlas/build.py render")


if __name__ == "__main__":
    unittest.main()
