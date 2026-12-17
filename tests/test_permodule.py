#!/usr/bin/env python3
"""permodule.py: files that call each other, read whole together.

Asked for on 2026-12-14 after the recall test (Jade 1.0.40, Coldcard v5.5.1):
the per-file pass found defects inside functions, and every pass missed the
ones that live between files, while the per-file requests used a median
5-8% of the context. No model is called here.
"""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import overview_review as O                               # noqa: E402
import permodule as PM                                    # noqa: E402


def _repo(files: dict[str, str]) -> Path:
    d = Path(tempfile.mkdtemp())
    for rel, text in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(d)], check=True)
    subprocess.run(["git", "-C", str(d), "add", "-A"], check=True)
    return d


def _c(name: str, calls: str = "", n: int = 20) -> str:
    body = "\n".join(f"    x += {i};" for i in range(n))
    return (f'#include "{name}.h"\n\nint {name}_handler(int x)\n{{\n{body}\n'
            f"    {calls}\n    return x;\n}}\n")


class Graph(unittest.TestCase):
    def test_header_source_include_and_calls_tie_files(self):
        files = {"main/auth.c": _c("auth", "keychain_unlock_with(x);"),
                 "main/auth.h": "int auth_handler(int x);\nint a;\nint b;\n",
                 "main/keychain.c": "int keychain_unlock_with(int x)\n{\n  return x;\n}\n",
                 "main/display.c": _c("display")}
        g = PM.build_graph(files)
        tie = lambda a, b: g.get((a, b) if a < b else (b, a), 0)
        self.assertGreaterEqual(tie("main/auth.c", "main/auth.h"), 10)       # same stem
        self.assertGreater(tie("main/auth.c", "main/keychain.c"), 0)         # a call
        self.assertEqual(tie("main/auth.c", "main/display.c"), 0)

    def test_ties_across_top_level_components_count_less(self):
        files = {"main/a.c": "int shared_helper_fn(int x)\n{\n  return x;\n}\n",
                 "main/b.c": "int y(void) { return shared_helper_fn(1); }\n",
                 "tools/c.py": "shared_helper_fn = None\nprint(shared_helper_fn)\n"}
        g = PM.build_graph(files)
        self.assertGreater(g[("main/a.c", "main/b.c")], g.get(("main/a.c", "tools/c.py"), 0))

    def test_python_imports_tie(self):
        files = {"shared/auth.py": "import usb\nfrom psram import stage\n",
                 "shared/usb.py": "def handle_upload():\n    pass\n",
                 "shared/psram.py": "def stage():\n    pass\n"}
        g = PM.build_graph(files)
        self.assertGreaterEqual(g[("shared/auth.py", "shared/usb.py")], 3)
        self.assertGreaterEqual(g[("shared/auth.py", "shared/psram.py")], 3)


class Cluster(unittest.TestCase):
    def test_every_file_once_and_modules_fit_the_budget(self):
        sizes = {f"d{i // 5}/f{i}.c": 1000 + 37 * i for i in range(40)}
        graph = {(f"d{i // 5}/f{i}.c", f"d{i // 5}/f{i + 1}.c"): 5.0
                 for i in range(39) if i // 5 == (i + 1) // 5}
        mods = PM.cluster(sizes, graph, budget=8000)
        flat = [f for m in mods for f in m]
        self.assertEqual(sorted(flat), sorted(sizes))
        for m in mods:
            self.assertLessEqual(sum(sizes[f] for f in m), 8000)

    def test_strongly_tied_files_end_up_together(self):
        sizes = {"a/auth.c": 3000, "a/keychain.c": 3000, "b/font.c": 3000, "b/gui.c": 3000}
        graph = {("a/auth.c", "a/keychain.c"): 20.0, ("b/font.c", "b/gui.c"): 1.0}
        mods = PM.cluster(sizes, graph, budget=6500)
        self.assertIn(["a/auth.c", "a/keychain.c"], mods)

    def test_neighbours_are_the_most_tied_outside_files_within_budget(self):
        sizes = {"m/a.c": 100, "x/caller.c": 500, "x/weak.c": 500, "x/huge.c": 90000}
        graph = {("m/a.c", "x/caller.c"): 9.0, ("m/a.c", "x/weak.c"): 1.0,
                 ("m/a.c", "x/huge.c"): 9.0}
        self.assertEqual(PM.neighbours(["m/a.c"], sizes, graph, budget=2000), ["x/caller.c"])


class Plan(unittest.TestCase):
    def test_plan_leaves_out_vendor_hal_and_fonts_and_splits_a_huge_file(self):
        big = "\n".join(f"int v{i} = {i}; /* {'x' * 60} */" for i in range(3000)) + "\n"
        d = _repo({"src/auth.c": _c("auth"), "src/auth.h": "int a;\nint b;\nint c;\n",
                   "src/stm32l4xx_hal_i2c.c": _c("hal"), "src/fonts/big.c": _c("font"),
                   "src/table.c": big})
        p = PM.plan(d, budget=20000, neighbour_budget=5000)
        own = [f for m in p["modules"] for f in m["files"]]
        self.assertIn("src/auth.c", own)
        self.assertNotIn("src/stm32l4xx_hal_i2c.c", own)
        self.assertNotIn("src/fonts/big.c", own)
        self.assertIn("upstream vendor driver or data table", p["left_out"])
        parts = [m for m in p["modules"] if m["files"] == ["src/table.c"]]
        self.assertGreater(len(parts), 1)
        self.assertTrue(all(m["parts"]["src/table.c"] for m in parts))


class ReviewGate(unittest.TestCase):
    def setUp(self):
        self.tree = _repo({"main/auth.c": _c("auth"), "main/other.c": _c("other")})
        self.n = {"main/auth.c": 27}

    def _ans(self, **over):
        c = {"title": "logout accepted from any interface", "severity": "High",
             "locations": [{"path": "main/auth.c", "lines": "4-6"},
                           {"path": "main/other.c", "lines": "3-3"}],
             "class": "auth-check", "flow": "usb logout -> keychain_clear",
             "input": "a second connected host",
             "why": "the logout handler never compares the message source with the unlocking "
                    "interface (auth.c:5), so another host can lock the user out",
             "status": "confirmed"}
        c.update(over)
        return {"flows": ["auth_user (main/auth.c:3) -> unlock"], "candidates": [c]}

    def test_good_answer_passes_and_outside_files_are_looked_up(self):
        ok, why, out = PM.check_review(self._ans(), self.tree, dict(self.n))
        self.assertTrue(ok, why)
        self.assertEqual([l["path"] for l in out["candidates"][0]["locations"]],
                         ["main/auth.c", "main/other.c"])

    def test_bad_paths_and_lines_are_refused(self):
        ok, why, _ = PM.check_review(self._ans(locations=[{"path": "main/nope.c",
                                                           "lines": "1-2"}]),
                                     self.tree, dict(self.n))
        self.assertFalse(ok)
        self.assertIn("file of the tree", why)
        ok, why, _ = PM.check_review(self._ans(locations=[{"path": "main/auth.c",
                                                           "lines": "20-400"}]),
                                     self.tree, dict(self.n))
        self.assertFalse(ok)
        self.assertIn("inside main/auth.c", why)

    def test_paths_outside_the_tree_are_refused(self):
        ok, why, _ = PM.check_review(self._ans(locations=[{"path": "../../etc/passwd",
                                                           "lines": "1-1"}]),
                                     self.tree, dict(self.n))
        self.assertFalse(ok)

    def test_sandbox_paths_are_mapped(self):
        ok, why, out = PM.check_review(self._ans(locations=[{"path": "/repo/main/auth.c",
                                                             "lines": "4-6"}]),
                                       self.tree, dict(self.n))
        self.assertTrue(ok, why)

    def test_flows_are_required(self):
        a = self._ans()
        a["flows"] = []
        ok, why, _ = PM.check_review(a, self.tree, dict(self.n))
        self.assertFalse(ok)
        self.assertIn("flows", why)


class MergeAndReport(unittest.TestCase):
    def test_merge_by_primary_location_and_report_ids(self):
        loc = lambda p, a, b: {"path": p, "first": a, "last": b}
        rows = [{"mid": "M-01", "candidates": [
                    {"title": "logout from any interface", "severity": "Medium",
                     "locations": [loc("main/auth.c", 10, 12)], "class": "auth-check",
                     "flow": "", "input": "", "why": "x" * 50, "status": ""}]},
                {"mid": "M-02", "candidates": [
                    {"title": "same, seen from the dashboard", "severity": "High",
                     "locations": [loc("main/auth.c", 11, 13), loc("main/dash.c", 5, 6)],
                     "class": "auth-check", "flow": "", "input": "", "why": "y" * 50,
                     "status": ""}]}]
        cands = PM.merge_candidates(rows)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0]["severity"], "High")
        self.assertEqual(cands[0]["cid"], "C-001")
        tree = _repo({"main/auth.c": _c("auth"), "main/dash.c": _c("dash")})
        cands[0].update({"verdict": "REAL", "v_severity": "High", "v_summary": "reachable"})
        md = PM.render_report(cands, {"files": 2, "tokens": 900, "modules": [{}],
                                      "budget": 60000, "left_out": {}, "reviewed": 1},
                              tree, "", "qwen4")
        self.assertIn("## [PM-001]", md)
        self.assertIn("main/dash.c:5-6", md)
        items = PM.freeform.parse(md, PM.PASS)
        self.assertEqual([it.fid for it in items], ["PM-001"])

    def test_overview_takes_the_section_in(self):
        self.assertIn(("Per-module pass", "the per-module pass", "permodule-report.md"),
                      O.INDEPENDENT)

    def test_verifier_is_told_it_is_a_module(self):
        self.assertIn("read a module of this repository", PM.VERIFY_SYSTEM)
        self.assertIn("status-only reply", PM.VERIFY_SYSTEM)
        self.assertNotIn("who read one file", PM.VERIFY_SYSTEM)


class Runner(unittest.TestCase):
    def test_runner_has_it_off_by_default(self):
        import audit_runner as AR
        self.assertIs(AR.DEFAULTS["permodule_phase"], False)
        src = (ROOT / "harness" / "audit_runner.py").read_text(encoding="utf-8")
        self.assertIn('"--permodule"', src)
        self.assertIn("permodule.main(", src)


class Selective(unittest.TestCase):
    """Selective mode, asked for on 2026-12-15: the best per-module finds were
    one path that skips a guard every sibling path applies (Coldcard's
    bip85_derive without enforce_delta, fixed by 7cda4f10)."""

    FILES = {
        "shared/stash.py": "class SensitiveValues:\n    def __init__(self, enforce_delta=False):\n"
                           "        pass\n",
        "shared/backups.py": "def backup():\n    with SensitiveValues(enforce_delta=True) as sv:\n"
                             "        pass\n",
        "shared/xor.py": "def xor_view():\n    x = 1\n    with SensitiveValues(\n"
                         "            enforce_delta=True) as sv:\n        pass\n",
        "shared/drv_entro.py": "def bip85_derive(picked):\n    with SensitiveValues() as sv:\n"
                               "        pass\n",
        "shared/other.py": "def unrelated():\n    enforce_delta = 1\n\n"
                           "def later():\n    with SensitiveValues() as sv:\n        pass\n",
    }

    def test_call_sites_split_by_guard_in_the_same_function(self):
        g, u = PM.call_sites("SensitiveValues", "enforce_delta", self.FILES)
        self.assertEqual(sorted(g), [("shared/backups.py", 2), ("shared/xor.py", 3)])
        # the guard token in an earlier function does not count
        self.assertEqual(sorted(u), [("shared/drv_entro.py", 2), ("shared/other.py", 5)])

    def test_clean_guards_keeps_identifiers_the_code_uses(self):
        raw = [{"operation": "stash.SensitiveValues(...)", "guard": "enforce_delta=True",
                "evidence": "shared/backups.py:2", "why": "duress"},
               {"operation": "user confirmation", "guard": "some check"},
               "junk"]
        out = PM.clean_guards(raw, self.FILES)
        self.assertEqual([(g["operation"], g["guard"]) for g in out],
                         [("SensitiveValues", "enforce_delta")])

    def test_merge_guards_dedupes_and_ranks_by_modules(self):
        g1 = {"operation": "SensitiveValues", "guard": "enforce_delta", "evidence": "", "why": ""}
        g2 = {"operation": "new_main_secret", "guard": "tmp_value", "evidence": "", "why": ""}
        out = PM.merge_guards([{"mid": "M-01", "guards": [g2, g1]},
                               {"mid": "M-02", "guards": [g1]}])
        self.assertEqual([(g["gid"], g["operation"], g["modules"]) for g in out],
                         [("G-01", "SensitiveValues", ["M-01", "M-02"]),
                          ("G-02", "new_main_secret", ["M-01"])])

    def test_guard_answer_needs_a_verdict_per_site(self):
        tree = _repo(self.FILES)
        n = {f: len(t.splitlines()) for f, t in self.FILES.items()}
        cand = {"title": "bip85 derive skips the delta-mode wipe", "severity": "High",
                "locations": [{"path": "shared/drv_entro.py", "lines": "2-2"}],
                "class": "secrets", "flow": "menu -> bip85_derive", "input": "duress PIN user",
                "why": "every other secret fetch wipes under the trick PIN; this one reveals "
                       "the real seed", "status": "confirmed"}
        ok, why, _ = PM.check_guard({"sites": [{"site": "shared/drv_entro.py:2",
                                                "verdict": "missing", "why": "x"}],
                                     "candidates": [cand]}, tree, dict(n), 2)
        self.assertFalse(ok)
        self.assertIn("one for each", why)
        ok, why, out = PM.check_guard({"sites": [{"site": "a", "verdict": "missing", "why": ""},
                                                 {"site": "b", "verdict": "not needed",
                                                  "why": ""}],
                                       "candidates": [cand]}, tree, dict(n), 2)
        self.assertTrue(ok, why)
        self.assertEqual(len(out["candidates"]), 1)

    def test_noise_paths_and_selection(self):
        for p in ("firmware/sim/main.c", "firmware/web/app.c", "firmware/fuzz/f.c",
                  "main/qemu/qemu_display.c", "misc/obsolete-code/se.py", "cli/signit.py",
                  "main/selfcheck.c"):
            self.assertTrue(PM.NOISE_PATH.search(p), p)
        for p in ("firmware/src/sign.c", "shared/auth.py", "main/process/sign_tx.c"):
            self.assertFalse(PM.NOISE_PATH.search(p), p)
        files = {"a/sign.c": "sign_psbt(); wipe_secret(); seed_load(); mnemonic(); export_x();\n",
                 "b/ui.c": "draw(); draw(); draw();\n" * 50}
        mods = {"modules": [{"mid": "M-01", "files": ["a/sign.c"], "tokens": 500},
                            {"mid": "M-02", "files": ["b/ui.c"], "tokens": 5000}]}
        self.assertEqual(PM.select_modules(mods, files, 5), ["M-01"])

    def test_leads_are_report_findings_in_the_module(self):
        it = PM.freeform.parse_report(
            "## Findings\n\n### [F-001] Fee shown from unverified input\n\n"
            "- **Severity:** High\n- **Location:** `main/sign.c:40-44`\n\ntext\n")
        self.assertEqual(PM.leads_for({"files": ["main/sign.c"]}, it),
                         ["F-001 [High] Fee shown from unverified input (main/sign.c:40)"])
        self.assertEqual(PM.leads_for({"files": ["main/other.c"]}, it), [])

    def test_selective_review_prompt_asks_for_guards_and_shows_leads(self):
        tree = _repo({"main/a.c": _c("a")})
        m = {"mid": "M-01", "files": ["main/a.c"], "context": [], "parts": {}}
        msgs = PM.review_messages({}, tree, "", "", m, {"main/a.c": _c("a")}, None, True,
                                  ["F-001 [High] x (main/a.c:3)"])
        self.assertIn('"guards"', msgs[1]["content"])
        self.assertIn("F-001 [High]", msgs[1]["content"])
        plain = PM.review_messages({}, tree, "", "", m, {"main/a.c": _c("a")}, None)
        self.assertNotIn('"guards"', plain[1]["content"])

    def test_runner_flag(self):
        import audit_runner as AR
        self.assertIs(AR.DEFAULTS["permodule_selective"], False)
        src = (ROOT / "harness" / "audit_runner.py").read_text(encoding="utf-8")
        self.assertIn('"--permodule-selective"', src)
        self.assertIn('["--selective"] if cfg.get("permodule_selective")', src)


if __name__ == "__main__":
    unittest.main()
