#!/usr/bin/env python3
"""The backend pool and the phase scheduler, with fake phases and no model."""

import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import pool as P                                          # noqa: E402

ORDER = (["phase0_recon", "phase1_sweeps", "phase2_critical10",
          "phase2b_ent_sources", "phase2b_ent_chains", "phase2b_ent_mixing",
          "phase2b_ent_assemble", "phase2c_tx_scope", "phase2c_tx_bind1",
          "phase2c_tx_bind2", "phase2c_tx_cover1", "phase2c_tx_final",
          "phase3_deepdives"]
         + [f"phase4_umbrella_U-{c}" for c in "ABCDEFG"] + ["phase5_report"])


def B(name, cats=P.CATEGORIES, slots=1, sticky=None):
    return P.Backend(name, {"model": name}, slots, tuple(cats),
                     slots == 1 if sticky is None else sticky)


class Recorder:
    def __init__(self, dt=0.02):
        self.dt, self.lock = dt, threading.Lock()
        self.active, self.peak, self.events = 0, 0, []

    def __call__(self, phase, backend, slot):
        with self.lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
            self.events.append(("start", phase, backend.name))
        time.sleep(self.dt)
        with self.lock:
            self.active -= 1
            self.events.append(("end", phase, backend.name))
        return {"ran_on": backend.name}


class TestTheGraph(unittest.TestCase):
    def setUp(self):
        self.d = P.phase_deps(ORDER)

    def test_umbrella_needs_only_recon(self):
        for c in "ABCDEFG":
            self.assertEqual(self.d[f"phase4_umbrella_U-{c}"], {"phase0_recon"})

    def test_the_two_tracks_are_independent_chains(self):
        self.assertEqual(self.d["phase2b_ent_sources"], {"phase2_critical10", "phase1_sweeps"})
        self.assertEqual(self.d["phase2b_ent_chains"], {"phase2b_ent_sources"})
        self.assertEqual(self.d["phase2c_tx_bind1"], {"phase2c_tx_scope"})
        self.assertFalse(any(p.startswith("phase2b") for p in self.d["phase2c_tx_scope"]))

    def test_deepdives_waits_for_both_tracks_and_report_for_everything(self):
        self.assertIn("phase2b_ent_assemble", self.d["phase3_deepdives"])
        self.assertIn("phase2c_tx_final", self.d["phase3_deepdives"])
        self.assertNotIn("phase4_umbrella_U-A", self.d["phase3_deepdives"])
        self.assertEqual(self.d["phase5_report"], set(ORDER[:-1]))

    def test_absent_phases_count_as_done(self):
        d = P.phase_deps(["phase2b_ent_chains", "phase5_report"])
        self.assertEqual(d["phase2b_ent_chains"], set())

    def test_categories_and_tracks(self):
        self.assertEqual(P.phase_category("phase0_recon"), "author")
        self.assertEqual(P.phase_category("phase4_umbrella_U-C"), "legwork")
        self.assertEqual(P.phase_category("phase2c_tx_bind3"), "judge")
        self.assertEqual(P.phase_category("phase2c_tx_bind3", {"phase2c_*": "legwork"}),
                         "legwork")
        self.assertEqual(P.phase_track("phase2b_ent_mixing"), "entropy")


class TestOneBackendIsTheOldBehaviour(unittest.TestCase):
    def test_the_usual_order_one_at_a_time(self):
        rec = Recorder(0.001)
        s = P.Scheduler([B("default", sticky=False)], ORDER)
        done, fail = s.run(rec)
        self.assertIsNone(fail)
        self.assertEqual([p for p, _b, _s in s.dispatch_log], ORDER)
        self.assertEqual(rec.peak, 1)


class TestAPool(unittest.TestCase):
    def pool(self):
        return [B("27b", ["legwork"]), B("flash-a", ["judge"]), B("flash-b", ["judge"]),
                B("deepseek", ["author", "judge"], slots=2, sticky=False)]

    def run_it(self):
        rec = Recorder(0.03)
        pool = self.pool()
        s = P.Scheduler(pool, ORDER)
        done, fail = s.run(rec)
        self.assertIsNone(fail)
        return s, rec

    def test_everything_runs_once_on_a_backend_that_serves_it(self):
        s, _ = self.run_it()
        self.assertEqual(sorted(p for p, _b, _s in s.dispatch_log), sorted(ORDER))
        cats = {b.name: b.categories for b in self.pool()}
        for p, b, _s in s.dispatch_log:
            self.assertIn(P.phase_category(p), cats[b], (p, b))

    def test_independent_work_runs_in_parallel(self):
        _, rec = self.run_it()
        self.assertGreaterEqual(rec.peak, 3)

    def test_dependencies_are_respected(self):
        s, rec = self.run_it()
        ended = {}
        for i, (kind, p, _b) in enumerate(rec.events):
            if kind == "end":
                ended[p] = i
        for i, (kind, p, _b) in enumerate(rec.events):
            if kind == "start":
                for d in s.deps[p]:
                    self.assertLess(ended[d], i, f"{p} started before {d} ended")

    def test_a_track_stays_on_one_sticky_backend(self):
        s, _ = self.run_it()
        on = {}
        for p, b, _s in s.dispatch_log:
            if P.phase_track(p) in ("entropy", "tx"):
                on.setdefault(P.phase_track(p), set()).add(b)
        for track, backends in on.items():
            self.assertEqual(len(backends), 1, (track, backends))

    def test_a_multi_slot_backend_takes_the_long_chain_first(self):
        # one 4-slot server: recon is done, sweeps and three umbrellas are
        # running; when sweeps ends, its free slot goes to critical10 (the
        # head of the 2b/2c chains), not to the next umbrella family
        b = B("ninfer", slots=4, sticky=False)
        s = P.Scheduler([b], ORDER)
        s.done = {"phase0_recon": {}, "phase1_sweeps": {}}
        b.busy.update({0, 1, 2})
        b.last_track = "umbrella"
        pending = [p for p in ORDER if p not in s.done
                   and p not in ("phase4_umbrella_U-A", "phase4_umbrella_U-B",
                                 "phase4_umbrella_U-C")]
        self.assertEqual([p for p, _b, _s in s._assign(pending)], ["phase2_critical10"])

    def test_the_report_is_last(self):
        s, _ = self.run_it()
        self.assertEqual(s.dispatch_log[-1][0], "phase5_report")


class TestFailure(unittest.TestCase):
    def test_a_failure_stops_dispatch_and_is_reported(self):
        def runner(phase, b, slot):
            if phase == "phase1_sweeps":
                raise RuntimeError("API down")
            return {}
        s = P.Scheduler([B("x", sticky=False)], ORDER)
        done, fail = s.run(runner)
        self.assertEqual(fail[0], "phase1_sweeps")
        self.assertIn("phase0_recon", done)
        self.assertNotIn("phase2_critical10", [p for p, _b, _s in s.dispatch_log])

    def test_already_done_phases_are_skipped(self):
        rec = Recorder(0.001)
        s = P.Scheduler([B("x", sticky=False)], ORDER)
        s.run(rec, already_done=ORDER[:5])
        self.assertEqual(s.dispatch_log[0][0], ORDER[5])

    def test_a_category_nobody_serves_is_caught_up_front(self):
        with self.assertRaises(ValueError):
            P.check_coverage([B("27b", ["legwork"])], ORDER)


class TestBuildPool(unittest.TestCase):
    def test_entries_take_only_client_settings_from_a_referenced_config(self):
        with tempfile.TemporaryDirectory() as td:
            ref = Path(td) / "config.deepseek.json"
            ref.write_text(json.dumps({"model": "deepseek-flash", "base_url": "https://x",
                                       "api_key_file": "~/k", "notes_dirname": "audit-notes-x",
                                       "context_tokens": 1048576}))
            base = {"model": "qwen", "base_url": "http://lan", "api_key": "lm-studio",
                    "notes_dirname": "audit-notes", "context_tokens": 262144,
                    "backends": [{"name": "deepseek", "config": "config.deepseek.json",
                                  "slots": 4, "categories": ["judge", "author"]},
                                 {"name": "27b", "categories": ["legwork"]}]}
            seen = []
            pool = P.build_pool(base, Path(td), lambda c, p: seen.append(c.get("api_key_file")))
            ds, q = pool
            self.assertEqual(ds.cfg["model"], "deepseek-flash")
            self.assertEqual(ds.cfg["context_tokens"], 1048576)
            self.assertEqual(ds.cfg["notes_dirname"], "audit-notes")   # the run's, not the file's
            self.assertNotIn("api_key", ds.cfg)
            self.assertEqual((ds.slots, ds.sticky), (4, False))
            self.assertEqual((q.cfg["model"], q.slots, q.sticky), ("qwen", 1, True))
            self.assertEqual(seen, ["~/k", None])

    def test_a_backend_keeps_its_kv_admission_settings(self):
        # ninfer's 4 lanes share one KV pool; the backend file says how big
        with tempfile.TemporaryDirectory() as td:
            Path(td, "n.json").write_text(json.dumps(
                {"model": "q", "kv_pool_tokens": 280000, "kv_reply_reserve": 8192,
                 "server_slots": 4, "notes_dirname": "not-the-run's"}))
            (b,) = P.build_pool({"model": "x", "notes_dirname": "audit-notes",
                                 "backends": [{"name": "n", "config": "n.json", "slots": 4}]},
                                Path(td))
        self.assertEqual((b.cfg["kv_pool_tokens"], b.cfg["kv_reply_reserve"], b.cfg["server_slots"]),
                         (280000, 8192, 4))
        self.assertEqual(b.cfg["notes_dirname"], "audit-notes")

    def test_no_backends_means_the_single_configured_model(self):
        pool = P.build_pool({"model": "qwen"}, Path("."))
        self.assertEqual([(b.name, b.slots, b.sticky) for b in pool], [("default", 1, False)])
        self.assertEqual(P.pool_signature(pool), "qwen")

    def test_bad_entries(self):
        for bad in ([{"name": "a"}, {"name": "a"}], [{"name": ""}],
                    [{"name": "a", "categories": ["oracle"]}]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                P.build_pool({"model": "m", "backends": bad}, Path("."))


if __name__ == "__main__":
    unittest.main(verbosity=1)
