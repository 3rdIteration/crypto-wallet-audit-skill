#!/usr/bin/env python3
"""Backends sharing one GPU: never two at once, few model swaps, and the
runner loads each backend's model with its own context."""

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))
sys.path.insert(0, str(ROOT / "tests"))

import audit_runner as AR                                 # noqa: E402
import pool as P                                          # noqa: E402
from test_pool import ORDER, Recorder                     # noqa: E402


def local(name, cats, ctx=65536):
    return P.Backend(name, {"model": name}, 1, tuple(cats), True,
                     device="gpu0", load={"model": name, "context_length": ctx})


class TestOneGpu(unittest.TestCase):
    def pool(self):
        return [local("author", ["author"]), local("legwork", ["legwork"]),
                local("judge", ["judge"])]

    def test_never_two_models_at_once(self):
        rec = Recorder(0.005)
        s = P.Scheduler(self.pool(), ORDER)
        _done, fail = s.run(rec)
        self.assertIsNone(fail)
        self.assertEqual(rec.peak, 1)
        self.assertEqual(sorted(p for p, _b, _s in s.dispatch_log), sorted(ORDER))

    def test_the_run_swaps_models_only_a_few_times(self):
        s = P.Scheduler(self.pool(), ORDER)
        s.run(Recorder(0.002))
        seq = [b for _p, b, _s in s.dispatch_log]
        swaps = sum(1 for a, b in zip(seq, seq[1:]) if a != b)
        # recon -> all legwork -> all judge -> report
        self.assertEqual(swaps, 3, seq)
        self.assertEqual(seq[0], "author")
        self.assertEqual(seq[-1], "author")

    def test_a_remote_backend_still_runs_alongside(self):
        pool = self.pool() + [P.Backend("remote", {"model": "r"}, 2, ("judge",), False)]
        rec = Recorder(0.01)
        s = P.Scheduler(pool, ORDER)
        s.run(rec)
        self.assertGreaterEqual(rec.peak, 2)
        on_gpu = [e for e in rec.events if e[2] in ("author", "legwork", "judge")]
        active = 0
        for kind, _p, _b in on_gpu:
            active += 1 if kind == "start" else -1
            self.assertLessEqual(active, 1)


class TestBuildPoolLoad(unittest.TestCase):
    def test_load_sets_context_and_a_device(self):
        (b,) = P.build_pool({"model": "q", "backends": [
            {"name": "x", "model": "m", "load": {"context_length": 131072}}]}, Path("."))
        self.assertEqual((b.device, b.load["model"], b.cfg["context_tokens"]),
                         ("local", "m", 131072))

    def test_load_model_must_match_the_requested_model(self):
        with self.assertRaises(ValueError):
            P.build_pool({"model": "q", "backends": [
                {"name": "x", "model": "m", "load": {"model": "other"}}]}, Path("."))


class TestEnsureResident(unittest.TestCase):
    def setUp(self):
        self.loaded = set()
        self.calls = []
        self._saved = (AR._lms_cli, AR.model_is_loaded)
        AR._lms_cli = lambda: "lms"
        AR.model_is_loaded = lambda cfg: cfg["model"] in self.loaded
        AR._RESIDENT.clear()

    def tearDown(self):
        AR._lms_cli, AR.model_is_loaded = self._saved
        AR._RESIDENT.clear()

    def run_lms(self, args, **_kw):
        self.calls.append(args[1:])
        if args[1] == "load":
            self.loaded.add(args[2])
        elif args[1] == "unload":
            self.loaded.discard(args[2])
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def test_swaps_out_the_other_model_and_loads_with_context(self):
        a, b = local("a", ["author"], 262144), local("b", ["legwork"], 131072)
        pool = [a, b]
        AR.ensure_resident(a, pool, run=self.run_lms)
        AR.ensure_resident(b, pool, run=self.run_lms)
        self.assertEqual(self.loaded, {"b"})
        self.assertIn(["unload", "a"], self.calls)
        load_b = next(c for c in self.calls if c[:2] == ["load", "b"])
        self.assertIn("131072", load_b)
        self.assertIn("--parallel", load_b)

    def test_no_reload_when_it_is_already_ours(self):
        a = local("a", ["author"])
        AR.ensure_resident(a, [a], run=self.run_lms)
        n = len(self.calls)
        AR.ensure_resident(a, [a], run=self.run_lms)
        self.assertEqual(len(self.calls), n)

    def test_a_copy_loaded_elsewhere_is_replaced_not_duplicated(self):
        self.loaded.add("a")                    # loaded by hand, unknown context
        a = local("a", ["author"])
        AR.ensure_resident(a, [a], run=self.run_lms)
        self.assertEqual(self.calls[0], ["unload", "a"])

    def test_a_failed_load_raises(self):
        a = local("a", ["author"])
        fail = lambda args, **kw: SimpleNamespace(returncode=1, stdout="", stderr="no VRAM")  # noqa: E731
        with self.assertRaises(RuntimeError):
            AR.ensure_resident(a, [a], run=fail)


if __name__ == "__main__":
    unittest.main(verbosity=1)
