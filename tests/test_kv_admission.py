#!/usr/bin/env python3
"""KV-pool admission (kv_pool_tokens / server_slots) and bench --parallel:
parallel requests against a server whose slots share one KV pool are only
sent while their reserved contexts fit, first come first admitted."""

import json
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as AR                                 # noqa: E402
import bench                                              # noqa: E402


def slow_server(delay: float, reply: str):
    """An OpenAI-shaped server that takes `delay` seconds per request and
    records how many requests it was serving at once."""
    state = {"now": 0, "peak": 0, "lock": threading.Lock()}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            with state["lock"]:
                state["now"] += 1
                state["peak"] = max(state["peak"], state["now"])
            time.sleep(delay)
            with state["lock"]:
                state["now"] -= 1
            out = json.dumps({
                "id": "x", "object": "chat.completion", "model": "fake",
                "choices": [{"index": 0, "finish_reason": "stop",
                             "message": {"role": "assistant", "content": reply}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 3,
                          "total_tokens": 103}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, state


class TestBudget(unittest.TestCase):
    def hold(self, kb, n, secs, order=None, tag=None):
        def run():
            kb.acquire(n)
            if order is not None:
                order.append(tag)
            time.sleep(secs)
            kb.release(n)
        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t

    def test_what_fits_runs_together_and_the_rest_waits(self):
        kb = AR.KVBudget(pool_tokens=100)
        a = self.hold(kb, 40, 0.4)
        b = self.hold(kb, 40, 0.4)
        time.sleep(0.1)
        self.assertEqual(kb.inflight, 2)
        c = self.hold(kb, 40, 0.1)
        time.sleep(0.1)
        self.assertEqual(kb.inflight, 2)          # 120 > 100: c waits
        for t in (a, b, c):
            t.join(3)
        self.assertEqual((kb.used, kb.inflight), (0, 0))
        self.assertEqual(kb.peak_used, 80)

    def test_first_come_first_admitted(self):
        # a big request at the head is not overtaken by a small one that fits
        kb = AR.KVBudget(pool_tokens=100)
        order = []
        first = self.hold(kb, 60, 0.4, order, "first")
        time.sleep(0.05)
        big = self.hold(kb, 90, 0.05, order, "big")
        time.sleep(0.05)
        small = self.hold(kb, 10, 0.05, order, "small")
        for t in (first, big, small):
            t.join(3)
        self.assertEqual(order, ["first", "big", "small"])

    def test_a_request_bigger_than_the_pool_runs_alone(self):
        kb = AR.KVBudget(pool_tokens=100)
        t = self.hold(kb, 500, 0.05)
        t.join(2)
        self.assertFalse(t.is_alive())
        self.assertEqual(kb.peak_used, 500)

    def test_slots_cap_requests_in_flight(self):
        kb = AR.KVBudget(slots=2)
        ts = [self.hold(kb, 1, 0.2) for _ in range(4)]
        time.sleep(0.1)
        self.assertEqual(kb.inflight, 2)
        for t in ts:
            t.join(3)
        self.assertEqual(kb.peak_inflight, 2)

    def test_one_budget_per_server_and_model(self):
        AR._KV_BUDGETS.clear()
        self.assertIsNone(AR.kv_budget({"base_url": "http://a/v1", "model": "m"}))
        cfg = {"base_url": "http://a/v1/", "model": "m", "kv_pool_tokens": 1000}
        b1 = AR.kv_budget(cfg)
        self.assertIs(AR.kv_budget({**cfg, "base_url": "http://a/v1"}), b1)
        self.assertIsNot(AR.kv_budget({**cfg, "model": "other"}), b1)


class TestClient(unittest.TestCase):
    def setUp(self):
        AR._KV_BUDGETS.clear()
        self.srv, self.state = slow_server(0.3, "PHASE DONE")

    def tearDown(self):
        self.srv.shutdown()

    def cfg(self, **kw):
        c = dict(AR.DEFAULTS)
        c.update({"base_url": f"http://127.0.0.1:{self.srv.server_address[1]}/v1",
                  "api_key": "t", "model": "fake", "stream": False, "max_retries": 1,
                  "request_timeout": 30, **kw})
        return c

    def test_the_reservation_is_prompt_plus_reply_reserve(self):
        c = AR.ChatClient(self.cfg(kv_pool_tokens=100000, kv_reply_reserve=1000))
        msgs = [{"role": "user", "content": "x" * 4000}]
        self.assertEqual(c.kv_reservation(msgs), int(1000 * 1.03) + 1000)

    def test_parallel_clients_share_the_pool(self):
        # each request reserves ~1,030 + 1,000; a 3,000 pool admits one at a time
        cfg = self.cfg(kv_pool_tokens=3000, kv_reply_reserve=1000)
        msgs = [{"role": "user", "content": "x" * 4000}]
        ts = [threading.Thread(target=AR.ChatClient(dict(cfg)).complete, args=(msgs, False))
              for _ in range(3)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(10)
        self.assertEqual(self.state["peak"], 1)
        kb = AR.kv_budget(cfg)
        self.assertEqual((kb.used, kb.inflight), (0, 0))
        self.assertGreaterEqual(kb.waits, 1)

    def test_a_failed_request_gives_its_room_back(self):
        cfg = self.cfg(kv_pool_tokens=3000, base_url="http://127.0.0.1:9/v1",
                       server_down_wait=0, retry_delay=0)
        with self.assertRaises(Exception):
            AR.ChatClient(cfg).complete([{"role": "user", "content": "hi"}], False)
        kb = AR.kv_budget(cfg)
        self.assertEqual((kb.used, kb.inflight), (0, 0))


VERDICT = {"kind": "verdict", "category": "judge", "question": "Is it broken?",
           "expect": {"verdict": "DEFECT"}}


class TestBenchParallel(unittest.TestCase):
    def setUp(self):
        AR._KV_BUDGETS.clear()
        reply = "```json\n" + json.dumps({"verdict": "DEFECT", "evidence": []}) + "\n```\nPHASE DONE"
        self.srv, self.state = slow_server(0.4, reply)
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        (self.dir / "targets" / "demo").mkdir(parents=True)
        (self.dir / "targets" / "demo" / "a.py").write_text("x = 1\n")
        self.tasks = self.dir / "demo.json"
        self.tasks.write_text(json.dumps({"target": {"name": "demo", "commit": ""},
                                          "tasks": [{**VERDICT, "id": f"t{i}"} for i in range(4)]}))

    def tearDown(self):
        self.srv.shutdown()
        self.td.cleanup()

    def run_bench(self, parallel, **cfg_extra):
        p = self.dir / "config.json"
        p.write_text(json.dumps({
            "base_url": f"http://127.0.0.1:{self.srv.server_address[1]}/v1",
            "api_key": "t", "model": "fake", "stream": False, "max_retries": 1,
            "request_timeout": 30, **cfg_extra}))
        out = self.dir / f"out{parallel}"
        bench.main(["--tasks", str(self.tasks), "--targets-dir", str(self.dir / "targets"),
                    "--backend", f"fake={p}", "--no-shell", "--out", str(out),
                    "--parallel", str(parallel)])
        return json.loads((out / "results.json").read_text(encoding="utf-8"))

    def test_tasks_overlap_and_all_are_scored(self):
        doc = self.run_bench(4)
        self.assertEqual(sorted(r["task"] for r in doc["results"]), ["t0", "t1", "t2", "t3"])
        self.assertTrue(all(r["score"] == 1.0 for r in doc["results"]), doc["results"])
        self.assertEqual(self.state["peak"], 4)
        self.assertEqual(doc["parallel"], 4)

    def test_server_slots_bound_the_overlap(self):
        doc = self.run_bench(4, server_slots=2)
        self.assertEqual(self.state["peak"], 2)
        st = doc["kv_admission"]["fake"]
        self.assertEqual(st["peak_in_flight"], 2)
        self.assertGreaterEqual(st["waits"], 1)
        self.assertEqual(len(doc["results"]), 4)

    def test_one_at_a_time_is_unchanged(self):
        doc = self.run_bench(1)
        self.assertEqual(self.state["peak"], 1)
        self.assertEqual([r["task"] for r in doc["results"]], ["t0", "t1", "t2", "t3"])


if __name__ == "__main__":
    unittest.main()
