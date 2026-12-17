#!/usr/bin/env python3
"""A 429 is waited out in minutes, on its own budget.

flash on pico-signer died in phase1 on

    HTTP 429: No deployments available for selected model, Try again in 60
    seconds. ... cooldown_list=['f19ee63d-...']

LiteLLM had put its only deployment in cooldown and said when to come back.
The generic backoff (2+4+8+16s) gave up after ~30s.
"""

import io
import sys
import unittest
import urllib.error
from email.message import Message
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402

LITELLM_429 = (
    '{"error":{"message":"No deployments available for selected model, Try '
    'again in 60 seconds. Passed model=Qwen3.8 Flash Next. '
    'pre-call-checks=False, cooldown_list=[\'f19ee63d\']",'
    '"type":"rate_limit_error","param":null,"code":"429"}}')


def http_429(body=LITELLM_429, retry_after=None):
    h = Message()
    if retry_after is not None:
        h["Retry-After"] = str(retry_after)
    return urllib.error.HTTPError("http://gw/v1/chat/completions", 429,
                                  "Too Many Requests", h,
                                  io.BytesIO(body.encode()))


def client(**over):
    cfg = dict(A.DEFAULTS)
    cfg.update(base_url="http://gw/v1", api_key="k", model="m", **over)
    return A.ChatClient(cfg)


class _Run:
    """urlopen that raises the given errors in order, then succeeds."""

    def __init__(self, errors):
        self.errors = list(errors)
        self.calls = 0

    def __call__(self, req, timeout=None):
        self.calls += 1
        if self.errors:
            raise self.errors.pop(0)
        return "OK"


class TestItWaitsItOut(unittest.TestCase):
    def run_with(self, errors, **over):
        fake = _Run(errors)
        waits = []
        with mock.patch.object(A.urllib.request, "urlopen", fake), \
             mock.patch.object(A.time, "sleep", waits.append):
            out = client(**over)._open({"model": "m"})
        return out, waits, fake

    def test_the_motivating_case_now_survives(self):
        out, waits, _ = self.run_with([http_429(), http_429()])
        self.assertEqual(out, "OK")
        self.assertEqual(waits, [60, 120])

    def test_waits_do_not_spend_the_general_retries(self):
        """With max_retries=1 a single generic failure is fatal, but five
        rate-limit waits must not be."""
        out, waits, fake = self.run_with([http_429()] * 5, max_retries=1)
        self.assertEqual(out, "OK")
        self.assertEqual(len(waits), 5)
        self.assertEqual(fake.calls, 6)

    def test_a_longer_hint_in_the_body_wins(self):
        body = LITELLM_429.replace("60 seconds", "90 seconds")
        _, waits, _ = self.run_with([http_429(body)])
        self.assertEqual(waits, [90])

    def test_retry_after_header_wins(self):
        _, waits, _ = self.run_with([http_429(body="{}", retry_after=200)])
        self.assertEqual(waits, [200])


class TestItStillEnds(unittest.TestCase):
    def test_a_gateway_that_never_serves_ends_the_run(self):
        waits = []
        fake = _Run([http_429()] * 50)
        with mock.patch.object(A.urllib.request, "urlopen", fake), \
             mock.patch.object(A.time, "sleep", waits.append):
            with self.assertRaises(RuntimeError) as cm:
                client()._open({"model": "m"})
        self.assertIn("429", str(cm.exception))
        self.assertEqual(len(waits), A.DEFAULTS["rate_limit_retries"])

    def test_waits_double_and_are_capped(self):
        cfg = dict(A.DEFAULTS)
        seq = [A.rate_limit_wait(cfg, None, "", n) for n in range(1, 7)]
        self.assertEqual(seq, [60, 120, 240, 300, 300, 300])

    def test_a_huge_hint_is_capped_too(self):
        cfg = dict(A.DEFAULTS)
        self.assertEqual(A.rate_limit_wait(cfg, None, "Try again in 3600 seconds", 1),
                         300)

    def test_total_patience_is_minutes_not_seconds(self):
        cfg = dict(A.DEFAULTS)
        total = sum(A.rate_limit_wait(cfg, None, "", n)
                    for n in range(1, cfg["rate_limit_retries"] + 1))
        self.assertGreaterEqual(total, 15 * 60)
        self.assertLessEqual(total, 30 * 60)


if __name__ == "__main__":
    unittest.main(verbosity=1)
