#!/usr/bin/env python3
"""Sampler settings must be explicit, sent whole, and visible in the record.

The harness used to send only `temperature: 0.0` and let top_p / top_k / min_p /
presence_penalty fall through to whatever the server defaulted the model to —
unrecorded, so no two runs could be compared on it. Temperature 0 is greedy
decoding, which the Qwen3.6 model card explicitly does not recommend, and greedy
is what the repeated-tool-call loops and the identical gate retries look like.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as ar  # noqa: E402


def client(cfg_overrides):
    cfg = dict(ar.DEFAULTS)
    cfg.update(cfg_overrides)
    c = ar.ChatClient.__new__(ar.ChatClient)      # no socket, no server
    c.cfg = cfg
    return c


class TestSamplingPayload(unittest.TestCase):
    def test_vendor_profile_is_the_shipped_default(self):
        s = ar.DEFAULTS["sampling"]
        self.assertEqual(s["temperature"], 0.6)      # not greedy
        self.assertEqual(s["top_p"], 0.95)
        self.assertEqual(s["top_k"], 20)
        self.assertEqual(s["presence_penalty"], 0.0)
        self.assertIn("seed", s, "a fixed seed is what keeps runs comparable")

    def test_every_key_reaches_the_payload(self):
        c = client({"sampling": {"temperature": 0.6, "top_p": 0.95,
                                 "top_k": 20, "seed": 7}})
        got = c.sampling()
        self.assertEqual(got, {"temperature": 0.6, "top_p": 0.95,
                               "top_k": 20, "seed": 7})

    def test_unknown_sampler_passes_through(self):
        """Verbatim, so a new sampler needs no code change here."""
        c = client({"sampling": {"temperature": 0.6, "typical_p": 0.9}})
        self.assertEqual(c.sampling()["typical_p"], 0.9)

    def test_legacy_config_with_only_temperature_still_works(self):
        c = client({"sampling": {}, "temperature": 0.3})
        self.assertEqual(c.sampling(), {"temperature": 0.3})

    def test_greedy_flag_drops_every_other_sampler(self):
        """--greedy restores the old behaviour for an A/B on one target."""
        cfg = dict(ar.DEFAULTS)
        cfg["sampling"] = {"temperature": 0.0}     # what the flag sets
        c = client(cfg)
        self.assertEqual(c.sampling(), {"temperature": 0.0})

    def test_sampling_is_rendered_for_the_banner_and_the_report(self):
        line = ar._sampling_str({"sampling": {"temperature": 0.6, "top_k": 20}})
        self.assertIn("temperature=0.6", line)
        self.assertIn("top_k=20", line)

    def test_renderer_falls_back_to_a_legacy_temperature(self):
        self.assertEqual(ar._sampling_str({"temperature": 0.0}),
                         "temperature=0.0")


if __name__ == "__main__":
    unittest.main(verbosity=1)
