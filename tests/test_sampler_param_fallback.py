#!/usr/bin/env python3
"""Drop the sampler params a backend refuses, instead of failing every phase.

Moving from LM Studio behind LiteLLM to Strata behind LiteLLM made phase0 fail
on every attempt, and the harness reported only this:

    [api] HTTP 500 from server (model crash/reload?) — waiting 15s (1/4)

The body said what was actually wrong and was never printed:

    litellm.InternalServerError: Custom_openaiException -
    AsyncCompletions.create() got an unexpected keyword argument 'top_k'

`top_k` and `min_p` are not OpenAI parameters. LM Studio takes them natively,
so the sampling block had carried them all along; the OpenAI-shaped client
LiteLLM uses for this backend rejects them outright. Isolated per parameter
against Qwen3.8-flash-next-coder: `top_k` 500, `min_p` 500, while `seed`,
`presence_penalty`, `temperature` and `top_p` all returned 200.

So the same config has to work against both, without the operator keeping a
per-backend sampling block. Read the refusal, stop sending that parameter,
retry. Same shape as the existing native-tool-calling and streaming fallbacks:
try the richer form, notice the refusal, continue in the plainer one.
"""

import io
import json
import sys
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402

#: Verbatim from the gateway that prompted this.
REAL_LITELLM = ("litellm.InternalServerError: Custom_openaiException - "
                "AsyncCompletions.create() got an unexpected keyword argument "
                "'top_k'\n\nLiteLLM: model group 'Qwen3.8-flash-next-coder' "
                "failed")


def client(sampling):
    c = A.ChatClient.__new__(A.ChatClient)
    c.cfg = {"sampling": dict(sampling), "temperature": 0.0}
    c._drop_params = set()
    c._wrap_params = set()
    return c


class TestRefusalIsRecognised(unittest.TestCase):
    def test_the_real_litellm_body(self):
        self.assertEqual(A.unsupported_param(REAL_LITELLM), "top_k")

    def test_the_openai_wording(self):
        self.assertEqual(
            A.unsupported_param('{"error":{"message":"Unrecognized request '
                                'argument supplied: min_p"}}'), "min_p")

    def test_the_unsupported_parameter_wording(self):
        self.assertEqual(
            A.unsupported_param("Unsupported parameter: 'top_k' is not "
                                "supported with this model"), "top_k")

    def test_unrelated_failures_name_nothing(self):
        """Must not fire on a real server error, or the client would start
        deleting sampler settings for the wrong reason."""
        for d in ("HTTP 500 model crashed", "context length exceeded",
                  "Failed to load model", '{"error":"terminated"}', "", None):
            with self.subTest(d=d):
                self.assertIsNone(A.unsupported_param(d))


class TestSamplingHonoursTheDropSet(unittest.TestCase):
    SAMPLING = {"temperature": 0.6, "top_p": 0.95, "top_k": 20,
                "min_p": 0.0, "presence_penalty": 0.0, "seed": 20260812}

    def test_nothing_is_dropped_by_default(self):
        self.assertEqual(client(self.SAMPLING).sampling(), self.SAMPLING)

    def test_a_dropped_param_stops_being_sent(self):
        c = client(self.SAMPLING)
        c._drop_params.add("top_k")
        s = c.sampling()
        self.assertNotIn("top_k", s)
        self.assertIn("top_p", s)
        self.assertIn("temperature", s)

    def test_both_refused_params_can_be_dropped(self):
        """The real backend refuses two, one per round trip."""
        c = client(self.SAMPLING)
        c._drop_params.update({"top_k", "min_p"})
        self.assertEqual(set(c.sampling()),
                         {"temperature", "top_p", "presence_penalty", "seed"})

    def test_a_legacy_config_with_only_temperature_still_works(self):
        c = A.ChatClient.__new__(A.ChatClient)
        c.cfg = {"temperature": 0.2}
        c._drop_params = set()
        self.assertEqual(c.sampling(), {"temperature": 0.2})

    def test_dropping_everything_leaves_a_valid_empty_sampler(self):
        c = client(self.SAMPLING)
        c._drop_params.update(self.SAMPLING)
        self.assertEqual(c.sampling(), {})


class TestTheRequestIsRebuiltPerAttempt(unittest.TestCase):
    """The fix is useless if the retry re-sends the original bytes."""

    def test_the_request_is_built_inside_the_retry_loop(self):
        src = (ROOT / "harness" / "audit_runner.py").read_text(encoding="utf-8")
        body = src[src.index("    def _open(self, payload):"):]
        body = body[:body.index("\n    def ", 10)]
        loop = body.index('for attempt in range(')
        built = body.index("urllib.request.Request(")
        self.assertGreater(built, loop,
                           "the request must be rebuilt per attempt, or a "
                           "dropped param never reaches the wire")


class TestOnlyConfiguredParamsAreDropped(unittest.TestCase):
    """Drive _open against a refusing server. A backend naming something that
    was never in our sampling block must not have it 'dropped' -- that would
    silently mask a real error as a handled one."""

    def _open_against(self, detail, sampling, codes=(500,)):
        """Returns (dropped, attempts). Server refuses, then succeeds."""
        import urllib.error
        c = A.ChatClient.__new__(A.ChatClient)
        c.cfg = {"sampling": dict(sampling), "temperature": 0.0,
                 "api_key": "k", "max_retries": 4, "request_timeout": 5,
                 "retry_delay": 0}
        c.url = "http://127.0.0.1:1/v1/chat/completions"
        c._drop_params = set()
        seen = {"n": 0}
        sentinel = object()

        def fake_urlopen(req, timeout=None):
            seen["n"] += 1
            if seen["n"] <= len(codes):
                raise urllib.error.HTTPError(
                    c.url, codes[seen["n"] - 1], "err", {},
                    io.BytesIO(detail.encode()))
            return sentinel

        with mock.patch.object(A.urllib.request, "urlopen", fake_urlopen), \
             mock.patch.object(A.time, "sleep", lambda *_: None):
            got = c._open({"model": "m", "messages": [], **c.sampling()})
        assert got is sentinel
        return c._drop_params, seen["n"]

    def test_a_configured_param_is_first_moved_into_extra_body(self):
        """LiteLLM's custom_openai provider refuses top_k at the top level
        but forwards extra_body as-is; dropping it straight away is how the
        2026-11 Flash Next bench ran on llama.cpp's defaults, unrecorded."""
        dropped, attempts = self._open_against(
            REAL_LITELLM, {"temperature": 0.6, "top_k": 20})
        self.assertEqual(dropped, set())
        self.assertEqual(attempts, 2)

    def test_refused_again_inside_extra_body_it_is_dropped(self):
        dropped, attempts = self._open_against(
            REAL_LITELLM, {"temperature": 0.6, "top_k": 20}, codes=(500, 500))
        self.assertEqual(dropped, {"top_k"})
        self.assertEqual(attempts, 3)

    def test_an_unconfigured_param_is_not_dropped(self):
        """The backend names `top_k`, but we never sent it. Dropping it would
        turn a genuine server error into a silently handled one."""
        dropped, _ = self._open_against(
            REAL_LITELLM, {"temperature": 0.6}, codes=(500, 500, 500))
        self.assertEqual(dropped, set())

    def test_two_refusals_in_a_row_are_both_dropped(self):
        """What the real backend did: top_k first, then min_p."""
        import urllib.error
        c = A.ChatClient.__new__(A.ChatClient)
        c.cfg = {"sampling": {"temperature": 0.6, "top_k": 20, "min_p": 0.0},
                 "temperature": 0.0, "api_key": "k", "max_retries": 4,
                 "request_timeout": 5, "retry_delay": 0}
        c.url = "http://127.0.0.1:1/v1/chat/completions"
        c._drop_params = set()
        bodies = [REAL_LITELLM,
                  "got an unexpected keyword argument 'min_p'"]
        seen = {"n": 0}
        sentinel = object()

        def fake_urlopen(req, timeout=None):
            if seen["n"] < len(bodies):
                d = bodies[seen["n"]]
                seen["n"] += 1
                raise urllib.error.HTTPError(c.url, 500, "e", {},
                                             io.BytesIO(d.encode()))
            return sentinel

        with mock.patch.object(A.urllib.request, "urlopen", fake_urlopen), \
             mock.patch.object(A.time, "sleep", lambda *_: None):
            c._open({"model": "m", "messages": [], **c.sampling()})
        self.assertEqual(c._drop_params, set())
        self.assertEqual(c.sampling(), {"temperature": 0.6,
                                        "extra_body": {"top_k": 20, "min_p": 0.0}})
        self.assertEqual(c.sampler_fallback(),
                         {"moved_to_extra_body": ["min_p", "top_k"]})

    def test_the_payload_actually_loses_the_param(self):
        """The whole point: the retry must send the smaller body, not the
        original bytes."""
        import urllib.error
        sent = []
        c = A.ChatClient.__new__(A.ChatClient)
        c.cfg = {"sampling": {"temperature": 0.6, "top_k": 20},
                 "temperature": 0.0, "api_key": "k", "max_retries": 4,
                 "request_timeout": 5, "retry_delay": 0}
        c.url = "http://127.0.0.1:1/v1/chat/completions"
        c._drop_params = set()
        sentinel = object()

        def fake_urlopen(req, timeout=None):
            sent.append(json.loads(req.data.decode()))
            if len(sent) == 1:
                raise urllib.error.HTTPError(
                    c.url, 500, "e", {}, io.BytesIO(REAL_LITELLM.encode()))
            return sentinel

        with mock.patch.object(A.urllib.request, "urlopen", fake_urlopen), \
             mock.patch.object(A.time, "sleep", lambda *_: None):
            c._open({"model": "m", "messages": [], **c.sampling()})
        self.assertIn("top_k", sent[0])
        self.assertNotIn("top_k", sent[1])
        self.assertEqual(sent[1]["extra_body"], {"top_k": 20})
        self.assertIn("temperature", sent[1])


def refusing_client(sampling, bodies, max_retries=4, code=500):
    """A client whose server refuses with `bodies` in turn, then succeeds.
    Returns (client, sent payloads, result-or-exception)."""
    import urllib.error
    c = A.ChatClient.__new__(A.ChatClient)
    c.cfg = {"sampling": dict(sampling), "temperature": 0.0, "api_key": "k",
             "max_retries": max_retries, "request_timeout": 5, "retry_delay": 0}
    c.url = "http://127.0.0.1:1/v1/chat/completions"
    c._drop_params, c._wrap_params = set(), set()
    sent, sentinel = [], object()

    def fake_urlopen(req, timeout=None):
        sent.append(json.loads(req.data.decode()))
        if len(sent) <= len(bodies):
            raise urllib.error.HTTPError(c.url, code, "e", {},
                                         io.BytesIO(bodies[len(sent) - 1].encode()))
        return sentinel

    with mock.patch.object(A.urllib.request, "urlopen", fake_urlopen),          mock.patch.object(A.time, "sleep", lambda *_: None):
        try:
            got = c._open({"model": "m", "messages": [], **c.sampling()})
        except Exception as e:                      # noqa: BLE001
            got = e
    return c, sent, (got is sentinel) or got


class TestExtraBodyFallback(unittest.TestCase):
    TK = "got an unexpected keyword argument 'top_k'"
    MP = "got an unexpected keyword argument 'min_p'"

    def test_refusals_do_not_spend_retries(self):
        """Two params each refused twice is four refusals: with max_retries
        4 that used to exhaust the client before the real request went."""
        c, sent, ok = refusing_client({"temperature": 0.6, "top_k": 20, "min_p": 0.0},
                                      [self.TK, self.MP, self.TK, self.MP])
        self.assertIs(ok, True)
        self.assertEqual(c._drop_params, {"top_k", "min_p"})
        self.assertNotIn("extra_body", sent[-1])
        self.assertEqual(c.sampler_fallback(), {"dropped": ["min_p", "top_k"]})

    def test_a_server_refusing_extra_body_drops_what_was_in_it(self):
        c, sent, ok = refusing_client(
            {"temperature": 0.6, "top_k": 20},
            [self.TK, "Unrecognized request argument supplied: extra_body"])
        self.assertIs(ok, True)
        self.assertEqual(c._drop_params, {"top_k"})
        self.assertEqual(sent[-1], {"model": "m", "messages": [], "temperature": 0.6})

    def test_a_configured_extra_body_is_sent_and_merged(self):
        c = client({"temperature": 1.0, "extra_body": {"reasoning_effort": "medium"},
                    "top_k": 20})
        c._wrap_params.add("top_k")
        self.assertEqual(c.sampling(), {"temperature": 1.0, "extra_body":
                                        {"reasoning_effort": "medium", "top_k": 20}})

    def test_a_refused_param_from_the_configured_extra_body_is_dropped(self):
        c, sent, ok = refusing_client(
            {"temperature": 0.6, "extra_body": {"min_p": 0.0}},
            ["Unsupported parameter: 'min_p'"])
        self.assertIs(ok, True)
        self.assertEqual(c._drop_params, {"min_p"})
        self.assertNotIn("extra_body", sent[-1])

    def test_nothing_changed_means_nothing_recorded(self):
        self.assertEqual(client({"temperature": 0.6, "top_k": 20}).sampler_fallback(), {})


class TestAuthFailuresAreFatal(unittest.TestCase):
    """A 401 was retried with no output until the retries ran out."""

    def test_401_and_403_raise_at_once(self):
        for code in (401, 403):
            with self.subTest(code=code):
                _c, sent, got = refusing_client(
                    {"temperature": 0.6}, ['{"error":{"message":"bad key"}}'] * 9,
                    max_retries=8, code=code)
                self.assertIsInstance(got, A.FatalAPIError)
                self.assertIn(str(code), str(got))
                self.assertEqual(len(sent), 1)


class TestTheReportSaysHowItWasSampled(unittest.TestCase):
    def meta(self, stats_extra):
        import tempfile
        stats = {"requests": 1, "prompt_tokens": 10, "completion_tokens": 5,
                 "tool_calls": 0, "seconds": 1.0, "gate_ok": True, **stats_extra}
        totals = {k: stats[k] for k in ("requests", "prompt_tokens",
                                        "completion_tokens", "tool_calls", "seconds")}
        cfg = {"model": "m", "base_url": "http://x/v1",
               "sampling": {"temperature": 1.0, "top_k": 20}}
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "report.md").write_text("# Report\n", encoding="utf-8")
            A.append_run_metadata(Path(td), cfg, "rid", {"phase0_recon": stats},
                                  totals, {"commit": "abc"}, "now")
            return (Path(td) / "report.md").read_text(encoding="utf-8")

    def test_the_configured_samplers_are_listed(self):
        self.assertIn("**Sampling:** temperature=1.0, top_k=20\n", self.meta({}))

    def test_a_fallback_is_named_next_to_them(self):
        out = self.meta({"sampler_fallback": {"dropped": ["top_k"]}})
        self.assertIn("top_k=20  ·  **dropped:** top_k", out)


if __name__ == "__main__":
    unittest.main(verbosity=1)
