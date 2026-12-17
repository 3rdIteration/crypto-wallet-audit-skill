# Local models: what to run, how much context, what to expect

These notes come from running the harness on one machine between October and December 2026. They cover which local models are worth using, how much context they need, how fast they are, and how accurate they were on wallet code. The figures come from single runs on a handful of targets, and run-to-run variance is large (see [Noise](#noise-read-this-before-comparing-numbers)). Treat them as a starting point and re-bench when you add a model.

For a one-line-per-model summary by role, and the one-GPU pool layout, see *Which model for which role* in [HARNESS.md](HARNESS.md#which-model-for-which-role).

## Short version

- **Best local model so far: Qwen4-35B-A3B on ninfer.** It is the most accurate on the scorecard (65%), and with 4 lanes it runs a full audit in about an hour. The 27B dense model takes about 11 hours for the same work.
- **Qwen3.8-27B (dense) is the solid fallback.** Run it at reasoning effort `medium`. On this harness, medium was as accurate as `xhigh` at about half the time and tokens.
- **Muse Glimmer 30B and Gemma 4 31B work, but they are complementary at best.** Muse produced more findings than Qwen4, and every serious one we checked was false. Gemma found little.
- **Small models (under ~26B, or ~3B active with older MoEs) are for legwork only.** When they get a verdict right, it is often for the wrong reason.
- **Context: 128k is the floor and 262k is the target.** The deep phases run at 125–165k tokens per request, and the report phase starts at about 100k. Context beyond 262k helps only for whole-application questions, and that use is untested (see [Beyond 262k](#beyond-262k-800k-and-1m)).
- **The server matters as much as the model.** Audits are bound by prefill, not decode. A server that keeps long prompts cached (ninfer, llama.cpp) is several times faster than one that drops them.
- **Every finding still needs a human check.** The harness's verifier is not a substitute: its REAL verdict has passed false Highs and rejected real bugs.

## Hardware used

- One RTX 5090 (32 GB VRAM).
- 31 GB of system RAM.
- Windows 11, with ninfer and NInferno running in WSL2 and llama.cpp running natively.

Anything below about 24 GB of VRAM will need smaller quants or less context than shown here. RAM was the limiting factor more than once:
- ninfer pins about 9 GB of host RAM for the 27B.
- Qwen4's PLE table needs about 11 GB of host RAM.
- Running two ninfer jobs at once caused connection resets.

## The models

| Model | Type | Server / quant | Context used | Full audit (pico-signer)¹ | Scorecard² |
|---|---|---|---|---|---|
| **Qwen4-35B-A3B** | MoE, ~3B active | ninfer (NInfer format, 34 GB, PLE table in host RAM) | 262k × 4 lanes (one lane fits 819k) | **1 h 06 m**: 10 findings + 1 unverified, 7 FF, 5 CB | **65%** (43/77 passed) at effort `high` |
| **Qwen3.8-27B** | dense | ninfer NVFP4 (23.7 GB) or llama.cpp Q4_K_XL/Q5_K_XL | 196–262k | 11 h 27 m on 1 slot: 13 findings, 7 FF, 3 CB | 58–59% at `medium` and at `xhigh` |
| Qwen3.8 Flash Next | MoE | llama.cpp (on a second machine) | 262k × 2 | not run on the current harness; an older version took ~59 h at 131k | 63% (on 68 tasks) |
| Muse Glimmer 30B | dense | NInferno or llama.cpp, Q4_K_M (21.5 GB at 131k) | 131k × 1 | ~2 h 20 m: 14 findings, 7 FF, 5 CB | not benched |
| Gemma 4 31B | dense | NInferno or llama.cpp, Q4_K_XL (29.6 GB at 131k) | 131k × 1 | ~2 h 05 m: 6 findings, 2 FF, 2 CB | not benched |
| Qwen3.6-35B-A3B | MoE, ~3B active | LM Studio | 262k | not run | 5/43 defects found; unfit for judging |

¹ A full suite at defaults: main report + free-form (FF) + comment-blind (CB) passes. The harness changed a little between these runs, so compare times more than finding counts.

² The scorecard bench: 76–77 paired tasks at the commit before and after a real fix. Scores are the mean task score. See [Accuracy](#accuracy).

### Per-model notes

**Qwen4-35B-A3B**
- Reasoning efforts are `off`, `none`, `low`, `high` and `xhigh`; there is no `medium`. We ran it at `high`.
- It makes many more tool calls than the 27B: 122M input tokens against 36M on the same bench. With caching this cost little.
- **Host RAM.** ninfer places its 10.7 GiB n-gram PLE table in host RAM only if the table plus an 8 GiB reserve fit.
  - Under WSL that needs about 26 GB of WSL memory (`memory=` in `.wslconfig`). At 24 GB it fell short.
  - Otherwise the table is read from disk, and prefill drops from about 37k to about 6k tokens/s.
- Speed with the table in RAM:
  - Prefill: about 37–39k tokens/s.
  - Decode: about 360–430 tokens/s for one request, and about 240 per request with 4 in flight.
- Over-sized configs fail at startup with `routed_swiglu CPU: unsupported profile`. That means the model does not fit in VRAM.
- Strengths: deeper than the 27B on PSBT change and transaction logic. It found SeedSigner #1102, a real bug fixed later, through the free-form pass and the near-miss list.
- Weaknesses: the 27B was stronger on some parsing paths (the BBQr zlib path, message truncation). Its overviews can lead with a false finding, so check the top items.

**Qwen3.8-27B**
- ninfer's chat template defaults to `xhigh`, so a config that sets no effort runs at `xhigh`. Set `medium` explicitly.
- At temperature 0.6 it looped: 11 replies hit the 65k reply cap. At temperature 1.0 (the vendor's setting) the cap hits nearly stopped and accuracy was unchanged.
- It is reliable on evidence, and gates usually pass first time.
- Decode falls to about 140 tokens/s at long context, and a full audit generates about 4–5M output tokens. That is where the 11 hours go.
- Its phase 0–1 time badly underestimates a full run, because the later phases are where most of its reasoning tokens go.

**Muse Glimmer 30B**
- Reasoning is set with the chat-template kwarg `reasoning_strength`. At `xhigh`, the model screen took 40 minutes and left batches unjudged, so turn thinking off for the screen (`model_screen.extra`).
- **Goldfish, December 2026:** a defaults-only run took 4 h 21 m. It produced 17 findings plus 22 from the extra passes, including 1 Critical and about 10 High. Every serious claim we checked against the code was false:
  - a PSBT v2 show-versus-sign mismatch,
  - a segwit amount trusted without the previous transaction,
  - a Base64 terminator overflow,
  - UR fragment lengths,
  - the passphrase not being wiped,
  - change accepted from another account.
- Useful as a second opinion only if someone has time to triage it.

**Gemma 4 31B**
- Thinking is off by default in its template (`enable_thinking`).
- It is fast per token, but its behaviour varies a lot between runs. One phase-1 run made 8 requests where another made 84.
- It found little in a full audit. Its C-module findings were its own, but one "Critical" timing leak was in a pure-Python fallback the device does not use.

**Small models**
- In the October bench every small model passed the inventory (legwork) task, but none was a reliable judge. qwen3.5-9b and nemotron-3-nano passed some verdict tasks for the wrong reason. gemma-4-26b-a4b was the best of them and four times the 27B's speed, so it is the choice for legwork.
- gemma-4-12b calls nearly every defect CLEAN and loops to the tool cap.

## Accuracy

### The scorecard bench

[`scorecard/`](scorecard/README.md) turns defects that projects later fixed into paired tasks: one at the commit before the fix (expect DEFECT) and one at the fix (expect CLEAN). `bench.py` runs them through the harness's own tool loop.

| Run | Mean | Passed | DEFECT found (of 43) | CLEAN kept (of 33–34) | Wall time |
|---|---|---|---|---|---|
| Qwen4-35B-A3B, `high`, 4 lanes | **65%** | 43/77 | **17** | 29 | **0.8 h** |
| Qwen3.8 Flash Next (68 comparable tasks) | 63% | 38/68 | — | — | — |
| Qwen3.8-27B, `medium`, 4 slots | 59% | 38/76 | 14 | 27 | 2.2 h |
| Qwen3.8-27B, `xhigh`, 4 slots | 58% | 38/76 | 15 | 25 | 3.9 h |
| Qwen3.8-27B, `medium`, no code execution | 57% | 36/76 | 9 | 29 | ~3.2 h |
| Qwen3.6-27B NVFP4 (October) | — | — | 12 | 23 | 6.8 h |
| Qwen3.6-35B-A3B (October) | — | — | 5 | 24 | 9.2 h |

What this shows:
- **Missing bugs is the weak spot for every model.** Even the best run found under half of the planted-by-history defects. Calling fixed code CLEAN is much easier.
- **Effort.** For the 27B, `medium` and `xhigh` agree on 58 of 76 tasks, and each wins 9 of the rest: that is noise. `medium` costs about half the tokens.
- **Code execution.** Blocking it (the harness's no-execution rule) moved the score by 2 points, within noise. Only one task genuinely needed it: a hand-computed bech32m checksum.
- **Comments.** Removing every comment and doc file (comment-blind) moved the 27B's defect count from 12 to 14. That is also within noise.

### Known-bug recall on real trees

We took Jade 1.0.40 and Coldcard v5.5.1, both from before a year of security fixes, and scored each approach against the fixes that followed (27 Jade bugs, 32 Coldcard). All runs used Qwen4-35B-A3B.

| Approach | Jade (of 27) | Coldcard (of 32) | Time |
|---|---|---|---|
| A self-directed coding agent (OpenCode, same model, no shell) | 0 | 0 | 9 / 13 min |
| Harness, default passes | 7 | 5 | ~3.7 h / ~4.3 h |
| + per-file pass (`--perfile`) | 10 | 6 | +2 h 19 m / +6 h 11 m |
| + per-module pass (`--permodule`) | 10 | 8 | +46 m / +1 h 15 m |

- **The harness's structure matters more than the model.** The same model, self-directed, found none of these bugs. On Coldcard's entropy bug it read the guard and called it safe.
- **Neither approach finds bugs whose logic spans many files.** Examples: a logout accepted from another connection, and a staged PSBT changed after review. These sit in no single file or module.
- **The per-module pass found two bugs nothing else did.** Both were "every path to this action applies guard X except one". That shape is what the selective mode (`--permodule-selective`) targets.
- **About a third of the extra passes' findings were real bugs that were fixed later.** The rest was mostly host tools, simulators, test builds and by-design behaviour.

### Noise: read this before comparing numbers

- **Scorecard.** Two runs that differ only in a setting that turned out not to matter (effort, comments, code execution) flip 17–21 of 76 tasks either way. Differences of a few points between models or settings are not meaningful.
- **Full audits.** Four full audits of the same tree with the same 27B (one at `xhigh`, three at `medium`) gave between 18 and 29 findings. Only 5 appeared in every run, and three of the runs together raised about 51 distinct issues. A High found by two runs was missing from the other two. One run per setting cannot rank settings.
- **Getting more coverage.** Coverage grows more from running a different pass (free-form, blind, checklist, per-file) or a second model than from re-running the same one. Expect most of the second model's extra findings to be false.

## Context: how much is needed

Set `context_tokens` to the window the server really loaded. The harness then budgets each request by that window:
- At 262k it allows a prompt of about 225k, after `context_safety_margin` and the reply floor (`min_reply_tokens`).
- When a request would overflow, it elides old tool outputs.
- If the server still rejects a request, it cuts another quarter and retries. Three overflows in a row on the same request are fatal.

What each part of a run actually used:

| Work | Typical request size | Notes |
|---|---|---|
| Phases 0–1 (recon, sweeps) | well under 100k | Bench tasks never exceeded ~71k. |
| Deep phases (2b, 2c, deep dives, free-form, blind, checklist) | **125–165k** | These grow with tool output until trimmed. Long free-form and checklist passes overflowed 262k more than once and recovered. |
| Phase 5, the report | starts at ~100k | The notes are inlined (a 403k-character brief on SeedSigner). At 196k one run overflowed before the trimming fixes. |
| Per-file pass | median 14–21k, p99 36–72k, max 173k | One file plus a shared brief, ~9 tool calls. |
| Per-module pass | ~110k | 60k of a module's own files plus 50k of its closest neighbours. |
| Model screen | small | 100 prose windows per prompt, thinking off. |

What that means for choosing a window:
- **Under 128k:** the deep phases spend their time re-reading what was elided, and can run out of tool calls before they write their artifact. Not recommended.
- **128–196k:** this works. Expect more trimming, and in phase 5 more repair rounds.
- **262k:** the target. Every known-bug file set we measured fits easily. The largest, Jade's sensitive-data wipe across 8 files, is about 110k.

### Context and concurrency share one budget

Some servers (ninfer, llama.cpp with `--kv-unified`) give all slots one shared KV pool. The 27B's deep phases run at 125–165k per request, so a pool of about 280k holds about two requests at once, whatever the slot count. Qwen4 at 262k has a pool of about 812k, which holds about three full contexts.

Set `kv_pool_tokens` and `server_slots` in the config so that the harness queues requests instead of letting the server stall them. For ninfer, a reply reserve of 8k (`kv_reply_reserve`) is enough.

### Beyond 262k: 800k and 1M

Qwen4-35B-A3B fits 819k tokens on one 32 GB card with one lane. It passed a needle test at 796k, with a 31-second first token at about 25k tokens/s of prefill.

Who could use that context:
- **Tracing one bug:** gains nothing, since 262k already holds every bug's files.
- **Whole firmware:** gains nothing either. Jade and Coldcard are about 1.2–1.3M tokens in scope, so they do not fit even in 1M.
- **A whole application layer:** this is where it could help. Coldcard's `shared/` is 534k, and Jade's `main/` is 678k without the UI or 780k with it. The bugs that every pass missed are mostly "every path to action X must check Y" bugs, and with the whole app in context a model can list those paths itself.

How we would use it:
- Make the app the cached prefix.
- Ask short, targeted questions after it, such as "list every path that ends in signing, with the checks on each".
- Do not ask "find all the bugs" over 500k tokens.

How well a ~3B-active model reasons across 500k+ tokens is unmeasured. Finding a needle is easier than comparing paths.

## Servers

| Server | Runs | Notes |
|---|---|---|
| **ninfer** | Qwen3.5/3.8 dense and MoE, Qwen4, Flash Next, GLM5Next | Fastest for the models it supports. 27B: 9.7k prefill at 32k, 4.1k at 242k. Qwen4: ~37k. Shared KV pool with request pausing. No logprobs. On WSL, a long-lived server can make new `wsl` sessions fail, and the localhost relay occasionally resets connections. |
| **llama.cpp** | almost everything (Gemma 4, Muse Glimmer) | Keeps 200k+ contexts cached, so follow-ups re-process only a few tokens. Uses ~1 GB less VRAM than LM Studio and is faster. MTP or DFlash drafting roughly halves generation time. |
| **NInferno** | Gemma 4, Muse Glimmer, Qwen3.8 | A modest gain over llama.cpp for Gemma and Muse: their advertised speedup is in decode, and audits are prefill-bound. Slower than ninfer for the 27B. |
| **LM Studio** | everything | Easy, but it dropped its cache on a 251k follow-up and took 207 s to re-prefill (its prompt-cache RAM limit). Not recommended for long audits. |

Through a gateway (LiteLLM with a `custom_openai` provider), some sampling parameters are lost:
- `top_k` and `min_p` are refused.
- A top-level `reasoning_effort` is silently dropped, so the run goes at the template's default (`xhigh` for Qwen3.8).

Pass all three in `extra_body`, then check the server log to confirm which effort it applied.

## Settings that mattered

- **Temperature.** Follow the model vendor's sampling (Qwen: temperature 1.0, top_p 0.95, top_k 20, min_p 0). Low temperature made the 27B loop on ninfer.

  The config's top-level `temperature: 0.0` applies to deterministic helper calls. The `sampling` block is what the model's main turns use:

  ```json
  "sampling": {"temperature": 1.0, "top_p": 0.95, "top_k": 20, "min_p": 0.0,
               "seed": 20260812, "reasoning_effort": "high"},
  "context_tokens": 262144,
  "min_reply_tokens": 24576,
  "server_slots": 4,
  "kv_pool_tokens": 765000,
  "kv_reply_reserve": 8192
  ```

- **Reasoning effort.** Use `medium` for the 27B and `high` for Qwen4. On a server bound by KV and prefill, lower effort saves tokens but less wall time than you would expect.
- **Thinking for the model screen.** Turn it off. The screen asks for none in both common spellings, and a config can add its own kwarg (`model_screen.extra`). With thinking off, the 27B batched 100 windows per prompt and caught all of 96 planted injections, with 0 false positives in 513 clean windows.
- **Lanes.** More lanes help only while the KV pool has room. For the 27B, 4 slots ran at about 2 in flight. For Qwen4, 4 lanes at 262k is the sweet spot.
- **One job per server.** Two audits on one ninfer instance caused connection resets on a 31 GB machine.

## What a local model will not do for you

- **Every finding still needs a person to check it.** The harness's gates check structure, not truth.
  - The per-file and per-module verifiers passed at least one false High.
  - They rejected real bugs as "mitigated elsewhere".
- **The "independent" passes cost more model time but are where most new real finds came from.** These are free-form, comment-blind, checklist, per-file and per-module. They also add most of the noise.
- **No local model we tried finds bugs whose logic spans many files on its own.** The guard and "every path" style of questioning is the current best attempt.
