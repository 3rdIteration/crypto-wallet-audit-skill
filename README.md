# Crypto wallet security audit: skill and harness

An audit **skill** and an audit **harness** for **Bitcoin and cryptocurrency wallet codebases**: hardware wallet firmware, secure-element applets, Android/Linux wallet devices, companion apps and drivers, and software wallets. Together they make instruction-following LLMs, including models small enough to run locally on one GPU, work as methodical security auditors.

- **The skill** (`SKILL.md`, `runbook/`, `modules/`, `reference/`) is the audit knowledge written as procedure: a phased runbook, regex sweeps, a vulnerability catalogue, transaction and entropy checklists, and BAD/GOOD code examples. Any tool-using agent (Claude Code, opencode, Cline) can follow it directly.
- **The harness** (`harness/audit_runner.py`) is the main way to run it. It steps a model through the audit one phase at a time, each phase in a fresh conversation with exactly the parts of the skill it needs. A phase cannot finish until its output file exists and passes a check. Independent passes, verifiers and plain-language overviews are built around that.

What the harness adds:

- **Runs against any OpenAI-compatible endpoint**: llama.cpp, LM Studio, vLLM, LiteLLM or a hosted API. It uses the Python standard library only.
- **Treats the target as hostile.** The model's shell commands are read-only and run in a container with no network. No target code is ever run. A prompt-injection scan runs before the model sees anything.
- **More than one look at the code.** The structured phases are followed by independent passes the model plans itself: free-form, comment-blind and checklist. Optional per-file and per-module passes read the code whole.
- **Evidence-first.** Every finding needs file:line and quoted code, and the harness checks both against the pinned tree. A finding whose trace is unfinished is reported as `UNVERIFIED`, never asserted.
- **Readable output.** The output is a full technical report, a list of near misses for a second reviewer, and a plain-language overview for readers who are not developers.

**Full harness documentation: [HARNESS.md](HARNESS.md).** Which models work, and how much hardware and context they need: [MODELS.md](MODELS.md).

## Quick start (harness)

Prerequisites: Python 3.9+, Docker or Podman (for the sandboxed shell), a model server, and the **target repository checked out**.

```bash
cd harness
copy config.example.json config.json            # set model, base_url, context_tokens
python audit_runner.py --self-test              # checks the tool engine, no server needed
python audit_runner.py --repo /path/to/target   # full audit
python overview_review.py --config config.json --notes /path/to/audits/<repo>/<run>   # plain-language overview
```

A full suite on a mid-size firmware tree takes about an hour on Qwen4-35B-A3B (a mixture-of-experts model) and many hours on a dense 27B model. [MODELS.md](MODELS.md) has the measurements.

## Ways to run it

Every way needs the **target repository checked out**. The ways differ in how much of the procedure the tooling enforces and how much is left to the model.

| Way | What it is | Best for |
|---|---|---|
| [Python harness](#python-harness-harness) (main) | `harness/audit_runner.py` steps any model through each phase in a fresh session and checks each phase's output before moving on | Local models; unattended and batch runs; the most thorough audit |
| [Agent skill](#as-an-agent-skill-claude-code-opencode-cline) | Your agent (Claude Code, opencode, Cline…) reads `SKILL.md` and runs the runbook itself | Strong hosted models; interactive work |
| [Single prompt](#single-prompt-edition-paste-and-go) | `SINGLE_PROMPT.md` as the whole system prompt | Agents without skill support; a redundant umbrella re-check |
| [Manual](#manual-chat-no-tools) | Paste the skill into a chat and run the sweeps yourself | No tool access at all |

### Python harness (`harness/`)

`audit_runner.py` drives any OpenAI-compatible endpoint (llama.cpp, LM Studio, vLLM, LiteLLM, a hosted API) through the phases one at a time. Each phase is a fresh conversation with exactly the skill files it needs injected, and it cannot finish until its artifact exists and passes a gate. It uses the Python standard library only. The model's shell commands run read-only in a container with no network (see *Security model* in [HARNESS.md](HARNESS.md#security-model-the-target-is-hostile)), and the harness runs no target code.

See the [quick start](#quick-start-harness) above for the first run.

What it can do, all documented in [HARNESS.md](HARNESS.md):

| Task | Command |
|---|---|
| Full audit: phases 0–5, then the free-form, comment-blind and checklist passes | `audit_runner.py --repo <target>` |
| A folder of targets, one after another | `audit_runner.py --batch-dir <dir>` |
| Every code file read whole, or files that call each other read together (optional, slower) | `audit_runner.py --perfile` / `--permodule-selective`, or `perfile.py` / `permodule.py` on a finished run |
| A second model's verdict on what the audit saw but dropped | `nearmiss_verify.py --notes <run>` |
| A plain-language summary for non-developers | `overview_review.py --notes <run>` |
| One overview from several runs or models of the same repo | `overview_multi.py --repo-dir <audits>/<repo>` |
| Only what changed since the last audit | `diff_review.py --repo <target> --diff A..B` or `--since-last` |
| Each tagged release or commit in full | `release_runner.py` |
| A GitHub pull request: code, claims and discussion, in Docker | `pr_review_docker.py --pr <url>` |
| Compare models on scored tasks before choosing one | `bench.py`; whole audits against real fixes: [`scorecard/`](scorecard/README.md) |

Which models work, how fast, and how much context each phase needs: [MODELS.md](MODELS.md).

### As an agent skill (Claude Code, opencode, Cline)

Prerequisites: a tool-using agent (the model needs shell and file access) and `ripgrep`.

**Claude Code**

```bash
cp -r <skill-dir> ~/.claude/skills/crypto-wallet-security-audit
```
Then, in a session opened at the target repo: *"Use the crypto-wallet-security-audit skill to audit this repository."*

**opencode**

```bash
cd /path/to/target-repo
opencode
```
> Read `<skill-dir>/SKILL.md` and follow it to audit this repository. The target is *Trezor Safe 3* (see `<skill-dir>/reference/DEVICE_PROFILES.md`).

(`<skill-dir>` = path to your checkout of this repo.)

opencode does not auto-load `SKILL.md`, and a one-time read decays over a long session, so phases get skipped. Use persistent injection (`opencode.json` `instructions`, or a target-repo `AGENTS.md`) and consider one session per phase. [HARNESS.md](HARNESS.md#making-generic-agents-follow-the-skill-opencode-cline-) has copy-paste configs, and `harness/AGENTS.md.example` is a ready template.

**Cline / Roo Code**

Point the agent at the skill: *"Read `<path>/SKILL.md` and follow it to audit this repository."* Or copy `SKILL.md` into your rules file and keep the repo in your workspace.

### Single-prompt edition (paste-and-go)

Use `SINGLE_PROMPT.md` as the entire system or first prompt. It has the same rules, condensed, plus the redundant umbrella check, which re-sweeps the whole repo for each principle family through subagents. It is slower and uses more tokens by design, which suits local models where that cost is acceptable.

### Manual (chat, no tools)

Paste `SKILL.md`, then the module matching your target. Run the sweeps from `reference/REGEX_SWEEPS.md` yourself and paste the output back, working through the runbook phases with a person in the loop.

## What an audit produces

The harness writes each run to its own folder outside the target: `<audits>/<repo>/<YYYYMMDD-HHMM>-<tag>/`, with `<audits>` defaulting to an `audits/` folder beside the target. (An agent following the skill writes `audit-notes/` in the target instead.) The main files:

- `report.md`: the audit report. It has a summary, findings by severity, the Critical 10 table, the entropy (M/O/A/T) and transaction-semantics sections, and a **coverage statement** listing every check as applied, N/A or unverifiable. Sections are appended for each independent pass that ran (free-form, comment-blind, checklist, per-file, per-module), for near misses, and for the prompt-injection scan.
- `findings.md`: evidence-cited findings, each with file:line and quoted code.
- `stack-profile.md`, `sweeps.md`, `entropy.md`, `tx-semantics.md` and `umbrella-U-*.md`: the working notes behind the report.
- `freeform-report.md`, `blind-report.md`, `checklist-report.md`, and with the optional passes `perfile-report.md` and `permodule-report.md`: each independent pass's own findings.
- `near-misses.md`: defects a phase saw but could not show a path to, ranked for a reviewer. With `nearmiss_verify.py`, `near-miss-verdicts.md` adds a second model's verdicts.
- `overview-review.md` (from `overview_review.py`): a plain-language review for readers who are not developers. It has an area-by-area scorecard, which the harness rates from the findings' severities rather than leaving to the model, plus what the device does well and what to watch out for. Every Medium-or-worse finding is named. If you add a `review-status.json` recording your verdicts (confirmed, rejected, reported, fixed), the overview follows it.
- `harness-log/`: full transcripts of every phase, plus run stats.

Treat every finding as a lead for a person to check, not a verdict.

## Models and hardware

**[MODELS.md](MODELS.md)** covers which local models were tested (Qwen4-35B-A3B, Qwen3.8-27B, Muse Glimmer, Gemma 4 and others), their speed, accuracy and context needs, and the servers that run them.

- Designed for instruction-following local models (Qwen 27B-class and up) driving an agentic harness. Larger models benefit from the same structure.
- **Context: as large as the model and GPU allow (128k is the floor, 256k+ is what the deep phases want).** Set `context_tokens` to the window the server really loaded. With `min_reply_tokens` the harness reserves only that floor for the reply and shrinks each request's `max_tokens` as the prompt grows. It also calibrates its estimate against the server's own token counts, so a 262k model gets a ~225k-token prompt budget. A run that is short of context re-reads what the guard elided, and can run out of tool calls before it writes its artifact. Per-phase footprints are in [MODELS.md](MODELS.md) and [HARNESS.md](HARNESS.md). Interactive harnesses (opencode etc.) should prefer phase-per-session runs at 128k.
- **How good is an audit?** [`scorecard/`](scorecard/README.md) grades any audit, by this harness or another agent, against defects the projects later fixed. It reports severity-weighted recall per category and can drive paired DEFECT/CLEAN tasks through `harness/bench.py`.
- **Which model for which role:** small local models are useful for legwork, not for judging. See *Which model for which role* in [HARNESS.md](HARNESS.md#which-model-for-which-role) for the bench results, measured VRAM figures, and a one-GPU pool config.
- Use the model vendor's sampling for the main turns (Qwen: temperature 1.0); low temperature made Qwen3.8-27B loop. Keep the model on one principle family per pass — the runbook enforces this.
- The skill is harness-neutral: anything that lets a model read files and run grep works.

## Scope & responsible use

- **The harness treats the target as hostile.** The model's shell commands run in a container with no network and a read-only copy of the target, and a code-driven prompt-injection scan runs before the model sees anything and is appended to every report. See *Security model* in [HARNESS.md](HARNESS.md#security-model-the-target-is-hostile).
- Audit code you are authorized to review. Findings in third-party code should be reported to the vendor (`SECURITY.md`, security@ contact, bug bounty) with reasonable remediation time before any public disclosure.
- Output is **leads and evidence for human review**, not a verdict. Every finding requires manual verification. This skill does not replace a professional security audit.
- Never publish private keys, seeds, or weaponized exploits against devices or users.

## The skill behind it

Expert-level audit prompts assume the model already *knows* what a nonce-reuse bug, a segwit prevout-amount check, or an STM32 RDP level is. Smaller models follow instructions well but lack that reach. The skill encodes the knowledge as **procedure**, which the harness injects phase by phase and an agent can read for itself:

- **A phased runbook** (recon → grep sweeps → critical-path review → **entropy layers (M/O/A/T)** → deep dives → report) that keeps audit state on disk, not in the model's memory — plus an optional subagent verification pass (Phase 3b) that fans full-file reads out to parallel subagents for maximum rigor.
- **A regex sweep library** — every vulnerability class has literal `rg` commands to run, with triage guidance.
- **BAD/GOOD code examples** in C, Rust, Python, JS/TS, and Java (incl. Java Card) — the model compares code against patterns instead of recalling them.
- **Evidence-first rules** — no finding without file:line + quoted code; unfinished traces are reported as `UNVERIFIED`, never asserted. Built to minimize hallucinated findings.
- **Device profiles** for 41 commercial hardware wallets, DIY/community projects (SeedSigner, Krux, Specter DIY, piTrezor, KeyFlint, Kern…), and 18 software wallets — desktop (Bitcoin Core, Electrum, Sparrow, Wasabi…), mobile (BlueWallet, Zeus…), and browser extensions (Rabby, MetaMask…) — with stack, repos, and scope boundaries.

## Layout

```
SKILL.md                  Entry point (role, rules, workflow, module selection)
SINGLE_PROMPT.md          Monolithic paste-and-go edition (same rules, condensed;
                          includes the mandatory redundant umbrella check)
runbook/RUNBOOK.md        The phased audit workflow (0, 1, 2, 2b, 2c, 3, 3b, 4)
HARNESS.md                Harness documentation: phases, passes, modes, sandbox, config
MODELS.md                 Local models tested: speed, accuracy, context, servers
harness/                  audit_runner.py (phased runner: forced injection, gated
                          artifacts, sandboxed read-only tools) plus the passes and
                          modes around it: per-file/per-module passes, near-miss
                          verifier, plain-language overviews, diff, release and
                          PR review, model bench; agent-integration templates
                          (AGENTS.md.example, opencode configs)
modules/                  Stack-specific audit modules (A: MCU firmware, B: Android/Linux
                          device, C: SE/Java Card, D: companion software, E: software wallet)
reference/
  PRINCIPLES.md           Vulnerability catalog P-01…P-26
  REGEX_SWEEPS.md         Sweep recipes SW-01…SW-26 with triage guidance
  ENTROPY_TAXONOMY.md     M/O/A/T entropy layers: per-layer failure modes, determinism
                          labels, mixing rules, detection/tolerance lens (drives Phase 2b)
  TX_SEMANTICS.md         TX-01…TX-36: what each signing-path check must bind and cover
                          (amounts, change, sighash, timelocks, network, PSBT version)
  PLATFORM_FACTS.md       Chip, framework and library facts that live outside the target's
                          source and that a real run got wrong (ESP32, STM32, MicroPython…)
  EXAMPLES_{C,PYTHON,RUST,JS_TS,JAVA}.md
  DEVICE_PROFILES.md      41 commercial + 9 DIY + 18 software targets → stack / repos / modules / scope
  FINDING_TEMPLATE.md     Finding format + severity & confidence rubric
  DEFECT_ATLAS.md         Where each kind of defect has actually happened: ~7,300 fixes and
                          hardening commits from 23 wallet histories + published audits,
                          by class and shape, with real examples and the lesson
  WILD_DEFECTS.md         Per-principle digest of shipped defects (injected into umbrella phases)
atlas/                    The database behind DEFECT_ATLAS.md (defects.jsonl), how it was
                          labelled, and COVERAGE.md: which real fixes these rules would have
                          caught -- see atlas/README.md
scorecard/                803 real defects from the projects' own 2026 fixes, with a scorer
                          that grades any harness's or agent's audit output against them, and
                          paired DEFECT/CLEAN bench tasks — see scorecard/README.md
tests/validate_repo.py    Consistency & regex validation for contributors
```

## As a reference for wallet builders (and their agents)

The catalogue is written as audit criteria, but nearly all of it reads as design
guidance too: each entry says what the failure looks like, why it matters, and what
the safe version is. That makes this repo a reasonable place for an agent **building
or changing** wallet code to look up best practice and known gotchas — not only for
one auditing it.

| If you are working on… | Read |
|---|---|
| Signing, PSBT handling, change detection, address display | `reference/TX_SEMANTICS.md` — every TX entry is phrased as the rule to follow ("hash-bind segwit input amounts to the previous transaction", "display and gate non-default sighash flags"); §8 lists checks that look sufficient but are not |
| Seed generation, RNG, dice/QR/import paths | `reference/ENTROPY_TAXONOMY.md` and `PRINCIPLES.md` P-03…P-05 |
| A specific chip, SDK or library | `reference/PLATFORM_FACTS.md` |
| Build configuration and release profiles | `runbook/RUNBOOK.md`, Phase 0 |
| The safe idiom in your language | `reference/EXAMPLES_{C,PYTHON,RUST,JS_TS,JAVA}.md` — BAD/GOOD pairs |
| What has actually gone wrong in code like yours | `reference/DEFECT_ATLAS.md` — real fixes from 23 wallet histories by class and shape, each with the mechanism and how to avoid it; `atlas/defects.jsonl` to query by repo, file, class or rule |

A few of the gotchas recorded there, each of which turned up in a real codebase:

- **A tracked generated config overrides its defaults.** In ESP-IDF, `sdkconfig.defaults`
  only seeds `sdkconfig` when it is absent, so a committed `sdkconfig` is what
  `idf.py build` uses, whatever the documented file says. Zephyr (`.config` /
  `prj.conf`) and buildroot (`.config` / `defconfig`) behave the same way.
- **Disabling a radio can weaken the RNG.** On ESP32 parts `esp_random()` is a true
  source only while RF is active or the SAR-ADC noise source is enabled. An air-gapped
  build should disable the radio by explicit config (not by absence) *and* say what
  then feeds the RNG.
- **Segwit v0 signatures commit to input amounts the device cannot see.** Without the
  previous transaction, a host can misstate them; taproot commits every input amount.
- **Non-default sighash flags let a host change the transaction after you sign** unless
  they are shown and gated.
- **A guard that decides from request data can be bypassed by omitting it.** "Is this
  our key?" must be answered from what the device derives or proves, not from
  derivation entries the PSBT chose to include.
- **No wallet can verify an imported seed.** A SeedQR or typed mnemonic has whatever
  entropy its creator gave it, and anyone who kept a copy holds the wallet. That is a
  limitation of seed import itself, not a defect to fix or report.
- **A health check that is never called protects nothing** — a dice-fairness helper
  that exists only for the tests, say.

To point an agent at this from a wallet project, a line in its `AGENTS.md` /
`CLAUDE.md` is enough, e.g. *"Before changing signing code, read
`<skill-dir>/reference/TX_SEMANTICS.md` and check the change against every entry it
touches."* As with audit output, treat what these files say as guidance to verify
against your own platform and its documentation, not as a specification. A gotcha
you hit while building is as welcome as one found by an audit — see Contributing.

## Contributing

- **New device:** add a row to `reference/DEVICE_PROFILES.md` (mark unconfirmed details `VERIFY`).
- **New platform fact or gotcha** (from an audit or from building): add a section to `reference/PLATFORM_FACTS.md` with an `applies:` line, and say what goes wrong if it is missed.
- **New vulnerability pattern:** add BAD/GOOD examples in the matching `EXAMPLES_*.md`, a sweep recipe in `REGEX_SWEEPS.md`, and a principle entry (or extend an existing one) in `PRINCIPLES.md`.
- **New real-world defect** (a fix you shipped, or an audit finding): add it to `atlas/` as described in `atlas/README.md`, then `python atlas/build.py merge && python atlas/build.py render`. A shape the catalogue does not name belongs in `atlas/COVERAGE.md`'s gap list first, then as a failure mode in `PRINCIPLES.md`.
- Run `python tests/validate_repo.py` before submitting — it checks regex validity, cross-references, and device coverage.

## License

MIT — see `LICENSE`.
