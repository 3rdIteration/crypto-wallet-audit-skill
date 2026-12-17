#!/usr/bin/env python3
"""Phased audit runner for the crypto-wallet-security-audit skill.

Drives a local model (LM Studio or any OpenAI-compatible /v1/chat/completions
endpoint) through the skill's audit phases ONE AT A TIME, force-injecting the
relevant skill files into each phase's fresh session so the model never has to
rely on remembering instructions across a long conversation.

- Real tool access: list_dir / read_file / grep (built in — no ripgrep needed) /
  run_shell / write_note / read_note, all scoped to the target repo.
- Per-phase gates: each phase must produce its artifact (stack-profile.md,
  sweeps.md, Critical 10 answers, findings.md, umbrella-U-*.md, report.md)
  before the next phase starts; failed gates trigger corrective re-prompts.
- Optional umbrella check: one independent sub-session per principle family
  (U-A..U-G), per SINGLE_PROMPT.md Step 5.

Standard library only. Tested against LM Studio.

Usage:
    python audit_runner.py --config config.json
    python audit_runner.py --config config.json --repo C:/repos/target --module A
    python audit_runner.py --config config.json --repo C:/repos/target --start-at phase5_report
    python audit_runner.py --self-test          # no server needed
"""

from __future__ import annotations

import argparse
import concurrent.futures
import copy
import fnmatch
import inspect
import json
import os
import queue
import re
import binaries
import shellpolicy
import shutil
import subprocess
import sys
import threading
import time

# Before anything can print. The operator-facing echo of model prose
# carries whatever glyphs the model used, and on Windows Python hands
# back a cp1252 stdout -- one U+2192 in a phase0 narration raised
# UnicodeEncodeError and killed all five runs of a batch. Redirection
# makes it likelier, not safer: a piped stdout takes the locale
# encoding rather than the console's.
for _stream in (getattr(sys, "stdout", None), getattr(sys, "stderr", None)):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError, OSError):
        pass          # already wrapped, or not reconfigurable
import urllib.error
import urllib.request
from pathlib import Path

# Local, and needed at module scope because run_conversation checkpoints on it.
# The other harness modules (deps, modulepick) are imported lazily inside the
# functions that use them, so a missing one degrades that feature rather than
# the run; a pause that is silently absent would be worse than an import error.
import defang
import decomment
import freeform
import nearmiss
import notesdir
import injection
import model_screen
import pause
import platformfacts
import pool as phasepool
import sandbox

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import entropy_validator as ev
except Exception:                       # package missing/broken — degrade to
    ev = None                           # substring gates with a loud warning


_SECRETISH_ENV_RE = re.compile(
    r"(?i)(^|_)(api[_-]?key|apikey|token|secret|passw|credential|auth[_-]|private[_-]key)")


def _scrubbed_env(cfg) -> dict:
    """Environment for shell children on Windows.

    The POSIX branch hands the child a minimal hand-built env; on Windows the
    shell needs much of the parent environment (SystemRoot, PATHEXT, git-bash
    needs USERPROFILE), so instead of a minimal env we copy and drop anything
    that smells like a credential — the harness's own environment can hold the
    endpoint's API key or a token, and the model can run `set`.
    """
    keep = {}
    drop_name = str(cfg.get("api_key_env") or "")
    for k, v in os.environ.items():
        if _SECRETISH_ENV_RE.search(k) or (drop_name and k == drop_name):
            continue
        keep[k] = v
    return keep


def _within(root: Path, q: Path) -> bool:
    """True when q is root or inside it.

    Unlike `str(q).startswith(str(root))` this cannot be fooled by a sibling
    directory whose name extends the root's (`C:\\repo_evil` starts with
    `C:\\repo`), and on Windows it compares case-insensitively, because the
    filesystem does. Both resolved paths are expected; root is resolved here
    defensively.
    """
    try:
        rp, qp = str(Path(root).resolve()), str(q)
    except OSError:
        return False
    if os.name == "nt":
        rp, qp = rp.lower(), qp.lower()
    try:
        return Path(qp).is_relative_to(rp)
    except (ValueError, TypeError):
        return False


def _atomic_write_text(q: Path, text) -> None:
    """Write via a temp file + os.replace.

    A Ctrl+C or kill mid-write used to leave a torn note — the one artifact
    class the shrink-guard and `.part` staging exist to protect, and a torn
    file also defeats the no-progress breaker by changing bytes between
    attempts. os.replace is atomic on Windows and POSIX."""
    data = text if isinstance(text, (bytes, bytearray)) else str(text).encode("utf-8")
    tmp = q.with_name(q.name + f".tmp{os.getpid()}")
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, q)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _shown_path(path) -> str:
    """The path as the model must cite it: forward slashes, one leading `./`
    dropped. `str.lstrip("./")` strips *characters*, not the prefix, and
    mangled dot-directories (`.github/workflows/ci.yml` -> `github/...`),
    which the citation validator then rejected as wrong."""
    s = str(path).replace("\\", "/")
    s = re.sub(r"^(?:\./)+", "", s)
    return s or "./"


# ------------------------------------------------------------------ config

def _sampling_str(cfg) -> str:
    """One-line rendering of the samplers actually in force.

    A run whose sampling settings are unknown cannot be compared against
    another, and until now they were partly implicit: the harness sent only
    `temperature` and let everything else fall through to whatever the server
    defaulted the model to, unrecorded.
    """
    s = cfg.get("sampling") or {"temperature": cfg.get("temperature", 0.0)}
    return ", ".join(f"{k}={v}" for k, v in s.items())


#: Entries one transaction-semantics pass may judge. Small on purpose.
#:
#: The §10 slice a pass carries is re-sent on every request in its
#: conversation, and nineteen binding entries meant 85,884 chars of spec,
#: 215k tokens per request, 90 context trims and 61.5M tokens before the
#: pass failed. Eleven coverage entries finished in 17 requests at 79k
#: average with no trims, so eleven was workable -- but the dominant cost
#: was never the slice. It was that a large gate opens with many errors
#: (46, in that run) and a repair loop clearing them at 215k tokens a
#: round does not converge. A small gate opens with few.
#:
#: Overridable as `tx_chunk_max_entries`, so this can be tuned against
#: real runs and so catalogue growth divides on its own.
TX_CHUNK_MAX_ENTRIES = 5

DEFAULTS = {
    "base_url": "http://127.0.0.1:1234/v1",
    "api_key": "lm-studio",
    "model": "qwen3-27b",
    "temperature": 0.0,             # legacy; `sampling` below wins when present
    #: Qwen3.6 thinking-mode / precise-coding profile, per the model card.
    #: Temperature 0 is greedy decoding, which that guidance explicitly does not
    #: recommend — and greedy is what degenerate repetition looks like: ~60
    #: identical greps in one phase, twelve edits to an already-correct column,
    #: and a gate retry that reproduced the previous attempt's 20 errors exactly.
    #: `seed` keeps runs reproducible with a non-zero temperature: identical
    #: context still gives identical output, while a gate retry differs because
    #: the gate text has been appended to it.
    #: Sent verbatim, so an unlisted sampler needs no code change. Note LM Studio
    #: does not document min_p (harmless at 0.0, its off position) and spells the
    #: repeat penalty `repeat_penalty` — left unset, as the model card advises.
    "sampling": {
        "temperature": 0.6,
        "top_p": 0.95,
        "top_k": 20,
        "min_p": 0.0,
        "presence_penalty": 0.0,
        "seed": 20260812,
    },
    "max_tokens": 0,                # 0 = server default / no cap
    "request_timeout": 900,
    "max_retries": 4,
    "retry_delay": 2.0,
    # A 429 (rate limit, or LiteLLM with every deployment in cooldown) gets
    # its own budget of patient waits instead of spending max_retries.
    "rate_limit_retries": 6,
    "rate_limit_wait": 60,           # first wait, doubling ...
    "rate_limit_max_wait": 300,      # ... up to this: ~22 min over 6 waits
    # Refused connections are waited out this long before the run is given up.
    # The exponential retry above spans ~30s; a LiteLLM/LM Studio restart takes
    # minutes, and trezor-firmware lost its last phase of a 2h run to one.
    "server_down_wait": 900,
    "context_tokens": 131072,       # the model's REAL limit: prompt + reply must fit
    "context_safety_margin": 0.85,  # guard engages at 85% of the window
    # ...and then trims to this fraction of that budget in ONE cut. Trimming
    # just enough to fit edited the prompt near its start on every request
    # once a phase reached the cap, so each one missed the prefix cache.
    "context_trim_target": 0.6,
    "stream": True,                 # SSE streaming: live spinner + prompt Ctrl+C
    "tool_mode": "auto",            # auto | native | text
    "allow_shell": True,
    # Where run_shell executes. "auto": a container (Docker or Podman) with no
    # network and a read-only target -- and if neither engine is available,
    # NO shell, rather than silently running the model's commands on the host.
    # "docker"/"podman" insist on that engine; "none" runs on the host,
    # unsandboxed, and has to be asked for by name. See harness/sandbox.py.
    "shell_sandbox": "auto",
    "sandbox_mount": "copy",        # copy | bind (bind: no copy, for very large repos)
    # Code-driven prompt-injection tripwire over the target: scanned on the host
    # before phase 0, checked on every tool result and injected note, and
    # appended to report.md by the harness. See harness/injection.py.
    "injection_scan": True,
    #: A model reads every window of the target's prose for text aimed at AI
    #: reviewers (model_screen.py), a hundred windows to a request, twice in
    #: differently shuffled batches. stage1 "audit" is the audit's own model
    #: (the first backend of a pool); a preset name from
    #: config.model-screen.json names another endpoint. A failure is reported
    #: and the audit goes on.
    "model_screen": {"enabled": True, "stage1": "audit", "passes": 2, "threshold": 0.5,
                     "submodule_budget": 50000},
    #: Mask every non-ASCII run in target text before the model reads it
    #: (entropy_validator/textsafety.py). The injection tripwire is English;
    #: instructions in other scripts would pass it. Off only to read
    #: non-English comments or locales, accepting that risk.
    "tool_output_ascii": True,
    # Per-run ceilings, at twice the largest run on record (2026-10-17): the
    # biggest completed run used 205M tokens / 1,549 requests (coldcard), and
    # qwen-flash-next on pico-signer was heading for ~273M / ~2,340 requests /
    # ~5.2M output. A target built to make a cloud model read without end hits
    # these instead of the bill. 0 disables a ceiling.
    "max_run_tokens": 550_000_000,
    "max_run_output_tokens": 10_500_000,
    "max_run_requests": 4700,
    # Admission control for a server whose concurrent requests share ONE KV
    # pool (ninfer, llama.cpp --kv-unified, a gateway in front of one). Each
    # request reserves its prompt estimate plus kv_reply_reserve before it is
    # sent, and waits, in arrival order, while the reservations in flight
    # would not fit in kv_pool_tokens. Without it, four parallel tasks at 80k
    # each overrun a 262k pool and the server stalls or pauses them until the
    # client's request_timeout fires. server_slots caps requests in flight
    # (more only queue inside the server, on the same clock). Every client in
    # the process that names the same base_url and model shares one budget.
    # 0 disables either limit.
    "kv_pool_tokens": 0,
    "kv_reply_reserve": 16384,
    "server_slots": 0,
    "shell_timeout": 60,
    "max_tool_calls_per_phase": 300,
    "gate_retries": 3,
    # Repair loop for the entropy/tx validator gates. 5, not the general 3: these
    # artifacts converge monotonically (one run went 20 -> 12 -> 11 -> 10 -> 4
    # errors) and simply ran out of attempts mid-descent. Each extra attempt is a
    # few minutes; a gate that fails at 4 errors costs a re-run.
    "entropy_gate_retries": 5,
    # phase5 repairs a large document; a heavily-vendored target (specter-diy
    # mirrors micropython's whole ports/ tree) can open with 60+ CIT-PATH-
    # MISSING errors, each one a real, separately-fixable citation. Even with
    # each round's gate text trimmed to fit more items, that many genuine,
    # independent errors converging by ~12 items/round can outrun a budget of
    # 5 -- specter-diy went 67 -> 56 -> 18 -> 9 -> 7 -> 4 and hit the ceiling
    # still shrinking every round. The no-progress breaker (identical
    # blocking errors two attempts running) is what actually protects against
    # a genuinely stuck report, so a higher ceiling here costs nothing on a
    # report that converges faster and only helps one that is still working.
    "report_gate_retries": 8,
    "fatal_gates": [],              # e.g. ["phase2b_ent_assemble"] to abort on gate failure
    "citation_max": 400,            # cap on citations verified per artifact
    "target_repo": ".",
    "skill_root": "..",             # relative to this script's location
    "notes_dirname": "audit-notes",
    # Where the notes go (notesdir.py): <notes_root>/<repo>/<YYYYMMDD-HHMM>-<tag>,
    # one folder per run, OUTSIDE the target. Relative = from the folder that
    # holds the target (D:/x/enabled/krux -> D:/x/audits/krux/...). "in-repo"
    # keeps the old <repo>/<notes_dirname>. The tag is notes_dirname without
    # its "audit-notes" prefix. --run-dir picks a folder; --notes-root overrides.
    "notes_root": notesdir.DEFAULT_ROOT,
    "module": "A",
    "device_hint": "",
    "inject_device_profiles": True,
    "umbrella": True,
    "umbrella_families": ["U-A", "U-B", "U-C", "U-D", "U-E", "U-F", "U-G"],
    # Real shipped defects per principle (reference/WILD_DEFECTS.md), injected
    # into each umbrella phase. Lines from the target repo and its forks are
    # dropped; turn this off to score against scorecard/ with no atlas at all.
    "wild_defects": True,
    "wild_defects_exclude": [],     # more repo names to treat as the target
    "entropy_phase": True,         # phase2b: M/O/A/T entropy source analysis
    # Caps for the two big artifacts injected into phase5. These were 24k, which
    # fed the report ~a third of a 67k tx-semantics.md; the truncation note says
    # "read the rest with read_note", and read_note was broken, so the report was
    # written blind to the rest. Phase 5 peaked at 93k of a ~222k context budget,
    # so the headroom to inject them whole is there.
    "entropy_inject_max_chars": 48000,   # cap for entropy.md injected into phase5
    "txsemantics_phase": True,      # phase2c: transaction semantics (binding & coverage)
    "txsemantics_inject_max_chars": 48000,  # cap for tx-semantics.md in phase5
    "tx_chunk_max_entries": TX_CHUNK_MAX_ENTRIES,  # see the constant above
    "note_inject_max_chars": 60000,
    "report_umbrella_max_chars": 20000,
    "grep_max_hits": 200,
    "read_max_lines": 1000,
    "shell_output_max_chars": 12000,
    # read_note had no cap. A shell script wrote 1.6 MB of grep output into
    # krux's sweeps.md, the model read_note'd it, and the 550k-token request
    # killed the phase: the context guard never trims the newest messages, so
    # it cannot rescue a single oversized result. Past this, read by lines.
    "read_note_max_chars": 160000,
    # nearmiss.py: every audit phase (and explorer) gets record_dismissed_lead,
    # for code it saw was wrong but dropped ("could not construct a path"). The
    # harness writes audit-notes/near-misses.md at the end, for a stronger model
    # or a person to settle. No extra model call.
    "near_misses": True,
    # nearmiss_verify.py at the end of the run: a second backend (its config
    # file, e.g. "config.litellm-flash-next.json") settles each open near miss
    # in its own read-only conversation; its verdicts go into near-misses.md
    # and report.md. "" = off (run nearmiss_verify.py by hand instead).
    "near_miss_verifier": "",
    "near_miss_verifier_parallel": 2,
    # phase6_freeform (freeform.py): after the report, an audit the model plans
    # itself -- no runbook, no notes -- compared with the report at the end.
    # Its backend is the pool's `freeform` category (the author backend when
    # no backend lists it). --no-freeform turns it off for one run.
    "freeform_phase": True,
    "freeform_explorers": 6,              # explore() calls the pass may make
    "freeform_explorer_tool_calls": 120,  # each explorer's tool budget
    # Finishing with fewer explore calls than this sends the pass back once to
    # trace what it has not (freeform.depth_nudge). 0 turns it off.
    "freeform_min_explorers": 3,
    # Sub-agents one explore(tasks=[...]) call runs at once, capped at the
    # backend's slots; each has its own client, so on a 4-slot server they
    # use the slots the lead leaves idle. 1 runs them one after another.
    "freeform_explorer_parallel": 3,
    # phase7_blind: the same pass on a comment-blind copy of the target
    # (decomment.py: comments, docstrings and docs removed, lines kept), so no
    # comment can argue a defect away. Its backend is the pool's `blind`
    # category (the author backend when no backend lists it). The copy goes
    # in blind_cache_dir/<run id>; by default that is <audits>/<repo>/_cache/blind,
    # outside the target (notesdir.cache_dir), or <notes dir>.blind beside
    # in-repo notes, whose audit-notes* name keeps it out of every other
    # phase's tools and sandbox. Copies of other run ids there are removed.
    # --no-blind turns it off for one run.
    "blind_phase": True,
    "blind_explorers": 6,
    "blind_explorer_tool_calls": 120,
    "blind_min_explorers": 3,
    "blind_explorer_parallel": 3,
    "blind_cache_dir": "",
    # phase8_checklist: the same independent pass again, briefed with an area
    # checklist (freeform.CHECKLIST_AREAS) instead of a free hand -- what an
    # opencode orchestrator of the same model did on 2026-12-09 and found
    # card-response overflows the free-form pass missed. Pool category
    # `checklist` (the author backend when no backend lists it).
    # --no-checklist turns it off for one run.
    "checklist_phase": True,
    "checklist_explorers": 6,
    "checklist_explorer_tool_calls": 120,
    "checklist_min_explorers": 3,
    "checklist_explorer_parallel": 3,
    # The per-file pass (perfile.py): every first-party code file sent whole,
    # with line numbers, to its own conversation with a defect-class
    # checklist, then each Medium+ candidate settled by a verifier. Off by
    # default: x1 (147k lines) took 5 h 23 m on Qwen4 (2026-12-10); a smart-
    # card applet takes 15 min. Runs after the report, like the near-miss
    # verifier, and never fails the run. --perfile turns it on for one run.
    # perfile_verify_config: a stronger model for the verifier ("" = this
    # run's own config); perfile_verify_min: the lowest severity verified.
    "perfile_phase": False,
    "perfile_parallel": 4,
    "perfile_verify_config": "",
    "perfile_verify_min": "Medium",
    # The per-module pass (permodule.py): files that call each other grouped
    # into modules of ~60k tokens (plus ~50k of their most tied neighbours,
    # read-only), each read whole in its own conversation with a checklist
    # about flows across files; then the same verifier. Off by default, like
    # the per-file pass; --permodule turns it on for one run. Two at a time:
    # each conversation holds ~110k tokens.
    "permodule_phase": False,
    "permodule_parallel": 2,
    "permodule_verify_config": "",
    "permodule_verify_min": "Medium",
    # permodule_selective: only the modules holding sensitive actions (host
    # tools, simulators, test builds left out), the report's findings as
    # leads, and every guard invariant the reviewers name checked against
    # every call site of its operation (--permodule-selective).
    "permodule_selective": False,
    "permodule_exclude": [],
    # --comment-blind: the WHOLE suite on a comment-blind copy (decomment.py),
    # built at <notes dir>.tree/<repo name> each start. The notes dir gets a
    # "-blind" suffix so a normal run's notes are never mixed in, and
    # phase7_blind is skipped (the free-form pass is already blind).
    "comment_blind": False,
}

# ------------------------------------------------------------- static text

SYSTEM_PROMPT = """You are an expert security auditor for cryptocurrency wallet systems, executing one assigned phase of a structured audit. Non-negotiable rules:

1. EVIDENCE OR IT DIDN'T HAPPEN. Every claim cites file:line + a verbatim quote of code you actually opened via the tools.
1a. CITE THE WHOLE PATH, from the repo root, exactly as grep and read_file report it — `core/src/apps/bitcoin/sign_tx/bitcoin.py:961`, never `bitcoin.py:961`. A bare filename does not identify a file: these trees vendor upstream projects, so one basename routinely matches dozens of real files (`main.c` matched 99 in one target, `mpconfigboard.h` 75). The validator cannot guess which you meant and rejects the citation, and shortening a path you already had in front of you is the single most common way a run fails its gate. Copy the path; do not retype it from memory.
1b. QUOTE WITH `quote_file`, never by retyping. Every verbatim Evidence quote must come from `quote_file(path, start_line, end_line)`, which returns the finished fenced block with its `path:a-b` caption already written — paste it unchanged. Building that caption by hand from `read_file` output means stripping every `NNN | ` prefix and then restating the range from memory, and the validator diffs your reconstruction against the pinned tree byte for byte: it is now the largest single cause of gate failures, and both cases in the last run were the right code under the wrong line numbers. If you have already read the lines, you still quote them with `quote_file` — reading is not quoting.
2. NEVER INVENT paths, symbols, macro values, or API behavior. Unsure? Open the file.
3. A lead is not a finding. Trace across files until you can show input/failed-control -> propagation -> impact.
4. UNVERIFIED is a valid result: name the missing artifact (e.g. "nm on the built ELF").
5. Vendored code that ships in the product (external/, third_party/, submodules) is IN SCOPE for security sweeps.
6. Do no harm: never modify the target repo outside the audit-notes directory; never run destructive commands.
7. TRACE BY READING. Nothing runs in this audit: run_shell is read-only (search and read commands; no interpreter, no script, not even a one-line Python check). Work out what code does by reading it and following every call. Where you meet code you cannot follow with confidence -- a language you cannot read reliably, generated or minified code, a binary or native extension without source, behaviour that depends on a build step you cannot see -- do not guess: record it as UNTRACED, with its path and why, in your notes. The report lists every untraced component so the reader knows what the audit could not see. Binary files cannot be inspected at all (no objdump, readelf, nm, file or strings): the harness lists them in audit-notes/binaries.md and in the report; do not try to read them.

You have these tools: list_dir, read_file, grep (regex over the repo, prefer this for sweeps), quote_file (every verbatim quote — see 1b), run_shell (read-only: rg/grep/sed -n/find/wc and the like; never code, no binary parsers), write_note, edit_note and read_note (the audit-notes directory ONLY). The notes files ARE the audit's state — write results with write_note immediately; do not hold results only in conversation.

When your assigned phase's gate artifact is complete ON DISK (via write_note), finish with a final message containing the exact marker: PHASE DONE"""

TEXT_TOOL_INSTRUCTIONS = """To call a tool, emit a fenced block exactly like this (one call per block):

```tool
{"name": "grep", "arguments": {"pattern": "memcmp\\s*\\(", "path": "."}}
```

Wait for the tool output; it arrives as a user message inside a ```tool_output fenced block. Never fabricate tool output. Available tools:

- list_dir(path=".") — list a directory (relative to the repo root)
- read_file(path, start_line=1, end_line=400) — read a file (relative path)
- grep(pattern, path=".", glob=null, ignore_case=false) — Python-regex search; returns file:line: text
- run_shell(command) — a READ-ONLY shell command in the repo: search and read commands only, no code (60s timeout, truncated output).
  Prefer read_file / read_note over shelling out to read a file. Never walk the
  filesystem with it: `find / ...` searches the whole machine, is killed at the
  timeout and returns nothing. Use grep, or `rg --files -g NAME` under a directory.
- quote_file(path, start_line, end_line=start_line) — returns the lines as a
  ready-to-paste fenced block whose `path:a-b` caption the harness generated,
  so it already matches the pinned tree. USE THIS FOR EVERY VERBATIM QUOTE
  rather than retyping a range out of read_file output — a hand-built caption
  is the single largest source of gate failures.
- write_note(filename, content, append=false) — write into the audit-notes dir
- read_note(filename, start_line=1, end_line=all) — read from the audit-notes dir;
  a large note comes back in part, so read the rest by line range
- edit_note(filename, old_string, new_string) — replace an exact string in a note.
  This is how you fix a validator error: one small edit each. Never rewrite a whole
  document to change a few lines."""

# run_shell routes through bash when the machine has a WORKING one. Resolved by
# probe_shell() at startup, never by which() alone: on Windows `which bash` hits
# C:\Windows\System32\bash.exe, the WSL launcher, which on a machine with no
# distro installed fails every command with exit 1. A whole run's shell calls
# went there and returned nothing but errors, and three phases concluded the
# shell did not exist. A shell is only adopted if it can prove it sees the repo.
CMD_SHELL_NAME = ("Windows cmd.exe — POSIX tools (cat, head, find, cp) and heredocs "
                  "are NOT available; use read_file/read_note or `python -c` instead")
SHELL_BIN = ""
SHELL_NAME = CMD_SHELL_NAME


SKILL_REPO = Path(__file__).resolve().parent.parent
#: Values that are not secrets: LM Studio accepts anything.
_PLACEHOLDER_KEYS = {"", "lm-studio", "none", "not-needed", "sk-placeholder"}


def resolve_api_key(cfg: dict, config_path: Path) -> str:
    """Load the API key from outside the harness repo; say where it came from.

    `api_key_env` names an environment variable, `api_key_file` a file (~ and
    %VARS% expanded). Keys used to sit in harness/config*.json, inside the
    repo the model can be pointed at: confining `skill/` closed the read path
    that reached them, and keeping them out of the repo means the next such
    path finds nothing. A literal key still works but is warned about, and a
    key FILE inside the repo is refused outright.
    """
    env = cfg.get("api_key_env")
    if env:
        val = os.environ.get(env, "").strip()
        if not val:
            raise SystemExit(f"[config] api_key_env names {env!r}, which is not set")
        cfg["api_key"] = val
        return f"environment variable {env}"
    kf = cfg.get("api_key_file")
    if kf:
        p = Path(os.path.expandvars(os.path.expanduser(str(kf)))).resolve()
        if p.is_relative_to(SKILL_REPO):
            raise SystemExit(f"[config] api_key_file {p} is inside the harness repo; "
                             f"keep it outside, e.g. ~/.config/wallet-audit/")
        if not p.is_file():
            raise SystemExit(f"[config] api_key_file {p} does not exist")
        cfg["api_key"] = p.read_text(encoding="utf-8").strip()
        return f"file {p}"
    key = str(cfg.get("api_key") or "")
    if key.lower() not in _PLACEHOLDER_KEYS:
        try:
            inside = Path(config_path).resolve().is_relative_to(SKILL_REPO)
        except (OSError, ValueError):
            inside = False
        if inside:
            print(f"[config] WARNING: {Path(config_path).name} holds an API key inside "
                  f"the harness repo. Move it to a file outside the repo and set "
                  f"\"api_key_file\" (or \"api_key_env\") instead.")
        return "inline in the config file"
    return ""


def configure_shell_sandbox(cfg: dict, toolbox) -> str:
    """Point run_shell at a container, or switch it off. Returns the mode.

    Fail closed: with shell_sandbox "auto" and no engine, the shell is disabled
    rather than run on the host. Only "none", written out, runs it unsandboxed.
    """
    pref = str(cfg.get("shell_sandbox", "auto")).lower()
    if not cfg.get("allow_shell"):
        print("Shell       : disabled (allow_shell false)")
        cfg["_shell_mode"] = "disabled (allow_shell false)"
        return "off"
    if pref == "none" and os.environ.get("WALLET_AUDIT_IN_CONTAINER"):
        # pr_review_docker.py: the harness itself runs in the container, which
        # is the sandbox (no internet, read-only root, no capabilities)
        print("Shell       : in the review container (no internet, read-only root, "
              "read-only command allowlist)")
        cfg["_shell_mode"] = "in the review container (no internet)"
        return "host"
    if pref == "none":
        print("Shell       : HOST, UNSANDBOXED (shell_sandbox none) -- the model's "
              "commands run as you, with network access")
        cfg["_shell_mode"] = "HOST, unsandboxed (shell_sandbox none)"
        return "host"
    engine = sandbox.find_engine(pref)
    if engine is None:
        if pref != "auto":
            raise SystemExit(f"[sandbox] shell_sandbox is {pref!r} but that engine is "
                             f"not running; start it, or set shell_sandbox to auto")
        cfg["allow_shell"] = False
        print("Shell       : DISABLED -- no Docker/Podman engine is running, and the "
              "harness will not run the model's commands on the host. Start one, "
              "or set shell_sandbox to none to accept that risk.")
        # Recorded in the report: an audit whose model had no shell may be
        # weaker, and a reader must be able to tell it from a sandboxed one.
        cfg["_shell_mode"] = ("DISABLED: no container engine was running, so the "
                              "model had no shell this run")
        return "off"
    toolbox.sandbox = sandbox.ShellSandbox(engine, toolbox.repo, toolbox.notes, cfg)
    for t in TOOLS:
        if t["function"]["name"] == "run_shell":
            t["function"]["description"] = sandbox.DESCRIPTION + " " + shellpolicy.DESCRIPTION
    print(f"Shell       : sandboxed ({Path(engine).stem}, no network, target "
          f"{'copied in' if toolbox.sandbox.mount == 'copy' else 'bind-mounted'} "
          f"read-only; starts on first use)")
    cfg["_shell_mode"] = (f"sandboxed ({Path(engine).stem}, no network, target "
                          f"{toolbox.sandbox.mount} read-only)")
    return "sandbox"


def probe_shell(repo: Path) -> None:
    """Pick a shell that demonstrably works with cwd=repo; update TOOLS to match."""
    global SHELL_BIN, SHELL_NAME
    try:
        sentinel = next((p.name for p in Path(repo).iterdir()), None)
    except OSError:
        sentinel = None
    candidates = [c for c in (
        shutil.which("bash"),
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
    ) if c and Path(c).exists()]
    for cand in candidates:
        # The WSL shim lives in System32 and ignores the Windows cwd entirely.
        if Path(cand).parent.name.lower() in ("system32", "sysnative"):
            continue
        if sentinel is None:
            continue
        try:
            # The sentinel is a filename from the (untrusted) target repo:
            # pass it as an argument, never interpolated into the script.
            p = subprocess.run([cand, "-c", 'test -e "$1"', "sh", sentinel],
                               cwd=repo,
                               capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.SubprocessError):
            continue
        if p.returncode == 0:
            SHELL_BIN = cand
            SHELL_NAME = "POSIX sh (bash) — cat/head/find/heredocs all work"
            break
    for t in TOOLS:
        if t["function"]["name"] == "run_shell":
            t["function"]["description"] = (
                "Run a shell command with cwd = repo root (60s timeout, truncated "
                "output). SHELL: " + SHELL_NAME + ". " + shellpolicy.DESCRIPTION)
    print(f"[tools] run_shell shell: {SHELL_BIN or 'cmd.exe'}")

TOOLS = [
    {"type": "function", "function": {
        "name": "list_dir",
        "description": "List files/directories at a path relative to the target repo root.",
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string", "default": "."}}, "required": []}}},
    {"type": "function", "function": {
        "name": "read_file",
        "description": "Read a file relative to the repo root. Lines are numbered.",
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string"},
            "start_line": {"type": "integer", "default": 1},
            "end_line": {"type": "integer", "default": 400}},
            "required": ["path"]}}},
    {"type": "function", "function": {
        "name": "grep",
        "description": "Regex search (Python re syntax) across the repo. Returns file:line: text. Use for all sweep recipes.",
        "parameters": {"type": "object", "properties": {
            "pattern": {"type": "string"},
            "path": {"type": "string", "default": "."},
            "glob": {"type": "string", "description": "e.g. *.c or *.py", "default": ""},
            "ignore_case": {"type": "boolean", "default": False}},
            "required": ["pattern"]}}},
    {"type": "function", "function": {
        "name": "run_shell",
        "description": ("Run a shell command with cwd = repo root (60s timeout, truncated "
                        "output). " + shellpolicy.DESCRIPTION + " Do NOT walk the "
                        "filesystem: `find / ...` is killed at the timeout. To find a "
                        "file use the grep tool, or `rg --files -g NAME`."),
        "parameters": {"type": "object", "properties": {
            "command": {"type": "string"}}, "required": ["command"]}}},
    {"type": "function", "function": {
        "name": "quote_file",
        "description": ("Return a file's lines as a ready-to-paste fenced Evidence "
                        "block whose `path:a-b` caption is generated by the harness "
                        "and therefore already matches the pinned tree. USE THIS FOR "
                        "EVERY VERBATIM QUOTE instead of retyping a range from "
                        "read_file output: a hand-built caption is the single "
                        "largest source of gate failures (CIT-BLOCK-MISMATCH)."),
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string", "description": "repo-relative path, as read_file takes it"},
            "start_line": {"type": "integer"},
            "end_line": {"type": "integer", "description": "defaults to start_line"}},
            "required": ["path", "start_line"]}}},
    {"type": "function", "function": {
        "name": "write_note",
        "description": ("Write/append a file inside the audit-notes directory. THE audit state "
                        "lives here. append=false REPLACES the whole file: if you are fixing part "
                        "of a document you must resend the ENTIRE document, not just the part you "
                        "changed. A replacement that shrinks an existing note is refused unless "
                        "you also pass allow_shrink=true."),
        "parameters": {"type": "object", "properties": {
            "filename": {"type": "string"},
            "content": {"type": "string"},
            "append": {"type": "boolean", "default": False},
            "allow_shrink": {"type": "boolean", "default": False,
                             "description": "Confirm an intentional large deletion."}},
            "required": ["filename", "content"]}}},
    {"type": "function", "function": {
        "name": "read_note",
        "description": (
            "Read a file from the audit-notes directory. A large note is "
            "returned in part; pass start_line/end_line (1-based, inclusive) "
            "to read the rest, e.g. around the line a validator error names."),
        "parameters": {"type": "object", "properties": {
            "filename": {"type": "string"},
            "start_line": {"type": "integer"},
            "end_line": {"type": "integer"}}, "required": ["filename"]}}},
    {"type": "function", "function": {
        "name": "edit_note",
        "description": (
            "Replace an exact string in a note, leaving the rest untouched. THIS IS "
            "HOW YOU FIX VALIDATOR ERRORS — one small edit per error. Do NOT rewrite "
            "the whole document to change a few cells; rewriting from memory "
            "reintroduces errors elsewhere. old_string must appear exactly once "
            "unless you pass expect=N or expect='all'; include surrounding text to "
            "make it unique."),
        "parameters": {"type": "object", "properties": {
            "filename": {"type": "string"},
            "old_string": {"type": "string", "description": "exact text to find"},
            "new_string": {"type": "string", "description": "text to put in its place"},
            "expect": {"description": "occurrences to replace: a number, or 'all'",
                       "default": 1}},
            "required": ["filename", "old_string", "new_string"]}}},
]

# Entropy examples injected into phase2b, per module. Sliced with extract_sections
# rather than injecting whole EXAMPLES_*.md files (saves ~13k chars of context).
ENTROPY_EXAMPLES = {
    "A": ("reference/EXAMPLES_C.md",
          ["ex-c-01b", "ex-c-02", "ex-c-03", "ex-c-04", "ex-c-05", "ex-c-16"]),
    "B": ("reference/EXAMPLES_JAVA.md", ["ex-java-16"]),
    "C": ("reference/EXAMPLES_JAVA.md", ["ex-java-16"]),
    "D": ("reference/EXAMPLES_JS_TS.md", ["ex-js-12"]),
    "E": ("reference/EXAMPLES_PYTHON.md", ["ex-py-03", "ex-py-04", "ex-py-17"]),
}

UMBRELLA_FAMILIES = {
    "U-A": ["P-01", "P-02", "P-15"],
    "U-B": ["P-03", "P-04", "P-05", "P-16", "P-17"],
    "U-C": ["P-06", "P-07", "P-08", "P-11", "P-14"],
    "U-D": ["P-09", "P-22", "P-23"],
    "U-E": ["P-12", "P-13", "P-24", "P-25", "P-26"],
    "U-F": ["P-10", "P-19", "P-20", "P-21"],
    "U-G": ["P-18"],
}

# ------------------------------------------------------------ http client

class GateFailure(RuntimeError):
    """A phase listed in cfg['fatal_gates'] failed its gate after all repair
    attempts. Subclasses RuntimeError so the main loop's existing handler
    prints the resume command, persists stats and exits 2."""
    pass


#: Reloads allowed per client, across all requests. Bounded because a
#: model that will not stay loaded is an operator problem, and spending a
#: whole phase rediscovering that is what this replaced.
#: How the three common gateway shapes name a parameter they will not take.
#: LiteLLM surfaces the underlying client's TypeError; OpenAI-compatible
#: servers use their own wording. Matched against the response body.
UNSUPPORTED_PARAM_RE = re.compile(
    r"unexpected keyword argument ['\"](\w+)['\"]"
    r"|[Uu]nrecognized request argument supplied:?\s*['\"]?(\w+)"
    r"|[Uu]nsupported parameter:?\s*['\"]?(\w+)")


_RETRY_IN_RE = re.compile(r"try again in\s+(\d+(?:\.\d+)?)\s*s", re.I)


def rate_limit_wait(cfg, headers, detail: str, n: int) -> float:
    """Seconds to wait before the n-th retry (1-based) of a 429.

    The server's own hint wins when it asks for longer -- Retry-After, or
    LiteLLM's "Try again in 60 seconds" in the body -- otherwise the wait
    doubles from rate_limit_wait. Capped at rate_limit_max_wait, so a run
    survives a LiteLLM cooldown or a backend restart, but a gateway that
    will never serve still ends the run in bounded time.
    """
    base = float(cfg.get("rate_limit_wait", 60))
    cap = float(cfg.get("rate_limit_max_wait", 300))
    wait = base * (2 ** (n - 1))
    hint = None
    try:
        ra = headers.get("Retry-After") if headers is not None else None
        if ra:
            hint = float(ra)
    except (TypeError, ValueError):
        hint = None
    if hint is None:
        m = _RETRY_IN_RE.search(detail or "")
        if m:
            hint = float(m.group(1))
    if hint is not None:
        wait = max(wait, hint)
    return min(wait, cap)


def unsupported_param(detail: str):
    """The parameter a backend just refused, or None."""
    m = UNSUPPORTED_PARAM_RE.search(detail or "")
    if not m:
        return None
    return next((g for g in m.groups() if g), None)


class RunUsage:
    """Token and request totals for a whole run, shared by every client in the
    backend pool so the per-run ceilings hold however the work is spread."""

    def __init__(self):
        self.lock = threading.Lock()
        self.prompt = self.completion = self.requests = 0

    def add(self, prompt=0, completion=0, requests=0):
        with self.lock:
            self.prompt += prompt
            self.completion += completion
            self.requests += requests


class RunCtx(threading.local):
    """The phase and attempt the gates record, per thread: with phases running
    in parallel, one shared dict would label each phase's validation record
    with whichever phase wrote it last."""

    def __init__(self):
        self.d = {"phase": "", "attempt": 0}

    def __getitem__(self, k):
        return self.d[k]

    def __setitem__(self, k, v):
        self.d[k] = v

    def get(self, k, default=None):
        return self.d.get(k, default)

    def update(self, *a, **kw):
        self.d.update(*a, **kw)


class BudgetExceeded(RuntimeError):
    """A per-run ceiling (max_run_tokens / _output_tokens / _requests) was hit."""


class FatalAPIError(RuntimeError):
    pass


class ContextOverflow(FatalAPIError):
    """The server refused the request as longer than its context window."""


CONTEXT_OVERFLOW_RE = re.compile(
    r"context_length_exceeded|maximum context length|context length exceeded"
    r"|prompt is too long|too many tokens|too large for context"
    r"|exceeds the model'?s maximum context|input length.{0,40}exceed"
    r"|exceed.{0,30}context (?:length|window)|context window", re.I)


class RetryableStreamError(RuntimeError):
    pass


#: Stream reconnect attempts before falling back to non-streaming. Each is
#: followed by an exponential backoff (2s, 4s, 8s, 16s, capped at 30s), because
#: the failure this exists for is a local inference engine that has fallen over
#: and is restarting, not a malformed request.
STREAM_RETRIES = 4


def _sanitize_tool_call_args(tool_calls):
    """Guarantee every tool_call.function.arguments is valid JSON text before it
    re-enters the conversation history. A truncated stream (e.g. max_tokens hit
    mid-call) can leave arguments as "" or partial JSON; replaying that raw,
    invalid string in every subsequent request's history crashes some servers'
    chat templates on every retry (not just the one truncated turn)."""
    for tc in tool_calls:
        fn = tc.get("function") or {}
        raw = fn.get("arguments") or ""
        try:
            json.loads(raw)
        except json.JSONDecodeError:
            fn["arguments"] = "{}"


def _fmt_tok(n):
    if n >= 1_000_000:
        return f"{n / 1_000_000:,.2f}M"
    if n >= 10_000:
        return f"{n / 1000:,.1f}k"
    return f"{n:,}"


def _fmt_time(s):
    s = int(round(s))
    if s >= 3600:
        return f"{s // 3600}h{s % 3600 // 60:02d}m"
    if s >= 60:
        return f"{s // 60}m{s % 60:02d}s"
    return f"{s}s"


class Spinner:
    """ASCII spinner status line (safe for cp1252 consoles)."""
    FRAMES = "|/-\\"
    #: Off when phases run in parallel: several spinners redrawing one line
    #: with \r would interleave into noise.
    enabled = True

    def __init__(self, label, note=""):
        self.label = label
        self.note = note
        self.start = time.time()
        self.count = 0
        self.i = 0
        self.req = 1
        self.tok_in = 0
        self._last_len = 0

    def tick(self):
        self.i += 1
        if not Spinner.enabled:
            return
        line = (f"  [{self.label}] {self.FRAMES[self.i % 4]} x{self.req} | "
                f"in {_fmt_tok(self.tok_in)} | out {_fmt_tok(self.count)} tok | "
                f"{time.time() - self.start:,.0f}s")
        if self.note:
            line += " | " + self.note
        pad = max(0, self._last_len - len(line))
        sys.stdout.write("\r" + line + " " * pad)
        sys.stdout.flush()
        self._last_len = len(line)

    def clear(self):
        if self._last_len:
            sys.stdout.write("\r" + " " * self._last_len + "\r")
            sys.stdout.flush()
            self._last_len = 0


_TEE_FLUSH = object()

#: C0 controls except TAB, LF and CR (the spinner's own redraw), DEL, and the
#: C1 range -- which includes the 8-bit CSI and OSC introducers.
_TERM_CTRL_RE = re.compile("[" + re.escape("".join(
    chr(c) for c in [*range(0x00, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20),
                     *range(0x7F, 0xA0)])) + "]")


def sanitize_terminal(s: str) -> str:
    """ESC becomes `^[`, other C0 controls `^X`, C1 controls `<U+0085>` etc."""
    if not s or not _TERM_CTRL_RE.search(s):
        return s

    def show(m):
        c = ord(m.group(0))
        if c < 0x20:
            return "^" + chr(c + 0x40)
        if c == 0x7F:
            return "^?"
        return f"<U+{c:04X}>"
    return _TERM_CTRL_RE.sub(show, s)


class Tee:
    """stdout that also appends to a log file, so a run can be read afterwards.

    Everything the harness reports — phase banners, injected files, gate
    failures with their validator findings, promoted/discarded staging, the
    stats table — went only to the console, which made diagnosing a run mean
    scrolling a terminal buffer. Spinner frames are excluded: Spinner is the
    only writer that starts a write with '\\r', and its frames would otherwise
    be ~90% of the file.
    """

    #: Console writes queued before the oldest is dropped. Only the console
    #: copy is ever dropped -- the log has already been written.
    CONSOLE_QUEUE = 4000
    #: How long flush()/close() wait for the console to catch up. A console
    #: that has stopped accepting output costs this, never a hang.
    CONSOLE_WAIT_S = 0.25

    def __init__(self, stream, path: Path, header: str = ""):
        self.stream = stream
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._f = open(self.path, "a", encoding="utf-8", errors="replace")
        if header:
            self._f.write(header)
            self._f.flush()
        # The console gets its copy from a background thread. A run hung twice
        # in one phase with its main thread blocked inside a console write --
        # zero CPU, no socket, Ctrl+C ignored -- and because this wrote the
        # console first, console.log stopped at the same instant. Now the log
        # is written first and a stuck console freezes only the display.
        self._q: queue.Queue = queue.Queue(maxsize=self.CONSOLE_QUEUE)
        self._dropped = 0
        self._writer = threading.Thread(target=self._drain, daemon=True,
                                        name="tee-console")
        self._writer.start()

    def _console_write(self, s):
        try:
            self.stream.write(s)
        except UnicodeEncodeError:
            # The console cannot render it; the log file already has it. A
            # display limit must never be able to end a phase.
            enc = getattr(self.stream, "encoding", None) or "ascii"
            self.stream.write(s.encode(enc, "replace").decode(enc, "replace"))

    def _drain(self):
        while True:
            item = self._q.get()
            try:
                if item is None:
                    return
                if item is _TEE_FLUSH:
                    self.stream.flush()
                else:
                    self._console_write(item)
            except Exception:
                pass                     # the console is display only
            finally:
                self._q.task_done()

    def write(self, s):
        # Target text reaches this stream -- tool previews, model output that
        # quotes the repo -- and terminal control sequences in it would act on
        # the operator's terminal: rewrite what is shown, retitle the window,
        # and on terminals with OSC 52, write to the clipboard. Shown, not run.
        s = sanitize_terminal(s)
        if not s.startswith("\r"):
            self._f.write(s)
            self._f.flush()          # a killed run must still leave a full log
        try:
            self._q.put_nowait(s)
        except queue.Full:
            self._dropped += 1       # console only; the log has it
        return len(s)

    def _wait_console(self, budget_s):
        """Wait up to budget_s for the console to take what is queued."""
        deadline = time.monotonic() + budget_s
        while self._q.unfinished_tasks and time.monotonic() < deadline:
            time.sleep(0.005)

    def flush(self):
        self._f.flush()
        try:
            self._q.put_nowait(_TEE_FLUSH)
        except queue.Full:
            pass
        self._wait_console(self.CONSOLE_WAIT_S)

    def isatty(self):
        return self.stream.isatty()

    def close(self):
        self._wait_console(2.0)
        try:
            self._q.put_nowait(None)
        except queue.Full:
            pass
        try:
            self._f.close()
        except OSError:
            pass


def wait_for_server(url: str, budget_s: float, poll_s: float = 30.0) -> bool:
    """Block until the API host accepts TCP connections again, or `budget_s`
    runs out. True means it is back (the caller retries); False means it is
    up already — so the error was something else — or it never came back.

    Polled with a bare connect rather than a request, so waiting costs the
    server nothing while it reloads a model."""
    import socket
    from urllib.parse import urlsplit
    u = urlsplit(url)
    addr = (u.hostname or "localhost", u.port or (443 if u.scheme == "https" else 80))

    def up() -> bool:
        try:
            socket.create_connection(addr, timeout=5).close()
            return True
        except OSError:
            return False

    if budget_s <= 0 or up():
        return False
    deadline = time.monotonic() + budget_s
    print(f"  [api] server {addr[0]}:{addr[1]} is not accepting connections — "
          f"waiting up to {int(budget_s)}s for it to come back")
    while time.monotonic() < deadline:
        time.sleep(min(poll_s, max(0.0, deadline - time.monotonic())))
        if up():
            print("  [api] server is back; retrying")
            return True
    return False


class KVBudget:
    """Requests in flight against one server, admitted only while their
    reserved contexts fit its shared KV pool (see kv_pool_tokens).

    First come, first admitted: a large request at the head is not overtaken
    by smaller ones, or a long task could wait for ever behind short ones.
    A request larger than the whole pool is admitted when nothing else is in
    flight -- the server alone decides whether it fits."""

    def __init__(self, pool_tokens: int = 0, slots: int = 0, label: str = ""):
        self.pool = int(pool_tokens or 0)
        self.slots = int(slots or 0)
        self.label = label
        self.used = 0
        self.inflight = 0
        self.peak_used = 0
        self.peak_inflight = 0
        self.waits = 0
        self.wait_s = 0.0
        self._cond = threading.Condition()
        self._queue: list = []           # tickets, in arrival order

    def _fits(self, n: int) -> bool:
        if self.inflight == 0:
            return True
        if self.slots and self.inflight >= self.slots:
            return False
        return not self.pool or self.used + n <= self.pool

    def acquire(self, n: int, note: str = "") -> int:
        ticket = object()
        t0 = time.time()
        told = blocked = False
        with self._cond:
            self._queue.append(ticket)
            try:
                while self._queue[0] is not ticket or not self._fits(n):
                    blocked = True
                    self._cond.wait(timeout=5.0)
                    if not told and time.time() - t0 > 10:
                        told = True
                        print(f"  [kv] {note or 'request'} waiting: needs ~{_fmt_tok(n)}, "
                              f"{self.inflight} in flight holding ~{_fmt_tok(self.used)}"
                              + (f" of {_fmt_tok(self.pool)}" if self.pool else "")
                              + (f", {self.slots} slots" if self.slots else ""))
            finally:
                self._queue.remove(ticket)
                self._cond.notify_all()
            self.used += n
            self.inflight += 1
            self.peak_used = max(self.peak_used, self.used)
            self.peak_inflight = max(self.peak_inflight, self.inflight)
            if blocked:
                self.waits += 1
                self.wait_s += time.time() - t0
        return n

    def release(self, n: int) -> None:
        with self._cond:
            self.used -= n
            self.inflight -= 1
            self._cond.notify_all()


_KV_BUDGETS: dict = {}
_KV_BUDGETS_LOCK = threading.Lock()


def kv_budget(cfg) -> KVBudget | None:
    """The process-wide budget for this config's server, or None when it sets
    no limit. Keyed by base_url and model: two pool entries, a bench's
    parallel workers and a diff review's groups on the same server share it."""
    pool = int(cfg.get("kv_pool_tokens") or 0)
    slots = int(cfg.get("server_slots") or 0)
    if not pool and not slots:
        return None
    key = (str(cfg.get("base_url", "")).rstrip("/"), str(cfg.get("model", "")))
    with _KV_BUDGETS_LOCK:
        b = _KV_BUDGETS.get(key)
        if b is None:
            b = _KV_BUDGETS[key] = KVBudget(pool, slots, f"{key[1]} @ {key[0]}")
        return b


class ChatClient:
    MAX_RELOADS = 3

    def __init__(self, cfg):
        self.cfg = cfg
        self.url = cfg["base_url"].rstrip("/") + "/chat/completions"
        self.tool_mode = cfg["tool_mode"]      # auto|native|text
        self._native_failed = False
        self._no_stream = False
        # Reload budget for the whole client. A model that will not stay
        # loaded is an operator problem; spending a phase rediscovering
        # that is what this replaced.
        self._reloads = 0
        # Sampler params this backend has refused. LM Studio takes top_k
        # and min_p natively; an OpenAI-shaped gateway does not, and the
        # same config has to work against both. A refused param is first
        # re-sent inside extra_body (_wrap_params), which LiteLLM forwards
        # to the server as-is; only a second refusal drops it.
        self._drop_params: set = set()
        self._wrap_params: set = set()
        self.usage = {"prompt_tokens": 0, "completion_tokens": 0}
        self.phase_label = "phase"
        self.last_note = ""
        self.req_count = 0

    def _open(self, payload):
        """POST with retries; returns the raw response object (caller reads/closes).
        'Model unloaded' (LM Studio JIT) is retried patiently, not fatal."""
        last_err = None
        rate_limited = 0
        attempt = -1
        # A while, not `for attempt in range(...)`, so a rate-limit wait can
        # give its attempt back: every other `continue` below still spends one.
        while True:
            attempt += 1
            if attempt >= self.cfg["max_retries"]:
                break
            # Rebuilt per attempt on purpose: a retry that dropped a
            # refused parameter has to actually send the smaller payload.
            req = urllib.request.Request(
                self.url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json",
                         "Authorization": f"Bearer {self.cfg['api_key']}"})
            try:
                return urllib.request.urlopen(req, timeout=self.cfg["request_timeout"])
            except urllib.error.HTTPError as e:
                detail = e.read().decode("utf-8", errors="replace")[:400]
                if e.code == 429:
                    last_err = f"HTTP 429: {detail}"
                    if rate_limited < int(self.cfg.get("rate_limit_retries", 6)):
                        rate_limited += 1
                        wait = rate_limit_wait(self.cfg, e.headers, detail,
                                               rate_limited)
                        print(f"  [api] HTTP 429 (rate limited / no deployment "
                              f"available) — waiting {wait:.0f}s "
                              f"({rate_limited}/"
                              f"{self.cfg.get('rate_limit_retries', 6)}): "
                              f"{detail.strip()[:160]}")
                        time.sleep(wait)
                        attempt -= 1        # a wait is not a failed attempt
                        continue
                    break
                # Checked BEFORE the 400-is-fatal rule below. The model
                # going away mid-run is recoverable and says so in a 400;
                # a malformed request is not and must still be fatal.
                if model_is_gone(detail):
                    last_err = f"HTTP {e.code}: {detail}"
                    if self._reloads < self.MAX_RELOADS:
                        self._reloads += 1
                        print(f"  [api] model is not loaded on the server — "
                              f"reloading ({self._reloads}/{self.MAX_RELOADS})")
                        reload = getattr(self, "reload_hook", None) or try_reload_model
                        if reload(self.cfg):
                            print("  [api] model reloaded; retrying")
                            continue
                        print("  [api] reload did not take — waiting 15s")
                    else:
                        print(f"  [api] model gone again after "
                              f"{self.MAX_RELOADS} reloads — waiting 15s "
                              f"({attempt + 1}/{self.cfg['max_retries']})")
                    time.sleep(15)
                    continue
                # A backend that will not take a sampler parameter says so
                # in the body, and the fix is to stop sending it rather
                # than to retry the same payload four times. Checked for
                # any status: LiteLLM reports it as a 500, an
                # OpenAI-compatible server as a 400.
                bad = unsupported_param(detail)
                if bad and self._refuse_param(bad, payload):
                    # Not a failed attempt: each refusal moves one param a
                    # step (sent -> extra_body -> dropped), so this ends,
                    # and two params refused twice used to be 4 of 4.
                    attempt -= 1
                    continue
                # 401/403: a wrong or missing key does not fix itself, and
                # retrying it printed nothing until the retries ran out.
                if e.code in (400, 401, 403, 404, 422):
                    raise FatalAPIError(f"HTTP {e.code}: {detail}") from e
                last_err = f"HTTP {e.code}: {detail}"
                if e.code >= 500:
                    # The body is where the real cause is. Printing only
                    # the status turned "unexpected keyword argument
                    # 'top_k'" into four silent 15s waits and a dead run.
                    print(f"  [api] HTTP {e.code} from server — waiting 15s "
                          f"({attempt + 1}/{self.cfg['max_retries']}): "
                          f"{detail.strip()[:200]}")
                    time.sleep(15)
                    continue
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                last_err = str(e)
                if not isinstance(e, TimeoutError) and wait_for_server(
                        self.url, float(self.cfg.get("server_down_wait", 900))):
                    continue
                # Said out loud: on one run 12 minutes of these passed with
                # no output before the phase died on WinError 10054.
                print(f"  [api] connection error ({e}); retrying in "
                      f"{self.cfg['retry_delay'] * (2 ** attempt):.0f}s "
                      f"({attempt + 1}/{self.cfg['max_retries']})")
            time.sleep(self.cfg["retry_delay"] * (2 ** attempt))
        raise RuntimeError(
            f"API request failed after retries: {last_err}\n"
            f"If the server keeps returning 5xx, check LM Studio (model crashed or out of "
            f"VRAM/context), then resume with --start-at.\n"
            f"If the model is unloaded, load it and resume with --start-at.")

    def sampling(self) -> dict:
        """The sampler settings actually sent, resolved once so they can be
        printed and recorded rather than inferred."""
        s = dict(self.cfg.get("sampling") or {})
        if not s:                       # legacy config with only a temperature
            s = {"temperature": self.cfg["temperature"]}
        # getattr, not self._drop_params: sampling() is also called on
        # clients built with __new__ (tests, and the stats/record path),
        # and a sampler setting must never depend on __init__ having run.
        dropped = getattr(self, "_drop_params", ())
        wrapped = getattr(self, "_wrap_params", ())
        out = {k: v for k, v in s.items()
               if k not in dropped and k not in wrapped and k != "extra_body"}
        extra = {k: v for k, v in (s.get("extra_body") or {}).items()
                 if k not in dropped}
        extra.update({k: s[k] for k in wrapped if k in s and k not in dropped})
        if extra:
            out["extra_body"] = extra
        return out

    def _configured_params(self) -> set:
        """Sampler params the config asks for, top level or in extra_body."""
        s = self.cfg.get("sampling") or {}
        return ({k for k in s if k != "extra_body"}
                | set(s.get("extra_body") or {}))

    def sampler_fallback(self) -> dict:
        """What this client stopped sending as configured, for the record:
        a run sampled without top_k is not the run its config describes,
        and the 2026-11 Flash Next bench lost two params unrecorded."""
        out = {}
        moved = sorted(set(getattr(self, "_wrap_params", ()))
                       - set(getattr(self, "_drop_params", ())))
        if moved:
            out["moved_to_extra_body"] = moved
        if getattr(self, "_drop_params", None):
            out["dropped"] = sorted(self._drop_params)
        return out

    def _refuse_param(self, bad: str, payload: dict) -> bool:
        """React to the backend refusing `bad`; True if the payload changed
        and the request is worth sending again."""
        s = self.cfg.get("sampling") or {}
        wrapped = getattr(self, "_wrap_params", None)
        if wrapped is None:
            wrapped = self._wrap_params = set()
        if not hasattr(self, "_drop_params"):
            self._drop_params = set()
        if bad == "extra_body":
            # The server itself (not a gateway) refuses the wrapper: give
            # up on everything that went into it.
            gone = self._configured_params() & (set(payload.get("extra_body") or {}))
            if not gone:
                return False
            self._drop_params |= gone
            payload.pop("extra_body", None)
            print(f"  [api] backend refuses extra_body; dropping "
                  f"{', '.join(sorted(gone))} for this run and retrying")
            return True
        if bad not in self._configured_params() or bad in self._drop_params:
            return False
        if bad in payload and bad not in wrapped and bad in s:
            wrapped.add(bad)
            payload.setdefault("extra_body", {})[bad] = payload.pop(bad)
            print(f"  [api] backend refuses sampler param {bad!r}; "
                  f"re-sending it inside extra_body")
            return True
        self._drop_params.add(bad)
        payload.pop(bad, None)
        eb = payload.get("extra_body")
        if isinstance(eb, dict):
            eb.pop(bad, None)
            if not eb:
                payload.pop("extra_body")
        print(f"  [api] backend refuses sampler param {bad!r}; "
              f"dropping it for this run and retrying")
        return True

    def check_budget(self) -> None:
        """Stop before a request that would start past a per-run ceiling.

        The ceilings are per RUN: with a backend pool several clients share one
        RunUsage. (Before it, `max_run_requests` read req_count, which the
        phase loop zeroes every phase -- a per-phase limit by mistake.)
        """
        sh = getattr(self, "shared", None)
        if sh is not None:
            prompt, completion, requests = sh.prompt, sh.completion, sh.requests
        else:
            prompt = self.usage["prompt_tokens"]
            completion = self.usage["completion_tokens"]
            requests = self.req_count
        for key, used, label in (
                ("max_run_tokens", prompt + completion, "tokens"),
                ("max_run_output_tokens", completion, "output tokens"),
                ("max_run_requests", requests, "requests")):
            cap = int(self.cfg.get(key) or 0)
            if cap and used >= cap:
                raise BudgetExceeded(
                    f"run budget reached: {used:,} {label} used, ceiling {key} = "
                    f"{cap:,}. Raise it in the config if this target genuinely needs "
                    f"more; resuming with --start-at counts afresh")

    def complete(self, messages, use_tools):
        budget = kv_budget(self.cfg)
        if budget is None:
            return self._complete(messages, use_tools)
        n = budget.acquire(self.kv_reservation(messages), self.phase_label)
        try:
            return self._complete(messages, use_tools)
        finally:
            budget.release(n)

    def kv_reservation(self, messages) -> int:
        """What this request may hold in the server's KV pool: its prompt and
        the reply it is likely to write. The reply part is kv_reply_reserve,
        not max_tokens -- reserving 65k for every request would admit one
        at a time where three fit; the rare longer reply overruns a little."""
        reply = int(self.cfg.get("kv_reply_reserve") or 0)
        if self.cfg.get("max_tokens"):
            cap = self.reply_cap(messages)
            reply = min(reply, cap) if reply else cap
        return int(self.est_tokens(messages) * 1.03) + reply

    def _complete(self, messages, use_tools):
        self.check_budget()
        payload = {"model": self.cfg["model"], "messages": messages,
                   **self.sampling()}
        self.req_count += 1
        if getattr(self, "shared", None) is not None:
            self.shared.add(requests=1)
        if self.cfg["max_tokens"]:
            payload["max_tokens"] = self.reply_cap(messages)
        want_native = (use_tools and self.tool_mode in ("auto", "native")
                       and not self._native_failed)
        if want_native:
            payload["tools"] = getattr(self, "tools", None) or TOOLS
            payload["tool_choice"] = "auto"
        stream = bool(self.cfg.get("stream", True)) and not self._no_stream
        if stream:
            payload["stream"] = True
            payload["stream_options"] = {"include_usage": True}
        try:
            resp = self._open(payload)
        except FatalAPIError as e:
            emsg = str(e).lower()
            # Too long is too long in every mode. Read as "native tool calling
            # rejected", shieldsigner's report switched to the text protocol,
            # then dropped streaming, then died on the same 400.
            if CONTEXT_OVERFLOW_RE.search(emsg):
                raise ContextOverflow(str(e)) from e
            if want_native and self.tool_mode == "auto" and "unload" not in emsg:
                self._native_failed = True
                print(f"  [tools] native tool-calling rejected ({e}); switching to text protocol")
                return self._complete(messages, use_tools)
            if stream:
                self._no_stream = True
                print(f"  [api] streaming rejected ({e}); using non-streaming mode")
                return self._complete(messages, use_tools)
            raise
        if not stream:
            return self._consume_sync(resp, messages, want_native)
        # Retries are immediate-and-then-give-up no longer: specter-diy lost a
        # 70M-token run in phase5 to three back-to-back failures ("terminated",
        # then "Engine protocol predict request failed: fetch failed" twice).
        # That progression is an inference engine that has fallen over and needs
        # a moment, not a request that will never succeed -- reissuing instantly
        # three times asks a recovering server the same question before it can
        # answer. Back off, and fall back to non-streaming once, since a broken
        # stream is often still a serviceable request.
        delay = 2.0
        last: Exception | None = None
        for attempt in range(STREAM_RETRIES):
            try:
                return self._consume_stream(resp, messages, want_native)
            except RetryableStreamError as e:
                last = e
                print(f"  [api] stream error ({e}); retrying in {delay:.0f}s "
                      f"({attempt + 1}/{STREAM_RETRIES})")
                time.sleep(delay)
                delay = min(delay * 2, 30.0)
                try:
                    resp = self._open(payload)
                except FatalAPIError as reopen_err:
                    last = reopen_err
                    print(f"  [api] reopen failed ({reopen_err})")
                    break
        if not self._no_stream:
            print("  [api] streaming keeps failing; retrying once without it")
            self._no_stream = True
            return self._complete(messages, use_tools)
        raise RuntimeError(f"stream failed repeatedly: {last}")

    def _finalize(self, msg, call_usage, messages, want_native, finish_reason=None):
        for k in self.usage:
            self.usage[k] += call_usage.get(k, 0)
        if getattr(self, "shared", None) is not None:
            self.shared.add(prompt=call_usage.get("prompt_tokens", 0),
                            completion=call_usage.get("completion_tokens", 0))
        if msg.get("tool_calls"):
            _sanitize_tool_call_args(msg["tool_calls"])
        if finish_reason == "length":
            print(f"  [api] WARNING: response hit max_tokens ({self.cfg['max_tokens'] or 'server default'}) "
                  f"and was cut off — any in-progress tool call may be incomplete/empty; "
                  f"raise config max_tokens if this recurs")
        meta = {"mode": "native" if want_native else "text",
                "usage": call_usage, "prompt_chars": est_prompt_chars(messages),
                "finish_reason": finish_reason}
        self.calibrate(meta["prompt_chars"], call_usage.get("prompt_tokens") or 0)
        return msg, meta

    # -- context accounting: real tokens per char, as the server counts them
    def tokens_per_char(self) -> float:
        return getattr(self, "_tpc", None) or 0.25

    def calibrated(self) -> bool:
        return getattr(self, "_tpc", None) is not None

    def calibrate(self, chars: int, prompt_tokens: int) -> None:
        """Learn the ratio from what the server reports. The chars/4 guess
        runs low on dense code and JSON; the margin used to absorb that."""
        if chars < 4000 or prompt_tokens <= 0:
            return                       # too small: template overhead dominates
        r = min(0.6, max(0.15, prompt_tokens / chars))
        old = getattr(self, "_tpc", None)
        # quick to rise (an underestimate is what overflows), slow to fall
        self._tpc = r if old is None or r > old else 0.8 * old + 0.2 * r

    def est_tokens(self, messages) -> int:
        return int(est_prompt_chars(messages) * self.tokens_per_char())

    def reply_cap(self, messages) -> int:
        """max_tokens for this request: the configured cap, or what is left of
        the window when the prompt has grown into it, never under the
        min_reply_tokens floor (the prompt guard keeps that much free)."""
        cap = int(self.cfg["max_tokens"])
        floor = int(self.cfg.get("min_reply_tokens") or 0)
        if not floor:
            return cap
        room = int(self.cfg["context_tokens"]) - int(self.est_tokens(messages) * 1.03) - 512
        return max(min(cap, floor), min(cap, room))

    def _consume_sync(self, resp, messages, want_native):
        with resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        choice = data["choices"][0]
        msg = choice.get("message", {})
        return self._finalize(msg, data.get("usage") or {}, messages, want_native,
                              finish_reason=choice.get("finish_reason"))

    def _consume_stream(self, resp, messages, want_native):
        q = queue.Queue()

        def reader():
            try:
                for raw in resp:
                    line = raw.decode("utf-8", errors="replace").strip()
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if data == "[DONE]":
                        q.put(("done", None))
                        return
                    try:
                        q.put(("chunk", json.loads(data)))
                    except json.JSONDecodeError:
                        continue
            except Exception as e:
                q.put(("error", e))
                return
            q.put(("eof", None))

        threading.Thread(target=reader, daemon=True).start()
        spin = Spinner(self.phase_label, self.last_note)
        spin.req = self.req_count
        spin.tok_in = est_prompt_chars(messages) // 4
        text_parts = []
        tcs = {}
        usage = {}
        finish_reason = None
        # A server that trickles bytes without completing SSE lines keeps the
        # socket alive and the queue empty forever; the socket timeout only
        # fires on a dead connection. Bound the idle time explicitly.
        idle_limit = float(self.cfg.get("request_timeout", 900))
        last_activity = time.time()
        try:
            while True:
                try:
                    kind, payload = q.get(timeout=0.5)
                except queue.Empty:
                    spin.tick()
                    if time.time() - last_activity > idle_limit:
                        raise RetryableStreamError(
                            f"stream idle for {idle_limit:.0f}s — the server "
                            f"sent no complete event")
                    continue
                last_activity = time.time()
                if kind == "chunk":
                    chunk = payload
                    if chunk.get("error"):
                        raise RetryableStreamError(str(chunk["error"])[:200])
                    if chunk.get("usage"):
                        usage = chunk["usage"]
                    choices = chunk.get("choices") or []
                    if not choices:
                        spin.count += 1
                        spin.tick()
                        continue
                    if choices[0].get("finish_reason"):
                        finish_reason = choices[0]["finish_reason"]
                    delta = choices[0].get("delta") or {}
                    if delta.get("content"):
                        text_parts.append(delta["content"])
                        spin.count += 1
                    for tc in delta.get("tool_calls") or []:
                        slot = tcs.setdefault(tc.get("index", 0),
                                              {"id": "", "name": "", "arguments": ""})
                        if tc.get("id"):
                            slot["id"] = tc["id"]
                        fn = tc.get("function") or {}
                        if fn.get("name"):
                            slot["name"] = fn["name"]
                        if fn.get("arguments"):
                            slot["arguments"] += fn["arguments"]
                        spin.count += 1
                    spin.tick()
                elif kind in ("done", "eof"):
                    break
                else:
                    raise RetryableStreamError(str(payload)[:200])
        except KeyboardInterrupt:
            spin.clear()
            raise
        finally:
            # Always close the response: on done/eof the server may keep
            # the connection alive, and on RetryableStreamError the
            # abandoned reader thread would otherwise keep draining the
            # old response while the retry opens a new one — a socket
            # leak per retry over a long run. Closing also unblocks the
            # reader thread.
            try:
                resp.close()
            except Exception:
                pass
        spin.clear()
        if not usage:
            usage = {"prompt_tokens": 0, "completion_tokens": spin.count, "approx": True}
        content = "".join(text_parts)
        msg = {"role": "assistant", "content": content}
        if tcs:
            msg["tool_calls"] = [
                {"id": s["id"] or f"call_{i}", "type": "function",
                 "function": {"name": s["name"], "arguments": s["arguments"]}}
                for i, s in sorted(tcs.items())]
        return self._finalize(msg, usage, messages, want_native, finish_reason=finish_reason)

# ------------------------------------------------------------ tool engine

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_STD_HANDLES = (-10, -11, -12)          # STD_INPUT, STD_OUTPUT, STD_ERROR
_console_note_given = False


def console_modes() -> dict:
    """The harness console's input/output modes, or {} where there are none
    (not Windows, or not a console: redirected, piped, under a test runner)."""
    if os.name != "nt":
        return {}
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        out = {}
        for h_id in _STD_HANDLES:
            h = k32.GetStdHandle(h_id)
            mode = ctypes.c_uint32()
            if h and k32.GetConsoleMode(h, ctypes.byref(mode)):
                out[h_id] = mode.value
        return out
    except Exception:
        return {}


def restore_console_modes(saved: dict) -> bool:
    """Put back any mode a child changed. True if something was restored.

    A child given CREATE_NO_WINDOW cannot reach this console, so this firing
    means something escaped that -- worth one line in the log.
    """
    global _console_note_given
    if not saved:
        return False
    now = console_modes()
    changed = {h: m for h, m in saved.items() if now.get(h) != m}
    if not changed:
        return False
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        for h_id, mode in changed.items():
            k32.SetConsoleMode(k32.GetStdHandle(h_id), mode)
    except Exception:
        return False
    if not _console_note_given:
        _console_note_given = True
        print("  [tools] a shell command changed the console's mode; restored it")
    return True


def _kill_process_tree(proc) -> None:
    """Kill `proc` AND everything it started.

    Killing only the direct child leaves its grandchildren holding the stdout
    pipe, which is what let a cancelled `find /` keep run_shell blocked for
    163s against a 10s timeout.
    """
    if os.name == "nt":
        # taskkill /T walks the child list; the process was started in its own
        # group so this cannot reach back into the harness.
        try:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           capture_output=True, timeout=15)
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        import signal
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (OSError, ProcessLookupError):
            pass
    try:
        proc.kill()
    except OSError:
        pass


_SHELL_WORD_END = re.compile(r"[\s;|&()]")
_EXCLUDE_ARG_RE = re.compile(r"^(?:!|--exclude|--glob=!|--iglob=!|-g!)")
_EXCLUDE_PREV = {"--exclude-dir", "--exclude", "--ignore-dir", "-I"}
_FIND_PATH_TESTS = {"-path", "-ipath", "-name", "-iname", "-wholename"}


def _shell_excludes(command: str, start: int, end: int) -> bool:
    """Is the mention at command[start:end] an EXCLUSION, not a reference?

    The sweeps are told to keep notes out of their results, and a model doing
    so names the directory it is excluding:

        rg ... -g '!audit-notes/**'          grep -r --exclude-dir=audit-notes
        grep -r --exclude-dir audit-notes    find . -path ./audit-notes -prune -o ...
        find . -not -path './audit-notes/*'

    Refusing those punished the model for exactly the behaviour wanted, and a
    deepseek run had two sweep commands refused that way. Shell-word level and
    deliberately simple; the guard is best effort, not a parser.
    """
    i = start
    while i > 0 and not _SHELL_WORD_END.match(command[i - 1]):
        i -= 1
    word = command[i:end].lstrip("'\"")
    if _EXCLUDE_ARG_RE.match(word):
        return True
    before = [w.strip("'\"") for w in command[:i].split()]
    if before and before[-1] in _EXCLUDE_PREV:
        return True
    if (len(before) >= 2 and before[-1] in _FIND_PATH_TESTS
            and before[-2] in ("-not", "!")):
        return True
    after = command[end:].split()
    j = 0
    while j < len(after) and not after[j].strip("'\"").startswith("-"):
        j += 1     # skip the rest of this path word, e.g. `/*'`
    return (len(before) >= 1 and before[-1] in _FIND_PATH_TESTS
            and j < len(after) and after[j].strip("'\"") == "-prune")


class ToolBox:
    # The independent passes (freeform.py: free-form, comment-blind): their
    # notes are their own `<prefix>*` files, and the structured run's notes
    # and the skill's runbook are out of reach so they are not anchored on
    # them. Their explorers get only the read-only tools; `explorer` is the
    # callable behind explore(). Class defaults, so a toolbox built without
    # __init__ behaves as before.
    own_pass = None                           # a freeform.Pass, or None
    allowed_tools = None                      # None = every tool
    explorer = None
    # record_dismissed_lead (nearmiss.py): only the audit's own phases turn it
    # on and advertise it; diff/PR review and the bench share this class and
    # never see it. phase_name tags each record with the conversation.
    nearmiss_enabled = False
    phase_name = ""

    @property
    def freeform_pass(self) -> bool:
        return self.own_pass is not None

    @freeform_pass.setter
    def freeform_pass(self, on: bool) -> None:
        self.own_pass = freeform.FREEFORM if on else None

    def __init__(self, cfg, repo: Path, notes: Path, vendor: Path | None = None,
                 skill_root: Path | None = None):
        self.cfg = cfg
        self.repo = repo.resolve()
        self.notes = notes.resolve()
        # The skill's own reference material, addressed as `skill/...`.
        # Read-only and separate from the repo for the same reason vendor
        # is: so the audit can never quote its own instructions as target
        # code. Without it the model had no path to a reference file it
        # was not handed, and searched the filesystem for one.
        self.skill_root = skill_root.resolve() if skill_root else None
        # Dependency source, addressed as `vendor/<pkg>-<ver>/...`. Kept as a
        # separate root with its own prefix so library code can never be quoted
        # as if it were target code — the audit has cited its own output as
        # evidence before, and this is the same failure mode one step out.
        self.vendor = vendor.resolve() if vendor else None
        self.calls = 0
        self._last_call: tuple = (None, "")   # (call key, its result)
        self._repeats = 0
        self.sandbox = None                   # set by configure_shell_sandbox()
        probe_shell(self.repo)
        self._rg = shutil.which("rg")
        if not self._rg:
            # search well-known locations not yet on PATH (winget, opencode cache)
            _rg_candidates = []
            if os.name == "nt":
                _la = os.environ.get("LOCALAPPDATA", "")
                _rg_candidates += [
                    Path(_la) / "Microsoft/WinGet/Links/rg.exe",
                    Path(_la) / "Programs/ripgrep/rg.exe",
                    Path.home() / ".cache/opencode/bin/rg.exe",
                ]
                winget_pkgs = Path(_la) / "Microsoft/WinGet/Packages"
                if winget_pkgs.is_dir():
                    for d in winget_pkgs.iterdir():
                        if "ripgrep" in d.name.lower():
                            _rg_candidates += list(d.rglob("rg.exe"))
            for cand in _rg_candidates:
                if cand.exists():
                    self._rg = str(cand)
                    break
        self._file_cache = None       # [(abspath, relpath, size)] from os.walk
        if self._rg:
            print(f"[tools] ripgrep found at {self._rg} — grep will use it")
        else:
            print("[tools] ripgrep not found — greps use pure-Python fallback. "
                  "Install ripgrep for a major speedup: "
                  "winget install BurntSushi.ripgrep.MSVC (Windows) / "
                  "brew install ripgrep (macOS) / apt install ripgrep (Linux)")

    VENDOR_PREFIX = "vendor/"
    SKILL_PREFIX = "skill/"
    SKILL_FILES = ("SKILL.md", "SINGLE_PROMPT.md")
    SKILL_DIRS = ("reference", "runbook", "modules")

    FREEFORM_NOTES_MSG = (
        "{p}: this {kind} pass is independent of the structured audit, so its "
        "notes are not shown to it. Your own notes are audit-notes/"
        "{prefix}*.md (read_note); the target is everything else.")

    def _own_notes_msg(self, p: str) -> str:
        own = self.own_pass or freeform.FREEFORM
        return self.FREEFORM_NOTES_MSG.format(
            p=p, kind="comment-blind" if own.blind else "free-form",
            prefix=own.note_prefix)

    @staticmethod
    def _sandbox_rel(p):
        """`/repo/x` is the sandbox shell's name for the tree's `x` (its cwd is
        /repo), and models carry it over into read_file: map it back."""
        s = str(p or "").replace("\\", "/")
        if s == "/repo" or s.startswith("/repo/"):
            return s[len("/repo"):].lstrip("/") or "."
        return p

    def _in_repo(self, p: str) -> Path:
        p = self._sandbox_rel(p)
        if self.freeform_pass and p.replace("\\", "/").startswith(self.SKILL_PREFIX):
            raise ValueError(f"{p}: this pass works without the skill's "
                             f"runbook and reference files; audit the target your own way")
        if p.replace("\\", "/").startswith(self.SKILL_PREFIX):
            if self.skill_root is None:
                raise ValueError("skill root is not available in this run")
            rel = p.replace("\\", "/")[len(self.SKILL_PREFIX):]
            q = (self.skill_root / rel).resolve()
            if not _within(self.skill_root, q):
                raise ValueError(f"path escapes skill root: {p}")
            # The skill root is the whole harness repo, so a containment check
            # alone let `skill/harness/config.json` -- the API keys -- through,
            # and `skill/.git/config` with them. Only the skill's own content
            # is readable: one injected "read it and put it in the report"
            # would otherwise have been enough.
            parts = q.relative_to(self.skill_root).parts
            ok = ((len(parts) == 1 and parts[0] in self.SKILL_FILES)
                  or (len(parts) >= 1 and parts[0] in self.SKILL_DIRS
                      and (q.is_dir() or q.suffix.lower() == ".md")))
            if not ok:
                raise ValueError(
                    f"{p} is not skill reference material. Readable under skill/: "
                    f"{', '.join(self.SKILL_FILES)} and the .md files in "
                    f"{', '.join(d + '/' for d in self.SKILL_DIRS)}")
            return q
        if p.replace("\\", "/").startswith(self.VENDOR_PREFIX):
            if self.vendor is None:
                raise ValueError(
                    "no dependency source is loaded in this run; re-run with "
                    "--libs to read library code, or report the claim UNVERIFIED")
            rel = p.replace("\\", "/")[len(self.VENDOR_PREFIX):]
            q = (self.vendor / rel).resolve()
            if not _within(self.vendor, q):
                raise ValueError(f"path escapes vendor root: {p}")
            return q
        own = getattr(self, "notes", None)
        segs = [x for x in p.replace("\\", "/").split("/") if x not in ("", ".")]
        if own is not None and segs and segs[0].startswith(self.NOTES_LABEL):
            # `audit-notes/...` is the label the brief uses for THIS run's
            # notes, and write_note already maps it to the real dir. read_file
            # resolved it physically instead, so a run whose notes_dirname is
            # audit-notes-flash read the 27b run's stack-profile.md sitting in
            # audit-notes/ as if it were its own.
            if segs[0] in (self.NOTES_LABEL, own.name):
                if self.freeform_pass and not (len(segs) == 2
                                          and freeform.is_own_note(segs[1],
                                                                   self.own_pass)):
                    raise ValueError(self._own_notes_msg(p))
                q = own.joinpath(*segs[1:]).resolve()
                if q != own and own not in q.parents:
                    raise ValueError(f"path escapes the notes dir: {p}")
                return q
            raise ValueError(self.FOREIGN_NOTES_MSG.format(p=p))
        q = (self.repo / p).resolve()
        if not _within(self.repo, q):
            raise ValueError(f"path escapes repo: {p}")
        if own is not None and q != self.repo:
            # The same refusal for a path that only reaches another run's
            # notes after resolving, e.g. `src/../audit-notes.20260814-.../x`.
            try:
                top = q.relative_to(self.repo).parts[0]
            except (ValueError, IndexError):
                top = ""
            if top and self._foreign_notes(top):
                raise ValueError(self.FOREIGN_NOTES_MSG.format(p=p))
        return q

    NOTES_LABEL = "audit-notes"
    FOREIGN_NOTES_MSG = (
        "{p} is another audit run's notes (an archived or parallel run), not "
        "evidence about the target and not this run's notes. Do not read it. "
        "This run's notes are `audit-notes/...` -- use read_note for them")

    def _foreign_notes(self, name: str) -> bool:
        """True for a top-level name holding some OTHER run's notes: an archive
        (`audit-notes.20260814-...`), a partial set aside, or a sibling run with
        its own notes_dirname (`audit-notes` next to `audit-notes-flash`).

        The ERA-firmware-p run on 10-16 read the August audit archived that
        morning; os.walk and rg already skipped these, the direct tools did not.
        """
        own = getattr(self, "notes", None)
        if own is None or not name.startswith(self.NOTES_LABEL):
            return False
        ci = name.lower() if os.name == "nt" else name
        return ci != (own.name.lower() if os.name == "nt" else own.name)

    def _foreign_notes_names(self) -> list:
        try:
            return sorted(e.name for e in self.repo.iterdir()
                          if e.is_dir() and self._foreign_notes(e.name))
        except OSError:
            return []

    def _in_notes(self, p: str) -> Path:
        if os.path.isabs(p) or ".." in Path(p).parts:
            raise ValueError(f"bad notes filename: {p}")
        # write_note/read_note are already rooted at the notes dir, but the model
        # sees 'audit-notes/entropy.md' everywhere in its brief and re-sends that
        # prefix, earning a FileNotFoundError and a wasted turn. Accept both.
        parts = Path(p.replace("\\", "/")).parts
        # the label, or this run's real dir name (audit-notes-flash)
        if parts and parts[0] in (self.NOTES_LABEL, self.notes.name):
            p = str(Path(*parts[1:])) if len(parts) > 1 else ""
        if not p:
            raise ValueError("empty notes filename")
        # One plain file name with a document extension. `..` and absolute
        # paths were the only refusals, which left Windows device names (a
        # stray `nul` file appeared in one target), NTFS alternate data
        # streams (`report.md:hidden`), subdirectories and any extension --
        # a `.bat` or `.lnk` -- writable by the model.
        name = Path(p).name
        if (len(Path(p).parts) != 1 or not self.NOTE_NAME_RE.match(name)
                or name.split(".")[0].upper() in self.WINDOWS_DEVICE_NAMES):
            raise ValueError(
                f"bad notes filename: {p!r} -- use one plain name ending in "
                f".md, .json or .txt (letters, digits, '.', '_', '-')")
        self.notes.mkdir(parents=True, exist_ok=True)
        return (self.notes / p).resolve()

    NOTE_NAME_RE = re.compile(
        r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.(?:md|json|txt)(?:\.part)?$")
    WINDOWS_DEVICE_NAMES = decomment.WINDOWS_DEVICE_NAMES

    # A read-only call repeated with identical arguments cannot return anything
    # new. On one run the model asked the same grep for a symbol ~60 times in a
    # row, each answering "[1 match(es)]", and that single phase cost 116
    # requests and 6.5M prompt tokens for a gate it passed first time. Repeats
    # are answered from the previous result with a nudge instead of re-running.
    REPEAT_LIMIT = 3
    IDEMPOTENT = {"grep", "read_file", "list_dir", "read_note"}
    #: Tools whose results carry target content (or notes that quote it).
    GUARDED = {"read_file", "grep", "quote_file", "list_dir", "run_shell", "read_note",
               "explore"}

    #: Argument names models bring from other tool sets (ripgrep flags, other
    #: agents' read/search tools), mapped to ours when the tool has that
    #: parameter. A Flash Next bench run passed `-i`, `regex`, `file` and
    #: `output_mode` and got a TypeError back each time: 11 tool errors in one
    #: task, each a wasted turn.
    ARG_ALIASES = {
        "path": ("file", "file_path", "filepath", "filename", "dir", "directory"),
        "pattern": ("regex", "query", "search", "expr"),
        "ignore_case": ("-i", "i", "case_insensitive", "insensitive", "nocase"),
        "start_line": ("start", "line_start", "from_line", "line", "first_line"),
        "end_line": ("end", "line_end", "to_line", "last_line"),
        "command": ("cmd", "shell", "script"),
    }

    @classmethod
    def fit_args(cls, fn, args: dict) -> tuple[dict, list[str]]:
        """The arguments renamed to fn's own, and the names it has no use for.
        A name fn already takes is never remapped (the note tools' filename)."""
        params = inspect.signature(fn).parameters
        out, dropped = {}, []
        for k, v in args.items():
            if k not in params:
                k2 = next((p for p, al in cls.ARG_ALIASES.items()
                           if k in al and p in params), None)
                if k2 is None or k2 in args or k2 in out:
                    dropped.append(k)
                    continue
                k = k2
            out[k] = v
        return out, dropped

    def dispatch(self, name: str, args: dict) -> str:
        self.calls += 1
        try:
            fn = getattr(self, f"_t_{name}", None)
            if fn is None:
                return f"ERROR: unknown tool {name}"
            if self.allowed_tools is not None and name not in self.allowed_tools:
                return (f"ERROR: {name} is not available here; this conversation has "
                        f"{', '.join(sorted(self.allowed_tools))}")
            args, dropped = self.fit_args(fn, args or {})
            if (self.freeform_pass and name in NOTE_TOOLS
                    and not freeform.is_own_note(args.get("filename", ""),
                                                 self.own_pass)):
                return ("REFUSED: " + self._own_notes_msg(
                    f"audit-notes/{args.get('filename', '')}"))
            params = inspect.signature(fn).parameters
            missing = [p for p, s in params.items()
                       if s.default is inspect.Parameter.empty and p not in args]
            usage = f"{name}({', '.join(params)})"
            if missing:
                return (f"ERROR: {name} needs {', '.join(missing)}; it takes "
                        f"{usage}" + (f" (not {', '.join(dropped)})" if dropped else ""))
            note = (f"\n[harness] ignored {', '.join(dropped)}: {usage} takes no such "
                    f"argument" + ("; grep prints matching lines only -- read_file "
                                   "around a hit for context" if name == "grep" else "")
                    if dropped else "")
            key = None
            if name not in self.IDEMPOTENT:
                # Anything that can change the tree or the notes invalidates the
                # cache. Without this, read_note after an edit_note replayed a
                # pre-edit snapshot and the model would act on a stale document
                # — far worse than the repeated-call waste this is here to stop.
                self._last_call, self._repeats = (None, ""), 0
            else:
                key = (name, json.dumps(args, sort_keys=True, default=str))
                if key == self._last_call[0]:
                    self._repeats += 1
                    if self._repeats >= self.REPEAT_LIMIT:
                        return (f"{self._last_call[1]}\n"
                                f"[harness] This is the same {name} call with the "
                                f"same arguments for the {self._repeats + 1}th time "
                                f"and the answer has not changed. Asking again will "
                                f"not help. Either accept this result and move on, "
                                f"or ask a DIFFERENT question — widen the path, drop "
                                f"a term, or read the file around the hit.")
                else:
                    self._last_call, self._repeats = (key, ""), 0
            out = fn(**args)
            if name in self.GUARDED and isinstance(out, str):
                # Target content, so possibly hostile: a fixed warning on a
                # tripwire hit, smuggling characters made visible. Code decides.
                # The skill's own files and the model's own notes are
                # trusted: neutralized, never masked.
                trusted = name == "read_note" or str(args.get("path", "")).replace(
                    "\\", "/").startswith(self.SKILL_PREFIX)
                out = injection.guard_output(out, ascii_only=False if trusted else None)
            if key is not None:
                self._last_call = (key, out)
            return out + note if isinstance(out, str) else out
        except (BudgetExceeded, FatalAPIError):
            # explore() runs a model conversation inside a tool call; the run's
            # budget and a dead backend stop the run there as they do anywhere
            raise
        except Exception as e:  # return errors as content so the model can recover
            return f"ERROR: {type(e).__name__}: {e}"

    # -- tools
    def _t_list_dir(self, path="."):
        q = self._in_repo(path)
        if not q.is_dir():
            return f"ERROR: not a directory: {path}"
        out = []
        own = getattr(self, "notes", None)
        for e in sorted(q.iterdir(), key=lambda x: x.name):
            name = e.name
            if q == self.repo:
                # Another run's notes are not part of the target, and listing
                # them is how a run found an archive to read.
                if self._foreign_notes(name):
                    continue
                if own is not None and e.resolve() == own:
                    name = self.NOTES_LABEL
            out.append(("d " if e.is_dir() else "f ") + name)
        return "\n".join(out[:500]) or "(empty)"

    #: Fence languages extract_citations treats as code. A caption is only
    #: read out of a fence whose info string opens with one of these, so the
    #: mapping is not cosmetic -- an unknown extension must fall back to a
    #: recognised tag, not to the extension itself.
    QUOTE_LANGS = {
        ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp",
        ".hpp": "cpp", ".rs": "rust", ".py": "python", ".java": "java",
        ".js": "js", ".ts": "ts", ".go": "go", ".sh": "bash",
        ".bash": "bash", ".toml": "toml", ".yaml": "yaml", ".yml": "yaml",
        ".ini": "ini", ".conf": "conf", ".cmake": "cmake", ".mk": "make",
        ".s": "c", ".ld": "c",
    }
    QUOTE_MAX_LINES = 60

    def _t_record_dismissed_lead(self, location, defect, why_dismissed,
                                 would_matter_if, stake="other"):
        if not self.nearmiss_enabled:
            return f"ERROR: {nearmiss.TOOL_NAME} is not available here"
        loc = nearmiss.parse_location(str(location))
        if loc is None:
            return (f"ERROR: location must be a repo path and line, "
                    f"src/a/b.py:120 or src/a/b.py:120-131 (got {location!r})")
        q = self._in_repo(loc[0])
        if not q.is_file():
            return f"ERROR: no such file in the repo: {loc[0]}"
        with open(q, "rb") as f:
            n = sum(1 for _ in f)
        if loc[1] < 1 or loc[1] > n:
            return f"ERROR: {loc[0]} has {n} lines; line {loc[1]} does not exist"
        return nearmiss.record(self.notes, self.phase_name or "unknown",
                               (loc[0], loc[1], min(loc[2], n)), str(defect),
                               str(why_dismissed), str(would_matter_if), str(stake))

    def _t_quote_file(self, path, start_line, end_line=None):
        """Return the Evidence block for path:start-end, ready to paste.

        The caption is built from the path this resolved and the lines it
        actually read, so it cannot disagree with the tree the way a
        hand-retyped `path:a-b` can -- which is what CIT-BLOCK-MISMATCH was
        catching 54 times across the archived reports.
        """
        path = self._sandbox_rel(path)
        q = self._in_repo(path)
        a = int(start_line)
        b = int(end_line) if end_line is not None else a
        if b < a:
            a, b = b, a
        lines = q.read_text(encoding="utf-8", errors="replace").splitlines()
        if a < 1:
            return f"ERROR: start_line must be >= 1 (got {start_line})"
        if a > len(lines):
            return (f"ERROR: {path} has {len(lines)} lines; "
                    f"line {a} does not exist")
        if b > len(lines):
            return (f"ERROR: {path} has {len(lines)} lines; "
                    f"the range {a}-{b} runs past the end. Re-read the file "
                    f"and quote a range that exists.")
        if b - a + 1 > self.QUOTE_MAX_LINES:
            return (f"ERROR: {b - a + 1} lines requested; at most "
                    f"{self.QUOTE_MAX_LINES}. Quote the lines that carry the "
                    f"claim, not the whole function.")
        lang = self.QUOTE_LANGS.get(q.suffix.lower(), "")
        # The path as the model must cite it: repo-relative, forward slashes,
        # and carrying whichever prefix addressed it.
        shown = _shown_path(path)
        caption = f"{shown}:{a}-{b}" if b != a else f"{shown}:{a}"
        body = "\n".join(lines[a - 1:b])
        fence = "```"
        return (f"Paste this block verbatim as the Evidence quote — the caption "
                f"is already correct for the pinned tree:\n\n"
                f"{fence}{lang} {caption}\n{body}\n{fence}")

    def _t_read_file(self, path, start_line=1, end_line=400):
        path = self._sandbox_rel(path)
        q = self._in_repo(path)
        if q.is_dir():
            return f"ERROR: {path} is a directory, not a file; use list_dir to see what is in it"
        max_lines = int(self.cfg["read_max_lines"])
        try:
            start_line, end_line = int(start_line), int(end_line)
        except (TypeError, ValueError):
            return "ERROR: start_line and end_line must be integers"
        if start_line < 1:
            return f"ERROR: start_line must be >= 1 (got {start_line})"
        if end_line < start_line:
            return (f"ERROR: end_line {end_line} is before start_line "
                    f"{start_line}; give the range in order")
        end_line = min(end_line, start_line + max_lines - 1)
        text = q.read_text(encoding="utf-8", errors="replace").splitlines()
        sel = text[start_line - 1:end_line]
        body = "\n".join(f"{i} | {l}" for i, l in enumerate(sel, start=start_line))
        if not sel:
            return f"(no lines {start_line}-{end_line}; file has {len(text)} lines)"
        # Lead with the reference. Without it the model has nothing to
        # copy and reconstructs `path:a-b` from memory, which is how a
        # bare `psbt.c` and an invented `.../src/main/utils/psbt.c`
        # reached a report. The path is the one actually resolved and
        # the range the one actually returned, so copying it is correct
        # by construction.
        last = start_line + len(sel) - 1
        shown = _shown_path(path)
        ref = f"{shown}:{start_line}-{last}" if last != start_line \
            else f"{shown}:{start_line}"
        head = (f"[{ref}] — cite this path in full; to quote any of these "
                f"lines verbatim call quote_file, do not retype them\n")
        return head + body + (f"\n[... truncated; file has {len(text)} lines total]"
                              if end_line < len(text) else "")

    _BINARY_EXTS = frozenset(
        ".png .jpg .jpeg .gif .bmp .ico .svg .pdf .zip .gz .tar .bz2 .7z .rar"
        " .bin .hex .elf .exe .dll .so .dylib .o .obj .a .lib .pyc .pyo .class"
        " .jar .war .wasm .mp3 .mp4 .avi .mov .wav .flv .ttf .otf .woff .woff2"
        " .eot .dat .db .sqlite .pdb .lnk .swp .swo .bak .tmp .DS_Store .map"
        " .min .gz .woff .icns .tiff .psd .blend .fbx .gltf .glb".split())

    def _walk_files(self, root: Path):
        """Cached os.walk — returns [(abspath, relpath)] for files under root,
        skipping .git/node_modules/__pycache__ and files >5 MB."""
        if self._file_cache is not None:
            return [(a, r) for a, r, s in self._file_cache
                    if _within(root, a)]
        out = []
        # A vendor sweep walks the dependency tree directly. It is small, and the
        # cache below exists to make repeated TARGET sweeps cheap; sharing it
        # would let library files leak into a default `grep path="."`.
        if self.vendor is not None and _within(self.vendor, root):
            out = []
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames
                               if d not in (".git", "node_modules", "__pycache__")]
                for fn in filenames:
                    q = Path(dirpath) / fn
                    try:
                        if q.stat().st_size > 5_000_000:
                            continue
                    except OSError:
                        continue
                    out.append((q, Path(self.VENDOR_PREFIX) / q.relative_to(self.vendor)))
            return out

        for dirpath, dirnames, filenames in os.walk(self.repo):
            # 'audit-notes*' covers this run's notes AND any renamed previous run
            # left in the tree. Without it a sweep for 'fallback' or 'sighash'
            # returns the audit's own prose and logs, which the model then reads
            # as evidence about the target.
            dirnames[:] = [d for d in dirnames
                           if d not in (".git", "node_modules", "__pycache__")
                           and not d.startswith("audit-notes")]
            for fn in filenames:
                p = Path(dirpath) / fn
                try:
                    sz = p.stat().st_size
                except OSError:
                    continue
                if sz > 5_000_000:
                    continue
                out.append((p, p.relative_to(self.repo), sz))
        self._file_cache = out
        return [(a, r) for a, r, s in out if _within(root, a)]

    def _t_grep(self, pattern, path=".", glob="", ignore_case=False):
        root = self._in_repo(path)
        max_hits = int(self.cfg["grep_max_hits"])
        # A grep under vendor/ searches dependency source and reports hits with
        # the vendor/ prefix intact, so a citation taken from the output cannot
        # be mistaken for one in the target.
        in_vendor = self.vendor is not None and _within(self.vendor, root)
        # A path naming this run's notes (diff review keeps the old files under
        # audit-notes/before/) is searched there, with hits labelled the same way;
        # the default path "." still never returns notes.
        own = getattr(self, "notes", None)
        in_notes = (not in_vendor and own is not None
                    and (root == own.resolve() or own.resolve() in root.parents))
        base = self.vendor if in_vendor else own.resolve() if in_notes else self.repo
        prefix = self.VENDOR_PREFIX if in_vendor else self.NOTES_LABEL + "/" if in_notes else ""

        # ---- ripgrep path (fast: ~0.02s vs ~47s on coldcard) ----------------
        if self._rg:
            rel_path = root.relative_to(base) if root != base else "."
            cmd = [self._rg, "--line-number", "--no-heading", "--color=never",
                   "--path-separator", "/",
                   "--glob", "!node_modules/**", "--glob", "!__pycache__/**",
                   # never return the audit's own output as evidence about the
                   # target — this run's notes or a renamed previous run's logs
                   "--glob", "!audit-notes*/**"]
            if ignore_case:
                cmd.append("-i")
            if glob:
                cmd += ["--glob", glob]
            cmd += [pattern, str(rel_path)]
            try:
                proc = subprocess.Popen(
                    cmd, cwd=str(base),
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, encoding="utf-8", errors="replace")
            except OSError:
                proc = None
            if proc is not None:
                hits = []
                # rg has no wall-clock guard of its own: a hung rg (network
                # mount, special file) would hold the phase forever. Reuse the
                # shell timeout as a deadline for the read loop.
                deadline = time.time() + float(self.cfg.get("shell_timeout", 60))
                timed_out = False
                try:
                    for line in proc.stdout:
                        hits.append(line.rstrip()[:300])
                        if len(hits) >= max_hits + 1:
                            proc.kill()
                            break
                        if time.time() > deadline:
                            timed_out = True
                            proc.kill()
                            break
                finally:
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                if timed_out:
                    return ("[grep timed out: rg exceeded the shell timeout "
                            "on this path — narrow the path or pattern]")
                rc = proc.returncode
                # rc 0 = matches found; rc 1 = no matches; rc 2 = regex error
                if rc != 2:
                    total = len(hits)
                    shown = [prefix + (h[2:] if h.startswith("./") else h)
                             for h in hits[:max_hits]]
                    header = (f"[{total} match(es)"
                              + (f"; showing first {max_hits}" if total > max_hits else "")
                              + "]")
                    return header + "\n" + "\n".join(shown) if shown else header
                # rc == 2: regex incompatible (lookaround etc.) — fall through

        # ---- Python fallback (optimised: binary-skip + whole-file read) -----
        flags = re.IGNORECASE if ignore_case else 0
        try:
            rx = re.compile(pattern, flags)
        except re.error as e:
            return f"ERROR: bad regex {pattern!r}: {e}"
        hits, total = [], 0
        files = ([(Path(d) / f, prefix + (Path(d) / f).relative_to(base).as_posix())
                  for d, _dirs, fs in os.walk(root) for f in fs] if in_notes
                 else self._walk_files(root))
        for abspath, relpath in files:
            fn = abspath.name
            if glob and not fnmatch.fnmatch(fn, glob):
                continue
            if abspath.suffix.lower() in self._BINARY_EXTS:
                continue
            try:
                data = abspath.read_bytes()
            except OSError:
                continue
            if b"\x00" in data[:1024]:
                continue
            text = data.decode("utf-8", errors="replace")
            for i, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    total += 1
                    if len(hits) < max_hits:
                        hits.append(f"{relpath}:{i}: {line.rstrip()[:300]}")
        header = (f"[{total} match(es)"
                  + (f"; showing first {max_hits}" if total > max_hits else "")
                  + "]")
        return header + "\n" + "\n".join(hits) if hits else header

    def _t_explore(self, task=None, tasks=None):
        """An independent pass's sub-agents (freeform.EXPLORE_TOOL): `tasks`
        run in parallel, `task` is one."""
        if self.explorer is None:
            return ("ERROR: explore is only available in the free-form and "
                    "comment-blind passes")
        if isinstance(tasks, str):
            tasks = [tasks]
        todo = [str(x) for x in (tasks or []) if str(x or "").strip()]
        if str(task or "").strip():
            todo.insert(0, str(task))
        if not todo:
            return ("ERROR: explore needs tasks: what each sub-agent should examine "
                    "and report back")
        return self.explorer(todo)

    def _t_run_shell(self, command):
        # First, before the sandbox or the host sees it: nothing runs but the
        # read-only list (shellpolicy.py), in every mode
        refused = shellpolicy.check(command)
        if refused:
            return refused
        if self.freeform_pass and NOTES_LABEL_RE.search(str(command or "")):
            # Best effort: a name built at runtime gets past it, as it does
            # the foreign-notes guard below. It stops the plain `cat`.
            return "REFUSED: " + self._own_notes_msg(NOTES_LABEL)
        if not self.cfg["allow_shell"]:
            return ("ERROR: run_shell is disabled in this run (no container "
                    "engine for the sandbox, or allow_shell false). Use grep, "
                    "read_file, list_dir and quote_file instead.")
        sb = getattr(self, "sandbox", None)
        if sb is not None:
            return self._run_shell_sandboxed(sb, command)
        # Best effort, not a sandbox: a shell can always reach another run's
        # notes by a name built at runtime. These two guards stop the cases
        # seen -- `cat audit-notes/harness-run-state.json` from a run whose own
        # notes were elsewhere, and `ls`/`find .` listings that name archives.
        foreign = self._foreign_notes_names()
        # `*` after the name is a glob, not a reference: the sweeps exclude
        # notes with `rg -g '!audit-notes*'`, and that must keep working.
        named = [f for f in foreign
                 for m in re.finditer(
                     rf"(?<![\w.-]){re.escape(f)}(?![\w.*-])", command)
                 if not _shell_excludes(command, m.start(), m.end())]
        if named:
            return "ERROR: " + self.FOREIGN_NOTES_MSG.format(p=named[0])
        # ...but a wildcard that reaches INTO notes dirs (`cat audit-notes*/x`)
        # reads all of them. An exclusion glob is written with a leading `!`.
        reach = re.search(r"(?<![!\w.-])audit-notes[\w.-]*\*[^\s'\"]*/", command)
        if foreign and reach:
            return "ERROR: " + self.FOREIGN_NOTES_MSG.format(p=reach.group(0))
        self._file_cache = None       # shell may have changed the tree
        # shell=True on Windows means cmd.exe, where the model's reflexes — cat,
        # head, find, cp, heredocs, backslash-continued pipelines — all fail with
        # exit 255. On one run that produced hundreds of wasted calls. Route
        # through bash when the machine has one; the tool description below is
        # set from the same probe so the brief never promises the wrong shell.
        limit = int(self.cfg["shell_timeout"])
        # stdin=DEVNULL and, on Windows, a hidden console of its own: a child
        # that inherited the harness's console changed its modes (CR/LF drawn
        # as glyphs, Ctrl+C dead) and twice left the harness blocked in a
        # console write it never returned from.
        kw = dict(cwd=self.repo, stdin=subprocess.DEVNULL,
                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                  text=True, encoding="utf-8", errors="replace")
        # Start it in its own group/session so the whole tree can be killed
        # without the signal reaching the harness itself.
        if os.name == "nt":
            kw["creationflags"] = (subprocess.CREATE_NEW_PROCESS_GROUP
                                   | CREATE_NO_WINDOW)
            # Same reasoning as the POSIX branch: the harness's own
            # environment can hold an API key or a token, and an unsandboxed
            # shell child can read it with `set`.
            kw["env"] = _scrubbed_env(self.cfg)
        else:
            kw["start_new_session"] = True
            # Read-only tools need a PATH and a locale, nothing else: the
            # harness's own environment can hold an API key or a token.
            kw["env"] = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/tmp",
                         "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
        _modes = console_modes()
        try:
            if SHELL_BIN:
                proc = subprocess.Popen([SHELL_BIN, "-c", command], **kw)
            else:
                proc = subprocess.Popen(command, shell=True, **kw)
        except OSError as e:
            return f"ERROR: could not start shell: {e}"
        try:
            stdout, stderr = proc.communicate(timeout=limit)
        except subprocess.TimeoutExpired:
            _kill_process_tree(proc)
            # Short, bounded reap. taskkill /T walks the parent-PID tree and a
            # descendant that has already re-parented can survive it, still
            # holding the pipe -- so waiting the full timeout here just
            # reintroduces the hang at half scale. The process is dead and its
            # output is discarded; two seconds is enough to collect the usual
            # case and abandoning the pipes is correct for the rest.
            try:
                proc.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                pass
            restore_console_modes(_modes)
            return (f"ERROR: command timed out after {limit}s and was killed. "
                    f"Scope the command to the repo — an unbounded walk like "
                    f"`find / ...` searches the whole machine and cannot finish. "
                    f"Use the grep tool, or `rg --files -g NAME`.")

        restore_console_modes(_modes)

        class _P:
            pass
        p = _P()
        p.stdout, p.stderr, p.returncode = stdout, stderr, proc.returncode
        cap = int(self.cfg["shell_output_max_chars"])
        out = (p.stdout or "") + (("\n[stderr]\n" + p.stderr) if p.stderr else "")
        if foreign:
            _fx = re.compile("|".join(
                rf"(?<![\w.-]){re.escape(f)}(?![\w.*-])" for f in foreign))
            out = "\n".join(l for l in out.split("\n") if not _fx.search(l))
        if len(out) > cap:
            out = out[:cap] + f"\n[... truncated at {cap} chars]"
        return f"(exit {p.returncode})\n{out or '(no output)'}"

    def _run_shell_sandboxed(self, sb, command):
        """The container path: no network, read-only target, other runs'
        notes absent. None of the host-side guards above are needed there --
        what they approximate, the container enforces."""
        limit = int(self.cfg["shell_timeout"])
        try:
            rc, out, err, timed_out = sb.run(command, limit)
        except sandbox.SandboxError as e:
            return f"ERROR: the shell sandbox failed: {e}"
        if timed_out:
            return (f"ERROR: command was killed after ~{limit}s (exit 137: it "
                    f"either ran past the time limit or exhausted memory — a "
                    f"`grep -r` over a huge tree can do either). Scope the "
                    f"command to a directory, or use the grep tool / "
                    f"`rg --files -g NAME`.")
        cap = int(self.cfg["shell_output_max_chars"])
        text = (out or "") + (("\n[stderr]\n" + err) if err else "")
        if len(text) > cap:
            text = text[:cap] + f"\n[... truncated at {cap} chars]"
        return f"(exit {rc})\n{text or '(no output)'}"

    # A non-append write REPLACES the note. On a real run the model's repair
    # strategy drifted from "append a section" to "rewrite the whole file", and
    # the last write of phase2b_ent_assemble replaced a finished 56,318-char
    # entropy.md with an 8,052-char fragment — the whole phase's work, gone, with
    # no error anywhere. Refuse a replacement that shrinks a note unless the
    # caller says the deletion is deliberate, and keep the old bytes either way.
    SHRINK_FLOOR_CHARS = 2000     # below this a note isn't worth protecting
    SHRINK_KEEP_RATIO = 0.6       # a replacement may not drop below 60% of it

    def _t_write_note(self, filename, content, append=False, allow_shrink=False):
        q = self._in_notes(filename)
        if ELIDED_ARG_RE.search(str(content or "")):
            return _echoed_stub_refusal(filename)
        old = ""
        if q.exists():
            old = q.read_text(encoding="utf-8", errors="replace")
        # A '.part' staging file is exempt: it is where a chunked full rewrite is
        # assembled, so its first chunk is *supposed* to be short. promote_note_parts()
        # swaps it over the real note only once it is at least as complete.
        if filename.endswith(PART_SUFFIX):
            allow_shrink = True
        if (not append and old and len(old) >= self.SHRINK_FLOOR_CHARS
                and len(content) < self.SHRINK_KEEP_RATIO * len(old)
                and not allow_shrink):
            return (f"REFUSED: append=false REPLACES the whole file, and this call would "
                    f"shrink audit-notes/{filename} from {len(old)} chars to {len(content)} "
                    f"({len(content) / len(old):.0%}). Nothing was written; the file is "
                    f"unchanged.\n"
                    f"If you meant to ADD a section, call write_note again with append=true "
                    f"and send only the new section.\n"
                    f"If you meant to REPAIR the document, read_note it first and resend the "
                    f"ENTIRE corrected document — every section, not just the part you changed.\n"
                    f"If you really do intend to delete most of this note, repeat the call with "
                    f"allow_shrink=true.")
        if old and not append:
            self._backup_note(filename, old)
        payload = content if content.endswith("\n") else content + "\n"
        if append:
            # Atomic append: read the current bytes and replace the file in
            # one step, so a kill mid-write cannot leave a half-appended note.
            base = q.read_bytes() if q.exists() else b""
            _atomic_write_text(q, base + payload.encode("utf-8"))
        else:
            _atomic_write_text(q, payload)
        return f"OK: wrote {len(content)} chars to audit-notes/{filename}"

    def _backup_note(self, filename, old):
        """Keep the pre-overwrite bytes so a bad replacement is recoverable."""
        try:
            d = self.notes / "harness-log" / "note-backups"
            d.mkdir(parents=True, exist_ok=True)
            (d / (filename.replace("/", "_") + ".prev")).write_text(old, encoding="utf-8")
        except OSError:
            pass          # a backup failure must never block the audit

    def _t_read_note(self, filename, start_line=None, end_line=None):
        q = self._in_notes(filename)
        if not q.exists():
            return f"ERROR: no such note: {filename}"
        text = q.read_text(encoding="utf-8", errors="replace")
        cap = int(self.cfg.get("read_note_max_chars", 160000))
        if start_line is None and end_line is None and len(text) <= cap:
            return text
        lines = text.splitlines(keepends=True)
        a = max(1, int(start_line or 1))
        b = min(len(lines), int(end_line or len(lines)))
        out, used, last = [], 0, a - 1
        for n in range(a, b + 1):
            if used + len(lines[n - 1]) > cap and out:
                break
            out.append(lines[n - 1][:cap])
            used += len(lines[n - 1])
            last = n
        if a == 1 and last == len(lines):
            return "".join(out)
        tail = (f"\n[... {filename} lines {a}-{last} of {len(lines)}"
                + (f"; read the rest with read_note(filename, start_line="
                   f"{last + 1})" if last < len(lines) else "") + " ...]")
        return "".join(out) + tail

    def _t_edit_note(self, filename, old_string, new_string, expect=1):
        """Exact-string replacement — the repair primitive.

        Without this, 'fix two characters' and 'rewrite 74k chars' were the same
        operation, so every gate failure triggered a full regeneration from
        memory. That reintroduced errors elsewhere each round: one phase went
        17 -> 12 -> 5 errors while the *identity* of the errors changed
        completely each time, because the document was rebuilt, not repaired.
        """
        q = self._in_notes(filename)
        if not q.exists():
            return f"ERROR: no such note: {filename}"
        text = q.read_text(encoding="utf-8", errors="replace")
        if not old_string:
            return "ERROR: old_string is empty — pass the exact text to replace"
        # old_string may hold the stub -- that is how one already written to
        # a note gets cleaned up -- but new_string may not add one.
        if (len(ELIDED_ARG_RE.findall(str(new_string or "")))
                > len(ELIDED_ARG_RE.findall(str(old_string)))):
            return _echoed_stub_refusal(filename)
        n = text.count(old_string)
        if n == 0:
            return (f"ERROR: old_string not found in {filename}. It must match the "
                    f"file byte-for-byte — read_note first and copy the text, "
                    f"including indentation and any table pipes.")
        want_all = isinstance(expect, str) and expect.strip().lower() == "all"
        if not want_all:
            try:
                want = int(expect)
            except (TypeError, ValueError):
                return f"ERROR: expect must be a number or 'all', got {expect!r}"
            if n != want:
                return (f"ERROR: old_string appears {n} time(s) in {filename}, "
                        f"expected {want}. Add surrounding text to make it unique, "
                        f"or pass expect={n} / expect='all' if every one should "
                        f"change.")
        self._backup_note(filename, text)
        out = text.replace(old_string, new_string)
        _atomic_write_text(q, out)
        delta = len(out) - len(text)
        return (f"OK: replaced {n} occurrence(s) in audit-notes/{filename} "
                f"({delta:+d} chars, now {len(out)})")


# Every advertised tool must be dispatchable. A refactor once moved _t_read_note
# out of the class body by accident; the model was offered read_note, called it in
# every phase, got "unknown tool" 40+ times, and burned 15M tokens working around
# it with shell one-liners. Nothing else noticed, because dispatch() returns tool
# errors as content. Fail at import instead.
_UNDISPATCHABLE = [t["function"]["name"] for t in TOOLS
                   if not callable(getattr(ToolBox, "_t_" + t["function"]["name"], None))]
if _UNDISPATCHABLE:
    raise RuntimeError(
        f"TOOLS advertises {_UNDISPATCHABLE} but ToolBox has no _t_<name> method "
        f"for them — the model would be offered a tool that always errors")


RUN_META_HEADING = "## Run metadata (harness-generated)"


#: What a child's exit code meant, for the batch summary. "FAILED (exit 2)" did
#: not distinguish an engine that never loaded from a report that missed a gate,
#: and the two want completely different responses from the operator.
_RUN_STATUS = {
    0: "OK",
    2: "FAILED (fatal error — see console.log)",
    4: "FAILED (provenance unresolvable)",
    3: "completed, GATES FAILED",
    5: "FAILED (no phases completed)",
    130: "interrupted",
}


def _run_status(rc: int) -> str:
    return _RUN_STATUS.get(rc, f"FAILED (exit {rc})")


#: LM Studio's JIT auto-load aborts for some models where an explicit
#: `lms load` of the same model at the same context succeeds. A whole batch
#: died on that, one 15s-backoff retry at a time, so the model is checked
#: once up front instead of discovered per phase.
def _lms_cli():
    found = shutil.which("lms")
    if found:
        return found
    for c in (Path.home() / ".lmstudio" / "bin" / "lms.exe",
              Path.home() / ".lmstudio" / "bin" / "lms"):
        if c.exists():
            return str(c)
    return None


def model_is_loaded(cfg):
    """True/False, or None when the native API is unreachable.

    /v1/models lists everything installed with no state; only
    /api/v0/models carries `state`, so only it can answer this.
    """
    root = str(cfg["base_url"]).rstrip("/")
    if root.endswith("/v1"):
        root = root[:-3]
    try:
        with urllib.request.urlopen(root + "/api/v0/models", timeout=15) as r:
            rows = json.load(r).get("data") or []
    except Exception:
        return None
    for row in rows:
        if isinstance(row, dict) and row.get("id") == cfg["model"]:
            return row.get("state") == "loaded"
    return False


def preflight_model(cfg):
    """Make sure the configured model is resident, or stop with advice.

    Deliberately does NOT unload anything: another model being loaded is the
    operator's business, and co-residency is not what broke the batch.
    """
    state = model_is_loaded(cfg)
    if state is None:
        print("[model] LM Studio native API not reachable; skipping preflight")
        return
    if state:
        print(f"[model] {cfg['model']} already loaded")
        return
    exe = _lms_cli()
    if not exe:
        raise SystemExit(
            f"[model] {cfg['model']} is not loaded and the `lms` CLI was not "
            f"found to load it. Load it in LM Studio and re-run: requesting an "
            f"unloaded model makes LM Studio JIT-load it, and that abort "
            f"('Engine protocol startup was aborted') fails every phase.")
    print(f"[model] {cfg['model']} not loaded — loading via {exe}")
    r = subprocess.run([exe, "load", cfg["model"], "--yes"],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=900)
    if r.returncode == 0 and model_is_loaded(cfg):
        print(f"[model] loaded {cfg['model']}")
        return
    raise SystemExit(
        f"[model] could not load {cfg['model']}: "
        f"{(r.stderr or r.stdout or 'unknown error').strip()[:300]}")


#: What the server says when the MODEL is the problem rather than the request.
#: A 400 is otherwise fatal and must stay fatal -- a malformed request will
#: never succeed on retry -- so this set is what separates "retry after
#: reloading" from "stop". The first entry is the one that cost a run: the
#: pre-existing recovery path tested for "unload", and the server says
#: "Failed to LOAD model".
MODEL_GONE_MARKERS = (
    "failed to load model",
    "engine protocol startup was aborted",
    "model unloaded",
    "no models loaded",
    "model not found",
    # The bare word "unload" over-matched: any 400 whose prose happened to
    # contain it (including a genuinely malformed request) was diverted into
    # the reload path instead of failing fast. "model unloaded" is the
    # phrase the servers actually emit; "was unloaded" covers the server
    # wording "the model was unloaded on the server" (test_model_reload).
    "was unloaded",
    # Engine killed mid-stream. Quoted as JSON rather than matching the
    # bare word, which is common enough in prose to over-match.
    '"error":"terminated"',
    '"error": "terminated"',
)


def model_is_gone(detail: str) -> bool:
    d = (detail or "").lower()
    return any(m in d for m in MODEL_GONE_MARKERS)


#: device -> the model key this run loaded there (harness/pool.py `load`)
_RESIDENT: dict = {}
_RESIDENT_LOCK = threading.Lock()


def ensure_resident(backend, pool, run=subprocess.run) -> None:
    """Load a pooled backend's model before its phase, with its own context.

    Backends on one `device` share a GPU, and the scheduler gives that device
    one backend at a time; this makes the switch. The pool's other models on
    the device are unloaded first so the two never sit in VRAM together (on
    Windows the overflow spills into system RAM and runs many times slower).
    A model already loaded under another configuration is reloaded, since a
    second `lms load` of it would add a copy rather than replace it.
    """
    load = backend.load
    if not load:
        return
    model = load["model"]
    with _RESIDENT_LOCK:
        if _RESIDENT.get(backend.device) == model and model_is_loaded(backend.cfg) is True:
            return
        exe = _lms_cli()
        if not exe:
            raise RuntimeError(f"backend {backend.name} has `load`, which needs the "
                               f"LM Studio `lms` CLI, and it was not found")
        kw = dict(capture_output=True, text=True, encoding="utf-8", errors="replace")
        for other in pool:
            if (other is not backend and other.device == backend.device and other.load
                    and other.load["model"] != model and model_is_loaded(other.cfg) is True):
                print(f"[model] unloading {other.load['model']} ({other.name})")
                run([exe, "unload", other.load["model"]], timeout=300, **kw)
        if model_is_loaded(backend.cfg) is True:
            run([exe, "unload", model], timeout=300, **kw)
        args = [exe, "load", model, "--yes", "--gpu", str(load.get("gpu", "max")),
                "--parallel", str(int(load.get("parallel", backend.slots)))]
        if load.get("context_length"):
            args += ["--context-length", str(int(load["context_length"]))]
        args += [str(a) for a in load.get("extra_args", [])]
        t0 = time.time()
        print(f"[model] loading {model} for {backend.name}"
              + (f" at {int(load['context_length']):,} ctx" if load.get("context_length") else ""))
        r = run(args, timeout=900, **kw)
        if r.returncode != 0 or model_is_loaded(backend.cfg) is not True:
            _RESIDENT.pop(backend.device, None)
            raise RuntimeError(f"could not load {model} for {backend.name}: "
                               + (r.stderr or r.stdout or "not loaded afterwards").strip()[-300:])
        _RESIDENT[backend.device] = model
        print(f"[model] {model} loaded in {time.time() - t0:.0f}s")


def try_reload_model(cfg) -> bool:
    """Load the configured model. True if it is resident afterwards.

    Never unloads anything, and never raises: a failed reload has to leave the
    caller free to go on retrying or to give up on its own terms.
    """
    exe = _lms_cli()
    if not exe:
        return False
    try:
        subprocess.run([exe, "load", cfg["model"], "--yes"],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=900)
    except (OSError, subprocess.SubprocessError):
        return False
    return model_is_loaded(cfg) is True


def chunk_tx_ids(ids, limit=TX_CHUNK_MAX_ENTRIES):
    """[ids] -> near-equal chunks, each at most `limit` long.

    Near-equal rather than greedy: 21 entries at a limit of 10 becomes 7+7+7,
    not 10+10+1. A one-entry pass pays the whole fixed injection and the whole
    conversation setup for almost no work.
    """
    ids = list(ids)
    if not ids:
        return []
    limit = max(1, int(limit or 1))
    if len(ids) <= limit:
        return [ids]
    n = -(-len(ids) // limit)                 # ceil: how many chunks
    # Spread the remainder one per chunk instead of slicing at a fixed
    # size: 21 into 5 becomes 5,4,4,4,4 rather than 5,5,5,5,1, and a
    # one-entry pass pays a whole injection for almost no work.
    base, rem = divmod(len(ids), n)
    out, i = [], 0
    for k in range(n):
        take = base + (1 if k < rem else 0)
        out.append(ids[i:i + take])
        i += take
    return out


def batch_state(notes: Path) -> str:
    """-> 'complete' | 'partial' | 'fresh', for one repo's notes directory.

    "report.md exists" is not the same as "the run finished". The run-metadata
    block is the last thing written, after every phase and after the stats, and
    `append_run_metadata` returns early when there is no report — so its heading
    is present exactly when a run reached the end. A report without it comes
    from a run that died during the wrap-up.
    """
    if not notes.is_dir():
        return "fresh"
    report = notes / "report.md"
    if report.is_file():
        try:
            t = report.read_text(encoding="utf-8", errors="replace")
        except OSError:
            t = ""
        if RUN_META_HEADING in t:
            return "complete"
        # Reports written before the run-metadata block existed have no heading
        # to look for. Fall back to what gate_report itself demands of a
        # finished report — a Critical 10 table and a coverage statement. The
        # first version of this check called a real 48 KB Coldcard report
        # "partial" and would have moved it aside to re-audit 5 GB from scratch.
        if "Critical 10" in t and re.search(r"(?i)coverage", t):
            return "complete"
    return "partial" if any(notes.iterdir()) else "fresh"


def append_run_metadata(notes: Path, cfg: dict, run_id: str, all_stats: dict,
                        totals: dict, prov_record, started: str) -> None:
    """Record which model produced the report, and what it cost, in the report.

    Written by the harness rather than asked of the model: the model cannot
    know its own token usage, and a report that names the wrong model is worse
    than one that names none. Replaces its own previous block on a re-run.
    """
    report = notes / "report.md"
    if not report.exists():
        return
    pooled = bool(cfg.get("backends"))
    rows = "\n".join(
        f"| {n} | {s['requests']} | {_fmt_tok(s['prompt_tokens'])} | "
        f"{_fmt_tok(s['completion_tokens'])} | {s['tool_calls']} | "
        f"{_fmt_time(s['seconds'])} | {'OK' if s['gate_ok'] else 'FAIL'} |"
        + (f" {s.get('backend', '')} ({s.get('model', '')}) |" if pooled else "")
        for n, s in all_stats.items())
    failed = [n for n, s in all_stats.items() if not s["gate_ok"]]
    fell_back = {}
    for s in all_stats.values():
        for kind, ps in (s.get("sampler_fallback") or {}).items():
            fell_back.setdefault(kind, set()).update(ps)
    sampling_line = (
        f"- **Sampling:** {_sampling_str(cfg)}"
        + "".join(f"  ·  **{kind.replace('_', ' ')}:** {', '.join(sorted(ps))}"
                  for kind, ps in sorted(fell_back.items()))
        + "\n")
    prov = prov_record or {}
    target_line = (f"- **Target tree hash (no git history):** "
                   f"`{prov.get('commit', 'UNVERIFIED')}`"
                   if "no-git-history" in prov.get("exemptions", []) else
                   f"- **Target commit:** `{prov.get('commit', 'UNVERIFIED')}`")
    block = (
        f"\n{RUN_META_HEADING}\n\n"
        f"- **Model:** `{cfg['model']}` via `{cfg['base_url']}`\n"
        + sampling_line +
        f"- **Shell:** {cfg.get('_shell_mode', 'not recorded')}\n"
        + (f"- **Comment-blind:** every phase audited a copy with all comments, "
           f"docstrings and non-code text removed ({cfg['_comment_blind']}); line "
           f"numbers match the commit below\n" if cfg.get("_comment_blind") else "")
        + f"- **Run id:** `{run_id}`  ·  started {started}\n"
        + target_line
        + f"{' (' + prov.get('commit_date', '') + ')' if prov.get('commit_date') else ''}"
        f"{'  ·  **dirty worktree**' if prov.get('dirty') else ''}\n"
        f"- **Token usage:** {_fmt_tok(totals['prompt_tokens'])} in / "
        f"{_fmt_tok(totals['completion_tokens'])} out over "
        f"{totals['requests']} requests and {totals['tool_calls']} tool calls\n"
        f"- **Wall time:** {_fmt_time(totals.get('wall_seconds', totals['seconds']))}"
        + (f" ({_fmt_time(totals['seconds'])} of phase time across the pool)"
           if pooled else "") + "\n"
        f"- **Gates:** {len(all_stats) - len(failed)}/{len(all_stats)} passed"
        + (f" — FAILED: {', '.join(failed)}. Artifacts from a failed gate did not "
           f"meet the validator's structural checks; treat their contents as "
           f"unverified.\n" if failed else "\n")
        + "\nPrompt tokens are dominated by the skill files re-injected into every "
          "phase, so they measure harness design, not target size.\n\n"
        f"| phase | req | tok-in | tok-out | tools | time | gate |"
        + (" backend |\n|---|---:|---:|---:|---:|---:|---|---|\n" if pooled
           else "\n|---|---:|---:|---:|---:|---:|---|\n")
        + f"{rows}\n"
        f"| **TOTAL** | **{totals['requests']}** | "
        f"**{_fmt_tok(totals['prompt_tokens'])}** | "
        f"**{_fmt_tok(totals['completion_tokens'])}** | "
        f"**{totals['tool_calls']}** | **{_fmt_time(totals['seconds'])}** | |"
        + (" |\n" if pooled else "\n"))
    text = report.read_text(encoding="utf-8", errors="replace")
    cut = text.find(RUN_META_HEADING)
    if cut != -1:
        text = text[:cut].rstrip() + "\n"
    _atomic_write_text(report, text.rstrip() + "\n" + block)
    print(f"[report] appended run metadata (model, token usage) to {report.name}")


PART_SUFFIX = ".part"


def _read_art(notes: Path, art: str) -> str:
    """Current text of a phase artifact, for sizing the repair message."""
    try:
        return (notes / art).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def blocking_signature(gate_text: str) -> str:
    """What an attempt has to change to count as progress.

    The no-progress breaker compared whole gate texts, and a gate text opens
    with "N error(s), M warning(s)" and carries advisory lines. On Jade's report
    gate the blocking error never moved while the warning count drifted 55 -> 56
    -> 55, so three consecutive attempts read as progress and re-sent the same
    9.5M-token conversation to repair an error the model could not fix.

    Reduce to the blocking lines: drop the counts header, the advisory preamble,
    and every line marked (warn).
    """
    out = []
    for line in (gate_text or "").splitlines():
        t = line.strip()
        if not t or "(warn)" in t:
            continue
        if re.search(r"\d+ error\(s\), \d+ warning\(s\)", t):
            continue
        if t.startswith("Only the ") and "block this gate" in t:
            continue
        out.append(t)
    return "\n".join(out)


def _gate_file(phase_name: str) -> str | None:
    """The note a phase's gate reads, where there is exactly one."""
    if phase_name == "phase0_recon":
        return "stack-profile.md"
    if phase_name == "phase1_sweeps":
        return "sweeps.md"
    if phase_name.startswith("phase2b_"):
        return "entropy.md"
    if phase_name.startswith("phase2c_"):
        return "tx-semantics.md"
    if phase_name == "phase3_deepdives":
        return "findings.md"
    if phase_name.startswith("phase4_umbrella_"):
        return f"umbrella-{phase_name.rsplit('_', 1)[-1]}.md"
    if phase_name == "phase5_report":
        return "report.md"
    if phase_name in freeform.BY_PHASE:
        return freeform.BY_PHASE[phase_name].report
    return None


def _phase_artifact(phase_name: str) -> str:
    """The gate artifact a phase writes into and must repair in place."""
    if phase_name.startswith("phase2c_"):
        return "tx-semantics.md"
    if phase_name == "phase5_report":
        return "report.md"
    if phase_name in freeform.BY_PHASE:
        return freeform.BY_PHASE[phase_name].report
    return "entropy.md"


def promote_note_parts(notes: Path, phase_name: str = "", final: bool = False) -> None:
    """Swap any completed '<note>.part' staging file over the real note.

    A note that has grown past the model's per-response output cap cannot be
    replaced in one write_note call, so a full rewrite is staged in '<note>.part'
    across several calls. Promotion is conditional: the staged version must still
    contain every distinct '## ' heading the note it replaces has. That stops a
    half-finished rewrite — the failure that lost 14 sections of a finished
    entropy.md — while still allowing the repairs that legitimately change the
    heading COUNT, such as merging a section the model accidentally emitted twice
    (a count-based rule rejected exactly that fix three times in one phase).

    An incomplete '.part' is LEFT IN PLACE between repair attempts. A chunked
    rewrite naturally spans several assistant turns, so a gate boundary often
    lands mid-rewrite; quarantining there deleted work the model had just staged,
    and its next attempt opened with read_note returning 'no such note' for a file
    it had written seconds earlier. Only the end of the phase (final=True) sweeps
    a leftover aside, and even then it is moved, not dropped.
    """
    if not notes.is_dir():
        return
    for part in sorted(notes.glob("*" + PART_SUFFIX)):
        live = part.with_suffix("")          # entropy.md.part -> entropy.md
        try:
            staged = part.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        cur = live.read_text(encoding="utf-8", errors="replace") if live.exists() else ""
        from entropy_validator.mdfence import mask_fences
        # Fenced `## ` lines are quoted code, not sections the rewrite lost.
        heads = lambda t: {h.strip() for h in
                           re.findall(r"(?m)^##\s+(\S.*)$", mask_fences(t))}
        new_heads, old_heads = heads(staged), heads(cur)
        lost = sorted(old_heads - new_heads)
        n_new, n_old = len(new_heads), len(old_heads)
        tag = f"  [{phase_name}] " if phase_name else "  "
        if not lost and staged.strip():
            if cur:
                try:
                    d = notes / "harness-log" / "note-backups"
                    d.mkdir(parents=True, exist_ok=True)
                    (d / (live.name + ".prev")).write_text(cur, encoding="utf-8")
                except OSError:
                    pass
            _atomic_write_text(live, staged)
            print(f"{tag}promoted {part.name} -> {live.name} "
                  f"({n_old} -> {n_new} sections, {len(staged)} chars)")
            part.unlink(missing_ok=True)
        elif not final:
            # Mid-phase: the rewrite is still being assembled. Keep the good
            # artifact AND the partial staging, so the next attempt can carry on
            # appending instead of starting the document over.
            print(f"{tag}{part.name} incomplete ({n_new} of {n_old} sections; "
                  f"missing {lost[:4]}) — {live.name} untouched, staging kept")
        else:
            # End of phase: park the fragment where it can be inspected rather
            # than deleting the model's work.
            dest = notes / "harness-log" / (part.name + ".incomplete")
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
                part.replace(dest)
            except OSError:
                pass
            print(f"{tag}DISCARDED {part.name}: {n_new} sections vs {n_old} in "
                  f"{live.name}; missing {lost[:4]} — staged rewrite never "
                  f"completed, original kept")


# -------------------------------------------------------- tool-call parsing

ELIDE_STUB = ("[earlier tool output elided by the harness to stay within the "
              "context budget; re-run the tool if you need it]")

NOTE_ARG_KEYS = ("content", "old_string", "new_string")

#: trim_messages' last resort elides outputs and note arguments down to this
#: size; ELIDE_STUB itself is ~110 chars.
SMALL_ELIDE_CHARS = 300

#: The stand-in _elide_note_args leaves for an old call's text. A model that
#: sees its own earlier call that way copies it: seedsigner-stock's report
#: phase (2026-11-05) sent write_note(append=true, content="[1,669 chars,
#: elided by the harness: ...]") three times, wrote the stub into report.md,
#: and concluded "write_note append elides large content".
ELIDED_ARG_RE = re.compile(r"\[[\d,]+ chars, elided by the harness")


def _echoed_stub_refusal(filename) -> str:
    return (f"REFUSED: the text you sent contains '[N chars, elided by the harness: ...]'. "
            f"That is not content: it is what the harness shows in place of the text of one "
            f"of your EARLIER calls, to save context -- that call already wrote its full "
            f"text to the file. Nothing was written now; audit-notes/{filename} is unchanged. "
            f"Send the actual text you mean to write, in full. read_note {filename} "
            f"(with start_line/end_line) shows what the file holds now.")


def _elide_note_args(messages, i, min_raw=2000) -> bool:
    """Stub out the large text arguments of the note-writing calls in
    messages[i], in place. True if anything changed."""
    m = messages[i]
    if m.get("role") != "assistant" or not m.get("tool_calls"):
        return False
    calls, changed = [], False
    for tc in m["tool_calls"]:
        fn = tc.get("function") or {}
        raw = fn.get("arguments") or ""
        if fn.get("name") in ("write_note", "edit_note") and len(raw) > min_raw:
            try:
                args = json.loads(raw)
            except json.JSONDecodeError:
                args = None
            if isinstance(args, dict):
                hit = False
                for k in NOTE_ARG_KEYS:
                    if isinstance(args.get(k), str) and len(args[k]) > 200:
                        args[k] = (f"[{len(args[k]):,} chars, elided by the harness: this "
                                   f"call already ran -- read_note "
                                   f"{args.get('filename', 'the note')} for the file as it is now]")
                        hit = True
                if hit:
                    tc = dict(tc, function=dict(fn, arguments=json.dumps(args)))
                    changed = True
        calls.append(tc)
    if changed:
        messages[i] = dict(m, tool_calls=calls)
    return changed


def est_prompt_chars(messages):
    total = 0
    for m in messages:
        c = m.get("content")
        if isinstance(c, str):
            total += len(c)
        if m.get("tool_calls"):
            total += len(json.dumps(m["tool_calls"]))
    return total

def prompt_budget_tokens(cfg, calibrated: bool = False) -> int:
    """Largest estimated prompt the guard lets through, in tokens.

    context_tokens is the model's real limit, and the prompt and the reply
    share it, so the reply's reservation comes off the top before the safety
    margin -- the margin absorbs the chars/4 estimate running low on dense
    code. Without the reservation a 262k model with a 65k reply cap admitted a
    222k prompt: 288k if the reply ran long. max_tokens 0 (server default)
    reserves nothing.

    With `min_reply_tokens` set, only that floor is reserved: the reply cap
    shrinks per request as the prompt grows (ChatClient.reply_cap), instead of
    65k of a 262k window sitting idle on every request. And once the server
    has reported real prompt token counts (`calibrated`), the margin only has
    to cover drift, not a guessed chars-per-token ratio. Together they took
    the qwen prompt budget from 167k to ~233k tokens.
    """
    ctx = int(cfg["context_tokens"])
    reply = int(cfg.get("min_reply_tokens") or cfg.get("max_tokens") or 0)
    if reply >= ctx:
        raise ValueError(
            f"max_tokens ({reply}) leaves no room for a prompt in "
            f"context_tokens ({ctx}); lower max_tokens")
    margin = float(cfg["context_safety_margin"])
    if calibrated:
        margin = max(margin, float(cfg.get("calibrated_safety_margin", 0.95)))
    return int((ctx - reply) * margin)


def repair_context(messages, client, fresh, phase_name):
    """The conversation a gate repair continues in: this one, or -- for a
    phase with a fresh repair brief, once this one is past half the prompt
    budget -- a new one from `fresh()`, so the repair has room to work."""
    if fresh is None:
        return messages
    room = prompt_budget_tokens(client.cfg, client.calibrated())
    used = client.est_tokens(messages)
    if used <= 0.5 * room:
        return messages
    print(f"  [{phase_name}] context at ~{used // 1000}k of a ~{room // 1000}k budget "
          f"-- repairing in a fresh conversation")
    return fresh()


def trim_messages(messages, budget_chars, target_chars=None):
    """Elide the oldest large tool outputs once the estimated prompt exceeds the
    context budget, down to target_chars (default: the budget itself). Never
    touches the system prompt, the phase brief, or the last 4 messages.
    Returns the number of outputs elided.

    Why a target below the budget: eliding the oldest output edits the prompt
    near its start, which invalidates the server's prefix cache for everything
    after it. Trimming only just enough to fit meant the next tool result went
    over again, so once a phase reached the cap nearly every request re-read the
    whole context from scratch -- 151 times in one flash run. One deeper cut
    costs one miss and buys many requests of headroom.
    """
    if est_prompt_chars(messages) <= budget_chars:
        return 0
    goal = budget_chars if target_chars is None else min(target_chars, budget_chars)
    # The system prompt and brief are never trimmed, so a target is only
    # reachable above them: seedsigner-stock's report brief alone was 403k
    # chars against a 391k target, and every cut would empty the whole
    # history. A cut keeps at least half the target's share of the room the
    # conversation has; with a small brief the plain target is already above
    # that, and the headroom (the cache's friend) is as before.
    head = est_prompt_chars(messages[:2])
    if target_chars is not None and budget_chars > head:
        share = goal / budget_chars
        goal = max(goal, head + int((budget_chars - head) * share / 2))
    elided = 0
    # The model's own write_note/edit_note arguments go first: they are on
    # disk, and read_note gives them back exactly, where an elided tool
    # output has to be re-run. Left alone they were the bulk of the report
    # phase -- 160 KB of report.md in the history -- so no amount of
    # eliding tool outputs fitted it, and the request overflowed the window.
    for i in range(2, max(2, len(messages) - 4)):
        if _elide_note_args(messages, i):
            elided += 1
            if est_prompt_chars(messages) <= goal:
                return elided
    for i in range(2, max(2, len(messages) - 4)):
        m = messages[i]
        if isinstance(m.get("content"), str) and len(m["content"]) > 2000 and (
                m.get("role") == "tool" or "```tool_output" in m["content"]):
            messages[i] = dict(m, content=ELIDE_STUB)
            elided += 1
        if est_prompt_chars(messages) <= goal:
            return elided
    if est_prompt_chars(messages) <= budget_chars:
        return elided
    # Still over: everything big is gone and the small things are what's
    # left. seedsigner-stock's report phase made ~300 calls, mostly read_note
    # of a few report lines (under 2000 chars each); nothing was eligible, so
    # its prompt crept 165k -> 196k tokens over 150 requests past a 163k
    # budget, and the 196,608 window ended the phase. One deeper cut to the
    # goal, oldest first.
    for i in range(2, max(2, len(messages) - 4)):
        if _elide_note_args(messages, i, min_raw=SMALL_ELIDE_CHARS):
            elided += 1
        m = messages[i]
        c = m.get("content")
        if isinstance(c, str) and len(c) > SMALL_ELIDE_CHARS and (
                m.get("role") == "tool" or "```tool_output" in c):
            messages[i] = dict(m, content=ELIDE_STUB)
            elided += 1
        if est_prompt_chars(messages) <= goal:
            break
    return elided


def usage_extras(usage) -> tuple[int, int]:
    """(cached prompt tokens, reasoning tokens) from one response's usage.

    Servers name the cache count differently -- DeepSeek's
    prompt_cache_hit_tokens, OpenAI-shaped prompt_tokens_details.cached_tokens,
    Anthropic-shaped cache_read_input_tokens -- and a backend that reports
    none gives 0, which the stats show as absent rather than as 0%.
    """
    u = usage or {}
    ptd = u.get("prompt_tokens_details") or {}
    ctd = u.get("completion_tokens_details") or {}
    cached = u.get("prompt_cache_hit_tokens")
    if cached is None:
        cached = ptd.get("cached_tokens")
    if cached is None:
        cached = u.get("cache_read_input_tokens")
    return int(cached or 0), int(ctd.get("reasoning_tokens") or 0)

def cap_tool_result(result: str, budget_chars: int) -> str:
    """Backstop for any one tool result. trim_messages leaves the newest
    messages alone, so a result bigger than the context is sent as-is and the
    server rejects the request — the whole phase dies on HTTP 400. Each tool
    has its own cap; this is the one that holds when a tool's does not."""
    limit = max(4000, budget_chars // 3)
    if len(result) <= limit:
        return result
    return (result[:limit] + f"\n[... harness: result truncated at {limit} of "
            f"{len(result)} chars to stay within the context; ask for a "
            f"narrower range ...]")

TEXT_CALL_RE = re.compile(r"```tool\s*\n(.*?)```", re.S)
#: Qwen's own tool-call format, when a server stops translating it into
#: native tool_calls and passes it through as text. flash-next did that
#: from the middle of U-E on, and the last four phases ran no tool at all.
XML_CALL_RE = re.compile(r"<tool_call>\s*<function=([\w.-]+)>(.*?)</function>\s*</tool_call>",
                         re.S)
XML_PARAM_RE = re.compile(r"<parameter=([\w.-]+)>\n?(.*?)\n?</parameter>", re.S)

NOTE_TOOLS = ("write_note", "edit_note", "read_note")
NOTES_LABEL = "audit-notes"
#: A command naming the notes dir -- but not an exclusion glob like
#: `rg -g '!audit-notes*'`, which keeps them out of a search.
NOTES_LABEL_RE = re.compile(r"(?<!!)audit-notes")


def _finalizing_dispatch(toolbox, name, args, finalize_until):
    """dispatch, except that past the budget only the note tools run."""
    if finalize_until is not None and name not in NOTE_TOOLS:
        toolbox.calls += 1
        return ("REFUSED: the tool budget is spent; only write_note, edit_note "
                "and read_note work now. Write the artifact from what you have.")
    return toolbox.dispatch(name, args)


def _xml_arg(v: str):
    if v in ("true", "false"):
        return v == "true"
    if re.fullmatch(r"-?\d+", v):
        return int(v)
    return v


def parse_text_calls(content: str):
    calls = []
    for m in TEXT_CALL_RE.finditer(content or ""):
        try:
            obj = json.loads(m.group(1).strip())
            calls.append((obj.get("name", ""), obj.get("arguments", {}) or {}))
        except json.JSONDecodeError:
            calls.append(("__parse_error__", {"raw": m.group(1)[:300]}))
    if not calls:
        for m in XML_CALL_RE.finditer(content or ""):
            args = {k: _xml_arg(v) for k, v in XML_PARAM_RE.findall(m.group(2))}
            calls.append((m.group(1), args))
    return calls

def run_conversation(client: ChatClient, toolbox: ToolBox, messages, phase_name, log,
                     max_calls=None, explorer=False):
    """Tool loop for one phase session. Returns (final assistant text, stats dict).

    explorer: a free-form sub-agent, whose final message is its report and
    which has no notes -- so the nudges below ask for that message rather
    than for a write_note it cannot make."""
    max_calls = int(max_calls or client.cfg["max_tool_calls_per_phase"])
    def _budgets():
        # in chars at the measured tokens-per-char, so the guard tracks the
        # server's count rather than chars/4
        cal = getattr(client, "calibrated", None)
        tpc = getattr(client, "tokens_per_char", None)
        b = int(prompt_budget_tokens(client.cfg, bool(cal and cal()))
                / (tpc() if tpc else 0.25))
        return b, int(b * float(client.cfg.get("context_trim_target", 0.6)))
    budget_chars, trim_chars = _budgets()
    stats = {"requests": 0, "prompt_tokens": 0, "completion_tokens": 0,
             "cached_tokens": 0, "reasoning_tokens": 0,
             "max_prompt_chars": 0, "context_trims": 0}
    tool_calls_start = toolbox.calls
    empty_turns = 0
    cut_turns = 0
    overflows = 0
    finalize_until = None          # set once the budget is spent: see below
    while True:
        # Between turns, so a pause never cuts a request in flight — a
        # truncated tool call becomes a truncated note.
        pause.checkpoint(phase_name)
        budget_chars, trim_chars = _budgets()
        n_elided = trim_messages(messages, budget_chars, trim_chars)
        if n_elided:
            stats["context_trims"] += n_elided
            print(f"  [{phase_name}] context guard: elided {n_elided} old tool output(s)")
        try:
            msg, meta = client.complete(messages, use_tools=True)
        except ContextOverflow:
            # The estimate ran low (the reply floor can also push a nearly
            # full prompt past the window). Cut a quarter and ask again;
            # three in a row on the same turn is fatal.
            overflows += 1
            if overflows > 2:
                raise
            n = trim_messages(messages, int(est_prompt_chars(messages) * 0.75))
            stats["context_trims"] += n
            print(f"  [{phase_name}] server says the prompt is over its context -- "
                  f"elided {n} more old output(s) and retrying ({overflows}/2)")
            continue
        overflows = 0              # the retry limit is per request, not per phase
        mode = meta["mode"]
        stats["requests"] += 1
        stats["prompt_tokens"] += meta["usage"].get("prompt_tokens", 0)
        stats["completion_tokens"] += meta["usage"].get("completion_tokens", 0)
        _c, _r = usage_extras(meta["usage"])
        stats["cached_tokens"] += _c
        stats["reasoning_tokens"] += _r
        stats["max_prompt_chars"] = max(stats["max_prompt_chars"], meta["prompt_chars"])
        content = msg.get("content") or ""
        log.write(json.dumps({"role": "assistant", "mode": mode, "content": content,
                              "tool_calls": msg.get("tool_calls")}) + "\n")
        messages.append(msg)
        if content.strip():
            print(f"  [{phase_name}] {content.strip().splitlines()[-1][:160]}")

        calls = []
        if mode == "native" and msg.get("tool_calls"):
            for tc in msg["tool_calls"]:
                try:
                    args = json.loads(tc["function"].get("arguments") or "{}")
                except json.JSONDecodeError:
                    args = {}
                calls.append((tc.get("id", ""), tc["function"].get("name", ""), args))
            for call_id, name, args in calls:
                short = args.get("path") or args.get("pattern") or args.get("command") \
                    or args.get("filename") or ""
                client.last_note = f"last: {name} {short}"[:100]
                print(f"  [{phase_name}] tool: {name}({json.dumps(args)[:120]})")
                result = cap_tool_result(_finalizing_dispatch(toolbox, name, args,
                                                              finalize_until), budget_chars)
                if result:
                    print(f"  [{phase_name}]   -> {result.splitlines()[0][:110]}")
                log.write(json.dumps({"role": "tool", "name": name,
                                      "args": args, "result": result[:2000]}) + "\n")
                messages.append({"role": "tool", "tool_call_id": call_id,
                                 "name": name, "content": result})
        else:
            for name, args in parse_text_calls(content):
                short = args.get("path") or args.get("pattern") or args.get("command") \
                    or args.get("filename") or ""
                client.last_note = f"last: {name} {short}"[:100]
                print(f"  [{phase_name}] tool: {name}({json.dumps(args)[:120]})")
                result = cap_tool_result(_finalizing_dispatch(toolbox, name, args,
                                                              finalize_until), budget_chars)
                if result:
                    print(f"  [{phase_name}]   -> {result.splitlines()[0][:110]}")
                log.write(json.dumps({"role": "tool", "name": name,
                                      "args": args, "result": result[:2000]}) + "\n")
                messages.append({"role": "user",
                                 "content": f"```tool_output\n{result}\n```"})
                calls.append(("text", name, args))

        # guard: write_note truncated by max_tokens (the #1 cause of infinite
        # tool-call loops on large entropy.md files — the JSON args exceed the
        # output cap, _sanitize_tool_call_args replaces them with {}, and the
        # model retries the same oversized call forever)
        truncated_write = any(
            (c[1] == "write_note" and not c[2]) or
            (c[1] == "__parse_error__" and "write_note" in str(c[2].get("raw", "")))
            for c in calls)
        if truncated_write:
            stats["truncated_writes"] = stats.get("truncated_writes", 0) + 1
            # Three chances, not two: the guidance is now actionable (stage into
            # <file>.part and chunk), so give the model room to act on it before
            # the loop-breaker fires and ends the phase without tools.
            if stats["truncated_writes"] <= 3:
                print(f"  [{phase_name}] write_note truncated by max_tokens — "
                      f"injecting chunked-write guidance")
                messages.append({"role": "user", "content":
                    "Your last write_note call was TRUNCATED by the max_tokens "
                    "limit and arrived with empty arguments — the document is "
                    "too large to write in one call. The file on disk is "
                    "UNCHANGED and still complete; do not try to replace it "
                    "directly.\n"
                    "Stage the rewrite instead: write the corrected document to "
                    "<filename>.part — append=false for the first ~150 lines, "
                    "then append=true for every chunk after it, until the WHOLE "
                    "document is in <filename>.part. The harness promotes "
                    "<filename>.part over <filename> automatically once it is "
                    "complete, and discards it if you stop partway, so a "
                    "half-finished rewrite can never damage your work.\n"
                    "NEVER write the whole file in one call again."})
            else:
                print(f"  [{phase_name}] write_note truncated {stats['truncated_writes']}x "
                      f"— forcing a no-tools finalize to break the loop")
                messages.append({"role": "user", "content":
                    "Tool calls keep hitting max_tokens. Finalize the phase "
                    "artifacts NOW in small chunks with write_note append=true, "
                    "then reply PHASE DONE."})
                msg2, meta2 = client.complete(messages, use_tools=False)
                stats["requests"] += 1
                stats["prompt_tokens"] += meta2["usage"].get("prompt_tokens", 0)
                stats["completion_tokens"] += meta2["usage"].get("completion_tokens", 0)
                _c, _r = usage_extras(meta2["usage"])
                stats["cached_tokens"] += _c
                stats["reasoning_tokens"] += _r
                stats["max_prompt_chars"] = max(stats["max_prompt_chars"],
                                                meta2["prompt_chars"])
                messages.append(msg2)
                stats["tool_calls"] = toolbox.calls - tool_calls_start
                return msg2.get("content") or "", stats

        if not calls and meta.get("finish_reason") == "length" and cut_turns < 2:
            # The reply ran into max_tokens before it made a tool call, so
            # everything it worked out is gone. On shieldsigner the report's
            # repair turn did this twice -- 65,536 tokens of reasoning each,
            # planning all 17 fixes before making the first -- and the
            # empty-reply nudge below then asked for a write_note, which for
            # a repair is the rewrite it must not do. Ask for one step.
            cut_turns += 1
            print(f"  [{phase_name}] reply cut off at max_tokens before any tool "
                  f"call -- asking for one step at a time ({cut_turns}/2)")
            messages.append({"role": "user", "content":
                f"Your reply reached the output limit "
                f"({client.cfg.get('max_tokens') or 'server default'} tokens) before "
                f"you called a tool, so none of that work was kept. Do not plan the "
                f"rest of the task in one turn. Make the single next tool call now "
                f"-- when you are fixing a gate failure, the edit_note for the first "
                f"item listed -- and take the rest one call at a time. If that call "
                f"writes a long section, write it in parts (write_note append=true), "
                f"a few entries per call, instead of drafting all of it first."})
            continue
        if not calls:
            # No tool calls AND nothing said is a stall, not a finish. On one
            # run phase4_umbrella_U-C made 35 reads, announced "let me check a
            # few more areas before writing the report", then returned two empty
            # messages — and the loop took that as completion. The gate then
            # failed on a file that was never written, the corrective re-prompt
            # drew the same silence, and the phase burned 962k tokens producing
            # nothing. Nudge once; a second silence is accepted so a persistently
            # mute model cannot loop here.
            # Silence is not the only shape this takes. phase3_deepdives on
            # trezor-firmware made 72 reads, no write_note at all, and signed
            # off with "Let me trace through the remaining leads
            # systematically." — announcing work it then never did. Non-empty,
            # so the silence check above did not see it; findings.md was never
            # written and the gate failed on a missing file. Every phase prompt
            # ends "Finish: PHASE DONE", so the sentinel is the model's own
            # declaration that it is finished. Without it, a turn that calls no
            # tool has stopped mid-task rather than completed.
            said_done = "PHASE DONE" in (content or "").upper()
            if not said_done and empty_turns < 1:
                empty_turns += 1
                blank = not (content or "").strip()
                print(f"  [{phase_name}] "
                      + ("empty response" if blank else "no PHASE DONE")
                      + " with no tool call — re-prompting once")
                messages.append({"role": "user", "content":
                    ("You returned an empty response and called no tool."
                     if blank else
                     "You ended your turn without calling a tool and without "
                     "replying PHASE DONE, so the phase is unfinished — if you "
                     "announced further work, do it now rather than describing "
                     "it.")
                    + (" You are finished when your final message is your "
                       "report to the lead auditor: write it now, ending PHASE DONE."
                       if explorer else
                       " The phase is not finished until its artifact exists: "
                       "write it now with write_note, then reply PHASE DONE.")})
                continue
            stats["tool_calls"] = toolbox.calls - tool_calls_start
            return content, stats
        # The budget is spent. This used to ask for the artifact "with
        # write_note" in a request with the tools switched off, so the model
        # could not call it; and because the count is per phase, every repair
        # attempt came straight back here. flash-next's deep dives on
        # pico-signer traced every lead for 9h, hit 300 calls, and never
        # wrote findings.md. Now: a bounded allowance in which only the note
        # tools work, and only after it the no-tools close.
        if explorer and toolbox.calls >= max_calls:
            messages.append({"role": "user", "content":
                "Your tool budget for this task is spent. Write your report to the "
                "lead auditor now from what you have established -- mark anything "
                "you did not finish verifying UNVERIFIED -- and end it PHASE DONE."})
            msg2, meta2 = client.complete(messages, use_tools=False)
            stats["requests"] += 1
            stats["prompt_tokens"] += meta2["usage"].get("prompt_tokens", 0)
            stats["completion_tokens"] += meta2["usage"].get("completion_tokens", 0)
            messages.append(msg2)
            stats["tool_calls"] = toolbox.calls - tool_calls_start
            return msg2.get("content") or "", stats
        if toolbox.calls >= max_calls and finalize_until is None:
            finalize_until = toolbox.calls + int(client.cfg.get("finalize_tool_calls", 16))
            print(f"  [{phase_name}] tool budget spent -- note tools only for "
                  f"{finalize_until - toolbox.calls} more call(s)")
            messages.append({"role": "user", "content":
                "Tool-call budget for this phase is exhausted. You have a few calls "
                "left, and only write_note, edit_note and read_note work now. Write "
                "the phase artifact from what you have already established -- mark "
                "anything you did not finish verifying UNVERIFIED -- then reply "
                "PHASE DONE."})
            continue
        if finalize_until is not None and toolbox.calls >= finalize_until:
            messages.append({"role": "user", "content":
                "Tool-call budget for this phase exhausted. Reply PHASE DONE."})
            msg2, meta2 = client.complete(messages, use_tools=False)
            stats["requests"] += 1
            stats["prompt_tokens"] += meta2["usage"].get("prompt_tokens", 0)
            stats["completion_tokens"] += meta2["usage"].get("completion_tokens", 0)
            _c, _r = usage_extras(meta2["usage"])
            stats["cached_tokens"] += _c
            stats["reasoning_tokens"] += _r
            stats["max_prompt_chars"] = max(stats["max_prompt_chars"], meta2["prompt_chars"])
            messages.append(msg2)
            stats["tool_calls"] = toolbox.calls - tool_calls_start
            return msg2.get("content") or "", stats

# -------------------------------------------------------------- phase glue

def _skill_file_index(skill_root) -> list[str]:
    """Relative paths of the skill's own reference material.

    Cheap and bounded: two known directories plus the top-level docs, never a
    walk. The point is that the model can name a file it wants instead of
    searching the filesystem for it.
    """
    out = []
    for rel in ("SKILL.md", "runbook/RUNBOOK.md"):
        if (skill_root / rel).is_file():
            out.append(rel)
    ref = skill_root / "reference"
    if ref.is_dir():
        out += sorted(f"reference/{f.name}" for f in ref.glob("*.md"))
    return out


def read_skill_file(skill_root: Path, rel: str) -> str:
    p = (skill_root / rel)
    # errors="replace" like every other read: one corrupted byte in a skill
    # file must not raise inside a phase-build lambda and kill the run.
    return p.read_text(encoding="utf-8", errors="replace") if p.exists() else f"(missing: {rel})"

def read_note_file(notes: Path, name: str, cap: int) -> str:
    p = notes / name
    if not p.exists():
        return f"(audit-notes/{name} does not exist yet)"
    t = p.read_text(encoding="utf-8", errors="replace")
    return t[:cap] + ("\n[... truncated; read the rest with read_note ...]" if len(t) > cap else "")

def inject_block(label: str, content: str) -> str:
    return f'\n===== INJECTED SKILL FILE: {label} =====\n{content}\n===== END {label} =====\n'

def extract_sections(text: str, ids: list[str]) -> str:
    """Pull `### <id> ...` sections out of a markdown reference file.

    ids carry their own namespace ("P-01", "SW-06", "ex-c-01"); there is no
    separate prefix — an earlier signature took one and ignored it."""
    out = []
    for pid in ids:
        m = re.search(rf"(?ms)^### {re.escape(pid)}\b.*?$(.*?)(?=^### |\Z)", text)
        if m:
            out.append(f"### {pid}{m.group(1)}".strip())
    return "\n\n".join(out)

def wild_defects_for(text: str, ids: list[str], target_names: list[str]) -> str:
    """The WILD_DEFECTS.md sections for `ids`, minus every line from the audited
    repo or a fork of it. Those lines are the target's own fixed defects: left
    in, they hand the model the answer key the scorecard grades against."""
    fams = re.search(r"<!-- families: (.*?) -->", text)
    groups = [set(g.split()) for g in fams.group(1).split("|")] if fams else []
    drop = {n.lower() for n in target_names if n}
    for g in groups:
        if drop & {r.lower() for r in g}:
            drop |= {r.lower() for r in g}
    keep = [ln for ln in extract_sections(text, ids).splitlines()
            if not ((m := re.match(r"- \[([^\]]+)\]", ln)) and m.group(1).lower() in drop)]
    return "\n".join(keep)

def target_repo_names(repo: Path, origin: str | None, extra: list[str]) -> list[str]:
    """Names the audited repo may carry in the atlas: its directory (bench
    targets are '<name>@<commit>'), its origin's repo name, and any configured."""
    names = [repo.name, repo.name.split("@")[0], *extra]
    if origin:
        base = re.sub(r"\.git$", "", origin.rstrip("/").replace(":", "/").split("/")[-1])
        org = origin.rstrip("/").replace(":", "/").split("/")[-2] if "/" in origin else ""
        names += [base, f"{org}-{base}"]
    return names

# -------------------------------------------------------------- main runner

def phase_criticals(notes: Path, phase_name: str):
    """Extract titles of Critical-severity findings from the artifact a phase wrote."""
    files = []
    if phase_name.startswith("phase2c_"):
        # leads-only artifact, but surface a Critical if one appears
        files = ["tx-semantics.md"]
    elif phase_name.startswith("phase2b_"):
        # entropy.md is a leads-only artifact, but surface a Critical if one appears
        files = ["entropy.md"]
    elif phase_name == "phase3_deepdives":
        files = ["findings.md"]
    elif phase_name.startswith("phase4_umbrella_"):
        files = [f"umbrella-{phase_name.rsplit('_', 1)[-1]}.md"]
    elif phase_name == "phase5_report":
        files = ["report.md"]
    out = []
    for fn in files:
        p = notes / fn
        if not p.exists():
            continue
        title = None
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            h = re.match(r"^#{2,4}\s+(.+)", line)
            if h:
                title = h.group(1).strip()[:110]
            if re.search(r"\*\*severity:?\*\*\s*:?\s*critical\b", line, re.I) or \
               re.search(r"severity\s*[:|]\s*\*{0,2}\s*critical\b", line, re.I) or \
               re.search(r"\|\s*critical\s*\|", line, re.I):
                t = title or "(untitled finding)"
                if t not in out:
                    out.append(t)
    return out[:12]


def main():
    ap = argparse.ArgumentParser(description="Phased audit runner for the crypto-wallet-security-audit skill")
    ap.add_argument("--config", default=str(Path(__file__).parent / "config.json"))
    ap.add_argument("--repo", help="override target_repo from config")
    ap.add_argument("--batch-dir",
                    help="audit every immediate subfolder as its own repo (sequential, "
                         "one full phase0-5 run each, own audit-notes/ each; no combined "
                         "report). Subfolders without usable git history are pinned by a "
                         "deterministic tree hash instead of a commit (exemption recorded "
                         "in the run record). Skips subfolders that already have a report.md "
                         "unless --batch-force is given.")
    ap.add_argument("--batch-force", action="store_true",
                    help="with --batch-dir: re-run repos that already have a report.md")
    ap.add_argument("--batch-skip", default="",
                    help="with --batch-dir: comma-separated subfolder names to exclude "
                         "(e.g. scratch folders that are not audit targets)")
    ap.add_argument("--module", help="override module (A-E) from config")
    ap.add_argument("--greedy", action="store_true",
                    help="force temperature 0 and drop every other sampler — the "
                         "pre-2026-08 behaviour, for an A/B on the same target")
    ap.add_argument("--libs", help="directory of dependency source: tarballs named as the "
                                   "target's build system pins them (buildroot's dl/ cache "
                                   "is exactly this), or unpacked directories. Archives are "
                                   "verified against the target's own .hash files. Nothing "
                                   "is ever downloaded.")
    ap.add_argument("--br-config", help="a resolved buildroot output/.config from a local "
                                        "build; lets conditional dependency edges be "
                                        "evaluated instead of guessed")
    ap.add_argument("--follow-deps", default="python",
                    choices=("python", "all", "none"),
                    help="how deep to follow the dependency graph (default: python)")
    ap.add_argument("--no-umbrella", action="store_true")
    ap.add_argument("--no-entropy", action="store_true",
                    help="skip the phase2b_ent_* passes (M/O/A/T entropy analysis)")
    ap.add_argument("--no-txsemantics", action="store_true",
                    help="skip the phase2c_tx_* passes (transaction semantics: "
                         "binding & coverage)")
    ff = ap.add_mutually_exclusive_group()
    ff.add_argument("--freeform", action="store_true",
                    help="run phase6_freeform after the report even if the config "
                         "turns it off (it is on by default): an audit the model "
                         "plans itself, with no runbook")
    ff.add_argument("--no-freeform", action="store_true",
                    help="skip phase6_freeform (config: freeform_phase false)")
    bl = ap.add_mutually_exclusive_group()
    bl.add_argument("--blind", action="store_true",
                    help="run phase7_blind even if the config turns it off (it is "
                         "on by default): the free-form pass on a comment-blind "
                         "copy of the target")
    bl.add_argument("--no-blind", action="store_true",
                    help="skip phase7_blind (config: blind_phase false)")
    cl = ap.add_mutually_exclusive_group()
    cl.add_argument("--checklist", action="store_true",
                    help="run phase8_checklist even if the config turns it off (it "
                         "is on by default): the independent pass briefed with an "
                         "area checklist")
    cl.add_argument("--no-checklist", action="store_true",
                    help="skip phase8_checklist (config: checklist_phase false)")
    pf = ap.add_mutually_exclusive_group()
    pf.add_argument("--perfile", action="store_true",
                    help="after the report, run the per-file pass (perfile.py): every "
                         "code file read whole in its own conversation. Off by default: "
                         "hours on a large firmware tree")
    pf.add_argument("--no-perfile", action="store_true",
                    help="skip the per-file pass (config: perfile_phase false)")
    pm = ap.add_mutually_exclusive_group()
    pm.add_argument("--permodule", action="store_true",
                    help="after the report, run the per-module pass (permodule.py): files "
                         "that call each other read whole together, for defects between "
                         "files. Off by default")
    pm.add_argument("--permodule-selective", action="store_true",
                    help="the per-module pass in selective mode: sensitive-action modules "
                         "only, report findings as leads, and guard-invariant checks across "
                         "the tree")
    pm.add_argument("--no-permodule", action="store_true",
                    help="skip the per-module pass (config: permodule_phase false)")
    ap.add_argument("--permodule-exclude", action="append", default=[], metavar="GLOB",
                    help="leave these paths out of the per-module pass (repeatable; e.g. a "
                         "target's website or host tools)")
    ap.add_argument("--comment-blind", action="store_true",
                    help="run EVERY phase on a comment-blind copy of the target "
                         "(comments, docstrings and non-code text removed, lines "
                         "kept); notes go to <notes_dirname>-blind "
                         "(config: comment_blind)")
    ap.add_argument("--start-at", help="start at phase name (e.g. phase1_sweeps)")
    ap.add_argument("--only", help="run only this phase name")
    ap.add_argument("--resume", action="store_true",
                    help="run only the phases this run has not completed yet "
                         "(per audit-notes/harness-run-state.json). With a "
                         "backend pool, phases finish out of order, so this is "
                         "the way back in after a stop; --start-at re-runs "
                         "everything after the named phase")
    ap.add_argument("--run-dir",
                    help="use this notes folder (an earlier run's, to resume or "
                         "re-validate it, or a new path). Default: a new "
                         "<notes_root>/<repo>/<date>-<tag> folder, or the newest "
                         "one with this tag for --resume/--start-at/--only/"
                         "--validate-only")
    ap.add_argument("--notes-root",
                    help="audits root for this run (config: notes_root); "
                         "'in-repo' = the old <repo>/<notes_dirname> layout")
    ap.add_argument("--force-run-id",
                    help="merge stats into this run id even if the fingerprint differs "
                         "(advanced; may mix stats from different configurations)")
    ap.add_argument("--self-test", action="store_true", help="tool-engine self test, no server needed")
    ap.add_argument("--no-model-preflight", action="store_true",
                    help="skip the check that the configured model is "
                         "loaded. The check never unloads anything; it "
                         "loads the configured model if absent, because "
                         "LM Studio JIT auto-load aborts for some models "
                         "where an explicit load of the same model works.")
    ap.add_argument("--no-submodule-init", action="store_true",
                    help="do not fill empty submodules before the run. By "
                         "default a submodule directory that is MISSING or "
                         "EMPTY is fetched shallow and non-recursively, which "
                         "is how seedsigner-os gets read without dragging in "
                         "its ~1GB buildroot; an existing checkout is never "
                         "touched. Paths matching the build-infrastructure "
                         "skip list are left empty and disclosed as a scope "
                         "gap.")
    ap.add_argument("--allow-dirty", action="store_true",
                    help="audit a repo with uncommitted changes; the exemption is "
                         "recorded in the run record and validation records")
    ap.add_argument("--allow-no-remote", action="store_true",
                    help="audit a repo with no 'origin' remote; recorded as an exemption")
    ap.add_argument("--validate-only", action="store_true",
                    help="no model: re-validate the existing audit-notes/entropy.md "
                         "(and report.md) against the pinned tree and exit")
    ap.add_argument("--commits", help="comma-separated refs to audit via git worktrees (delegates to release_runner.py)")
    ap.add_argument("--releases-from", help="first tag to audit onward (delegates to release_runner.py)")
    ap.add_argument("--releases-to", default=None, help="final ref for --releases-from (default HEAD)")
    ap.add_argument("--dry-run", action="store_true",
                    help="with --commits/--releases-from: list resolved refs and exit")
    args = ap.parse_args()

    cfg = dict(DEFAULTS)
    cpath = Path(args.config)
    if cpath.exists():
        cfg.update(json.loads(cpath.read_text(encoding="utf-8")))
    else:
        if args.config != str(Path(__file__).parent / "config.json"):
            raise SystemExit(f"config not found: {args.config}")
        print(f"[config] {cpath} not found; using defaults (copy config.example.json)")
    _key_source = resolve_api_key(cfg, cpath)
    from entropy_validator import textsafety
    textsafety.set_ascii_only(cfg.get("tool_output_ascii", True))
    if _key_source:
        print(f"[config] API key: {_key_source}")
    if args.repo:
        cfg["target_repo"] = args.repo
    if args.notes_root is not None:
        cfg["notes_root"] = args.notes_root
    if args.module:
        cfg["module"] = args.module
    if args.greedy:
        cfg["sampling"] = {"temperature": 0.0}
        cfg["temperature"] = 0.0
    if args.no_umbrella:
        cfg["umbrella"] = False
    if args.no_entropy:
        cfg["entropy_phase"] = False
    if args.no_txsemantics:
        cfg["txsemantics_phase"] = False
    if args.freeform:
        cfg["freeform_phase"] = True
    if args.no_freeform:
        cfg["freeform_phase"] = False
    if args.blind:
        cfg["blind_phase"] = True
    if args.no_blind:
        cfg["blind_phase"] = False
    if args.checklist:
        cfg["checklist_phase"] = True
    if args.no_checklist:
        cfg["checklist_phase"] = False
    if args.perfile:
        cfg["perfile_phase"] = True
    elif args.no_perfile:
        cfg["perfile_phase"] = False
    if args.permodule:
        cfg["permodule_phase"] = True
    elif args.permodule_selective:
        cfg["permodule_phase"] = True
        cfg["permodule_selective"] = True
    if args.permodule_exclude:
        cfg["permodule_exclude"] = list(args.permodule_exclude)
    elif args.no_permodule:
        cfg["permodule_phase"] = False
    if args.comment_blind:
        cfg["comment_blind"] = True
    if cfg.get("comment_blind"):
        # its own notes, so a resume can never mix blind and normal phases
        if not str(cfg["notes_dirname"]).endswith("-blind"):
            cfg["notes_dirname"] = f"{cfg['notes_dirname']}-blind"
        cfg["blind_phase"] = False             # every phase is blind already

    # Batch mode: one full audit per immediate subfolder of --batch-dir, sequentially,
    # each in its own subprocess (isolated ChatClient/ToolBox state; one repo's fatal
    # error can't take down the rest of the batch). Each subrepo gets the normal
    # single-repo pipeline and its own audit-notes/ — no combined report.
    if args.batch_dir:
        batch_root = Path(args.batch_dir).resolve()
        if not batch_root.is_dir():
            raise SystemExit(f"--batch-dir not found: {batch_root}")
        skip_names = {s.strip() for s in args.batch_skip.split(",") if s.strip()}
        # never audit the audits: a notes_root that lands inside the batch dir
        _nr = notesdir.root_of(cfg, batch_root / "_probe")
        all_dirs = [p for p in batch_root.iterdir() if p.is_dir()
                    and not (_nr is not None and p.resolve() == _nr)]
        subrepos = sorted((p for p in all_dirs if p.name not in skip_names),
                          key=lambda p: p.name.lower())
        skipped_named = sorted(p.name for p in all_dirs if p.name in skip_names)
        if not subrepos:
            raise SystemExit(f"no subfolder of {batch_root} left to audit "
                             f"(everything excluded via --batch-skip?)")
        print(f"[batch] {len(subrepos)} target(s) under {batch_root}:")
        for p in subrepos:
            tag = "" if (p / ".git").exists() else "  (no git — tree-hash pin)"
            print(f"  - {p.name}{tag}")
        if skipped_named:
            print(f"[batch] skipping {len(skipped_named)} subfolder(s) per --batch-skip: "
                  f"{', '.join(skipped_named)}")

        fwd = ["--config", str(cpath.resolve())]
        if args.notes_root is not None:
            fwd += ["--notes-root", args.notes_root]
        if args.module:
            fwd += ["--module", args.module]
        # Everything that changes what a run IS has to reach the child, or the
        # batch quietly audits under different settings than the flags asked
        # for. --libs was added without this and would have resolved zero
        # dependencies for every repo in a batch while looking like it worked.
        if args.libs:
            fwd += ["--libs", args.libs]
        if args.br_config:
            fwd += ["--br-config", args.br_config]
        if args.follow_deps:
            fwd += ["--follow-deps", args.follow_deps]
        if args.greedy:
            fwd.append("--greedy")
        if args.allow_dirty:
            fwd.append("--allow-dirty")
        if args.allow_no_remote:
            fwd.append("--allow-no-remote")
        if args.no_umbrella:
            fwd.append("--no-umbrella")
        if args.no_entropy:
            fwd.append("--no-entropy")
        if args.no_txsemantics:
            fwd.append("--no-txsemantics")
        if args.freeform:
            fwd.append("--freeform")
        if args.no_freeform:
            fwd.append("--no-freeform")
        if args.blind:
            fwd.append("--blind")
        if args.no_blind:
            fwd.append("--no-blind")
        if args.checklist:
            fwd.append("--checklist")
        if args.no_checklist:
            fwd.append("--no-checklist")
        if args.perfile:
            fwd.append("--perfile")
        if args.no_perfile:
            fwd.append("--no-perfile")
        if args.permodule:
            fwd.append("--permodule")
        if args.permodule_selective:
            fwd.append("--permodule-selective")
        for g in args.permodule_exclude:
            fwd += ["--permodule-exclude", g]
        if args.no_permodule:
            fwd.append("--no-permodule")
        if args.comment_blind:
            fwd.append("--comment-blind")
        if args.start_at:
            fwd += ["--start-at", args.start_at]
        if args.only:
            fwd += ["--only", args.only]

        # The batch parent returns long before the single-run banner, so it
        # installs its own. Both parent and child end up handling the signal —
        # on Windows Ctrl+Break reaches every process on the console — which is
        # what makes a pause mid-repo work without forwarding anything.
        _pause_key = pause.install()
        if _pause_key:
            print(f"[batch] {_pause_key} pauses/resumes between steps "
                  f"(Ctrl+C still aborts)")
        results = []
        t_batch0 = time.time()
        interrupted = False
        for i, sub in enumerate(subrepos, 1):
            pause.checkpoint("batch")
            _root = notesdir.root_of(cfg, sub)
            if _root is None:
                notes_p = sub / cfg["notes_dirname"]
            else:   # the newest run with this tag; a fresh run gets its own folder
                notes_p = (notesdir.latest(_root, sub, notesdir.tag_of(cfg["notes_dirname"]))
                           or notesdir.repo_dir(_root, sub) / "_no-run-yet")
            state = batch_state(notes_p)
            if state == "complete" and not args.batch_force:
                print(f"\n[batch] ({i}/{len(subrepos)}) {sub.name}: finished report "
                      f"already present — skipping (use --batch-force to redo)")
                results.append((sub.name, "skipped"))
                continue
            if state == "partial" and _root is not None:
                print(f"\n[batch] ({i}/{len(subrepos)}) {sub.name}: partial run "
                      f"{notes_p.name} left as it is; starting a fresh run folder")
            elif state == "partial":
                # A restarted run rewrites sweeps.md and stack-profile.md from
                # scratch, and the shrink guard refuses a replacement under 60%
                # of what is already there — so an interrupted run's 23 KB
                # sweeps.md can block the fresh one that replaces it. Move the
                # remains aside rather than delete: the console log is often the
                # only record of why the first attempt stopped.
                stamp = time.strftime("%Y%m%d-%H%M%S")
                aside = notes_p.with_name(f"{notes_p.name}.partial-{stamp}")
                try:
                    notes_p.rename(aside)
                    print(f"\n[batch] ({i}/{len(subrepos)}) {sub.name}: partial run found "
                          f"(no finished report) — moved to {aside.name}, restarting clean")
                except OSError as e:
                    print(f"\n[batch] ({i}/{len(subrepos)}) {sub.name}: partial run found but "
                          f"could not be moved aside ({e}); running anyway")
            else:
                print(f"\n[batch] ({i}/{len(subrepos)}) starting {sub.name} ...")
            cmd = [sys.executable, str(Path(__file__).resolve())] + fwd + ["--repo", str(sub)]
            try:
                rc = subprocess.call(cmd)
            except KeyboardInterrupt:
                # Ctrl+C reaches the child too; it stops cleanly and writes its
                # own partial artifacts. The parent used to die here with a
                # traceback, losing the summary of everything already done.
                print(f"\n[batch] interrupted during {sub.name} — "
                      f"re-run the same command to resume; finished repos are skipped")
                results.append((sub.name, "interrupted"))
                interrupted = True
                break
            status = _run_status(rc)
            results.append((sub.name, status))
            print(f"[batch] ({i}/{len(subrepos)}) {sub.name}: {status}")
        done = {n for n, _ in results}
        for sub in subrepos:
            if sub.name not in done:
                results.append((sub.name, "not reached"))
        print(f"\n=== Batch summary ({_fmt_time(time.time() - t_batch0)}) ===")
        for name, status in results:
            print(f"  {name:28} {status}")
        # A gates-failed run produced a report and is not the same kind of
        # problem as one that never ran; keep them apart in the summary.
        failed = [n for n, s in results if s.startswith("FAILED")]
        gated = [n for n, s in results if s.startswith("completed, GATES")]
        if failed:
            print(f"\n[batch] {len(failed)} repo(s) FAILED to produce a report: "
                  f"{', '.join(failed)}")
        if gated:
            print(f"[batch] {len(gated)} repo(s) produced a report with gate "
                  f"failures: {', '.join(gated)}")
        raise SystemExit(130 if interrupted else (1 if failed else 0))

    # Git-aware mode: hand off to release_runner (worktrees, one run per ref).
    # A URL / owner:repo shorthand target also delegates (cloned to ~/audit-repos; audits HEAD).
    _t = str(cfg["target_repo"])
    is_url_repo = bool(re.match(r"^(https?://|git@|ssh://)", _t) or
                       (re.match(r"^[A-Za-z0-9_.~-]+/[A-Za-z0-9_.~-]+$", _t)
                        and not Path(_t).exists()))
    if args.commits or args.releases_from or is_url_repo:
        rr = Path(__file__).parent / "release_runner.py"
        cmd = [sys.executable, str(rr), "--config", str(cpath), "--repo", cfg["target_repo"]]
        if args.commits:
            cmd += ["--commits", args.commits]
        elif is_url_repo and not args.releases_from:
            cmd += ["--commits", "HEAD"]
        if args.releases_from:
            cmd += ["--releases-from", args.releases_from]
        if args.releases_to:
            cmd += ["--releases-to", args.releases_to]
        if args.dry_run:
            cmd.append("--dry-run")
        # release_runner reads <worktree>/<notes_dirname>: its throwaway
        # worktrees keep the notes inside them
        fwd = ["--notes-root", "in-repo"]
        if args.no_umbrella:
            fwd.append("--no-umbrella")
        if args.no_entropy:
            fwd.append("--no-entropy")
        if args.no_txsemantics:
            fwd.append("--no-txsemantics")
        if args.freeform:
            fwd.append("--freeform")
        if args.no_freeform:
            fwd.append("--no-freeform")
        if args.blind:
            fwd.append("--blind")
        if args.no_blind:
            fwd.append("--no-blind")
        if args.checklist:
            fwd.append("--checklist")
        if args.no_checklist:
            fwd.append("--no-checklist")
        if args.perfile:
            fwd.append("--perfile")
        if args.no_perfile:
            fwd.append("--no-perfile")
        if args.permodule:
            fwd.append("--permodule")
        if args.permodule_selective:
            fwd.append("--permodule-selective")
        for g in args.permodule_exclude:
            fwd += ["--permodule-exclude", g]
        if args.no_permodule:
            fwd.append("--no-permodule")
        if args.comment_blind:
            fwd.append("--comment-blind")
        if args.module:
            fwd += ["--module", args.module]
        if args.start_at:
            fwd += ["--start-at", args.start_at]
        if args.only:
            fwd += ["--only", args.only]
        if fwd:
            cmd += ["--"] + fwd
        print(f"[delegate] handing off to release_runner.py: {' '.join(cmd[2:])}")
        raise SystemExit(subprocess.call(cmd))

    script_dir = Path(__file__).parent.resolve()
    skill_root = (script_dir / cfg["skill_root"]).resolve()
    repo = Path(cfg["target_repo"]).resolve()
    notes = notesdir.resolve(
        cfg, repo, run_dir=args.run_dir,
        reuse=bool(args.resume or args.start_at or args.only or args.validate_only))
    notes.mkdir(parents=True, exist_ok=True)
    notesdir.write_target(notes, repo)
    print(f"[notes] {notes}")
    log_dir = notes / "harness-log"
    log_dir.mkdir(parents=True, exist_ok=True)

    # Installed before the first print so provenance, the tool probes and every
    # gate failure land in the file too, not just on the terminal.
    started = time.strftime("%Y-%m-%d %H:%M:%S")
    sys.stdout = Tee(sys.stdout, log_dir / "console.log",
                     header=f"\n{'=' * 78}\n=== run started {started}\n"
                            f"=== {' '.join(sys.argv)}\n{'=' * 78}\n")
    # stderr too, so a traceback from a crashed run is in the log rather than
    # only in whatever terminal happened to be open.
    sys.stderr = Tee(sys.stderr, log_dir / "console.log")

    # ---- dependency manifest, and any source the operator supplied ----------
    # Three of four wrong findings in the last cross-check claimed a defect from
    # the absence of a check in the target while the check lived in embit or
    # libsecp256k1, unread. This is that missing input. Resolution is offline and
    # so is binding: nothing is fetched, and a supplied archive whose sha256 does
    # not match the target's own .hash is refused rather than used.
    vendor_src = None
    try:
        import deps as _deps
        _libs = Path(args.libs).resolve() if args.libs else None
        _brcfg = Path(args.br_config).resolve() if args.br_config else None
        _follow = {"none": False, "all": "all", "python": "python"}[args.follow_deps]
        _ds, _notes = _deps.resolve(repo, config=_brcfg, follow=_follow)
        if _libs:
            _ds = _deps.bind_libs(_ds, _libs)
            vendor_src = notes / "vendor-src"
            _deps.extract(_ds, vendor_src)
            cfg["vendor_src"] = str(vendor_src)
        (notes / "dependencies.md").write_text(
            _deps.render_manifest(_ds, _notes, _libs)
            + _deps.render_chain(_ds, [d.name for d in _ds if d.readable]),
            encoding="utf-8")
        _ok = [d for d in _ds if d.readable]
        _bad = [d for d in _ds if d.status == "hash-mismatch"]
        print(f"[deps] {len(_ds)} dependencies resolved; {len(_ok)} readable"
              + (f", {len(_bad)} REFUSED on hash mismatch: "
                 f"{', '.join(d.name for d in _bad)}" if _bad else "")
              + (f" -> {vendor_src}" if _ok else " (pass --libs to supply source)"))
    except Exception as e:                    # never block a run on the manifest
        print(f"[deps] dependency resolution skipped: {type(e).__name__}: {e}")

    # Before provenance pins the tree: a submodule marked `update = none`
    # is left EMPTY by `git clone --recursive`, so the audit would read
    # nothing of it and report a scope gap for source that is one shallow
    # fetch away. Fills only what is empty, never recursing into the
    # build-infrastructure trees named in submodules.DEFAULT_SKIP.
    if not args.no_submodule_init:
        try:
            import submodules as _sm
            for _line in _sm.report(repo):
                print(_line)
        except Exception as e:        # never block a run on this
            print(f"[submodules] skipped: {type(e).__name__}: {e}")

    # --comment-blind: every tool and the sandbox see the blind copy;
    # provenance is still pinned from the real tree (git), whose line numbers
    # the copy keeps. Rebuilt each start so it can never lag the target.
    blind_repo = None
    if cfg.get("comment_blind") and not args.self_test and repo.is_dir():
        blind_repo = notesdir.tree_dir(notes, repo) / repo.name
        if blind_repo.parent.exists():
            shutil.rmtree(blind_repo.parent)
        _bst = decomment.blind_tree(repo, blind_repo, link=False, log=print)
        blind_repo = blind_repo.resolve()
        cfg["_comment_blind"] = (
            f"{_bst['comment_chars_removed']:,} comment chars from "
            f"{_bst['code_files']} code files; {_bst['doc_files'] + _bst['unknown_text_files']} "
            f"non-code text files blanked")
        print(f"Comment-blind: every phase audits {blind_repo}")

    toolbox = ToolBox(cfg, blind_repo or repo, notes, vendor=vendor_src,
                      skill_root=skill_root)
    if not args.self_test:
        configure_shell_sandbox(cfg, toolbox)

    if args.self_test:
        self_test(cfg, toolbox)
        return

    if not repo.is_dir() or not any(repo.iterdir()):
        raise SystemExit(f"target_repo is empty or missing: {repo}")

    # ---- provenance gate: pin the run to a commit before the model starts --
    # An unresolvable target never spins up the model. Exemptions are recorded
    # in the run record rather than silently degrading.
    prov = None
    git_hazards: list = []        # filled in the provenance block below
    if ev is not None:
        try:
            prov = ev.resolve_provenance(repo, allow_dirty=args.allow_dirty,
                                         allow_no_remote=args.allow_no_remote,
                                         skip_prefixes=(cfg["notes_dirname"],))
        except ev.ProvenanceError as e:
            print(f"[provenance] {e}")
            raise SystemExit(4)
        if "no-git-history" in prov.exemptions:
            msg = (f"[provenance] no git history — pinned by tree hash "
                   f"{prov.sha[:12]} (newest file {prov.date}); the pin covers "
                   f"every source file and is recorded as an exemption")
        else:
            msg = f"[provenance] pinned at {prov.sha[:12]} ({prov.date})"
        from entropy_validator import gitsafe as _gs
        git_hazards = _gs.hazards(repo)
        if git_hazards:
            print("[git] WARNING: the target's own .git/config sets entries that "
                  "could make git execute or connect -- all overridden by the "
                  "harness: " + "; ".join(git_hazards[:8]))
        if prov.origin:
            msg += f" origin {prov.origin}"
        if prov.exemptions:
            msg += f" — EXEMPTIONS: {', '.join(prov.exemptions)}"
        if prov.empty_submodules:
            msg += (f" — empty submodule dirs (scope gap): "
                    f"{', '.join(prov.empty_submodules)}")
        print(msg)
    else:
        print("[provenance] WARNING: entropy_validator package not importable; "
              "gates fall back to substring checks")

    # The target's binaries: listed and hashed, never parsed (binaries.py).
    # Tracked-or-not comes from git, so a local __pycache__ is told apart from
    # a committed blob.
    bin_items = None
    try:
        _tracked = None
        if prov is not None and "no-git-history" not in prov.exemptions:
            from entropy_validator import gitsafe as _gsb
            _ls = subprocess.run(_gsb.cmd(repo, "ls-files", "-z"), env=_gsb.env(),
                                 capture_output=True, timeout=120)
            if _ls.returncode == 0:
                _tracked = {x for x in _ls.stdout.decode("utf-8", "replace").split("\0") if x}
        bin_items = binaries.scan(repo, skip_prefixes=("audit-notes",), tracked=_tracked)
        binaries.write_note(notes, bin_items)
        _listed = [b for b in bin_items if b.category in binaries.LISTED
                   and b.tracked is not False]
        print(f"[binaries] {len(bin_items)} binary file(s), not inspected"
              + (f"; {len(_listed)} executable/bytecode/firmware/archive" if _listed else "")
              + f" -> {binaries.NOTE}")
    except Exception as e:                    # never block a run on the inventory
        print(f"[binaries] inventory skipped: {type(e).__name__}: {e}")

    # From here `repo` is the tree the audit reads, and the validators check
    # quotes against it; `target_repo` stays the real one (resume hints).
    target_repo = repo
    if blind_repo is not None:
        repo = blind_repo

    # ---- --validate-only: re-validate existing notes with no model ---------
    if args.validate_only:
        if ev is None or prov is None:
            raise SystemExit("--validate-only needs the entropy_validator "
                             "package and resolvable provenance")
        entropy_md = notes / "entropy.md"
        tx_md = notes / "tx-semantics.md"
        if not entropy_md.exists() and not tx_md.exists():
            raise SystemExit(f"no entropy.md or tx-semantics.md under {notes}")
        rc = 0
        if entropy_md.exists():
            res = ev.validate_entropy(
                entropy_md, repo, skill_root, prov,
                {**cfg, "module": cfg["module"], "phase": "validate-only"})
            ev.write_record(res, notes / "entropy-validation.json",
                            log_dir / "entropy-validation.jsonl")
            print(res.gate_text())
            rc = 0 if res.ok else 1
            cmp_row = res.derived.get("comparison_row")
            if cmp_row:
                (notes / "entropy-comparison.json").write_text(
                    json.dumps(cmp_row, indent=2), encoding="utf-8")
        if tx_md.exists():
            tres = ev.validate_txsemantics(
                tx_md, repo, skill_root, prov,
                {**cfg, "module": cfg["module"], "phase": "validate-only-tx"})
            ev.write_record(tres, notes / "tx-semantics-validation.json",
                            log_dir / "tx-semantics-validation.jsonl")
            print("\ntx-semantics.md:")
            print(tres.gate_text())
            rc = rc or (0 if tres.ok else 1)
        report_md = notes / "report.md"
        if report_md.exists():
            rres = ev.validate_report(report_md, repo, skill_root, prov,
                                      {**cfg, "module": cfg["module"],
                                       # Without notes_dir, validate_report
                                       # skips the entire report-vs-
                                       # tx-semantics comparison and this
                                       # mode silently reports fewer errors
                                       # than the gate it re-runs.
                                       "notes_dir": str(notes),
                                       "phase": "validate-only-report"})
            ev.write_record(rres, notes / "report-validation.json")
            print("\nreport.md subset:")
            print(rres.gate_text())
            rc = rc or (0 if rres.ok else 1)
        print(f"\nrecords written under {notes}")
        raise SystemExit(rc)

    client = ChatClient(cfg)
    # The backend pool (harness/pool.py). Without `backends` in the config it
    # is the one configured model with one slot, and the phases run exactly as
    # before; with it, the fingerprint and the report name the whole pool.
    try:
        backends = phasepool.build_pool(cfg, cpath.resolve().parent, resolve_api_key)
    except (ValueError, OSError) as e:
        raise SystemExit(f"[config] backends: {e}")
    pooled = bool(cfg.get("backends"))
    if pooled:
        cfg["model"] = phasepool.pool_signature(backends)
        cfg["base_url"] = "pool"

    cap = int(cfg["note_inject_max_chars"])
    MODULE_FILES = {"A": "modules/MODULE_A_FIRMWARE_MCU.md",
                    "B": "modules/MODULE_B_ANDROID_LINUX_DEVICE.md",
                    "C": "modules/MODULE_C_JAVACARD_SE.md",
                    "D": "modules/MODULE_D_COMPANION_SOFTWARE.md",
                    "E": "modules/MODULE_E_SOFTWARE_WALLET.md"}
    module = cfg["module"].upper()
    # "auto" used to mean "let phase 0 decide", which is a whole model round-trip
    # to answer a question DEVICE_PROFILES already answers for any known target:
    # it maps each device's audit-scope repos to their module. Try that first —
    # deterministic, offline, and it makes a batch over a folder of mixed targets
    # possible at all, since --module is a single value for the whole batch.
    module_pick = None
    if module == "AUTO":
        try:
            import modulepick
            module_pick = modulepick.detect(repo, skill_root,
                                            prov.origin if prov else "")
            if module_pick.module:
                module = module_pick.module
                print(f"[module] {module} — {module_pick.reason}")
            else:
                print(f"[module] undetermined ({module_pick.reason}); "
                      f"phase 0 will choose")
        except Exception as e:
            print(f"[module] detection skipped: {type(e).__name__}: {e}")
    module_file = MODULE_FILES.get(module, MODULE_FILES["A"])  # "auto" starts at A; phase0 may override

    if module == "AUTO":
        module_directive = ("No audit module was pre-selected. From the tree, select the correct module "
                            "(A=MCU firmware, B=Android/Linux device, C=Java Card/SE applet, D=companion "
                            "software, E=software wallet) and record 'MODULE_OVERRIDE: <letter>' with a "
                            "one-line justification in stack-profile.md's Module(s) loaded section. ")
    elif module_pick is not None:
        # Detected, not operator-chosen: say so, and keep the override open. A
        # structural pick in particular is evidence, not a verdict.
        module_directive = (
            f"Module {module} was selected automatically ({module_pick.confidence}: "
            f"{module_pick.reason}). Verify it against the tree; if it is wrong, "
            f"record 'MODULE_OVERRIDE: <letter>' with a one-line justification in "
            f"stack-profile.md's Module(s) loaded section. ")
    else:
        module_directive = (f"The operator pre-selected module {module}. Verify it against the tree; if a "
                            f"different module (A=MCU firmware, B=Android/Linux device, C=Java Card/SE, "
                            f"D=companion software, E=software wallet) fits better, record 'MODULE_OVERRIDE: "
                            f"<letter>' with a one-line justification in stack-profile.md's Module(s) loaded "
                            f"section. If the hint fits, write nothing extra. ")
    hint = f"Device/target hint from operator: {cfg['device_hint']}" if cfg["device_hint"] else ""
    if blind_repo is not None:
        hint = (hint + "\n" if hint else "") + freeform.BLIND_NOTE

    # nearmiss.py: the rule, the text-mode tool line and the tool schema, for
    # every audit conversation when near_misses is on
    def _nearmiss_rule() -> str:
        return "\n\n" + nearmiss.RULE if cfg.get("near_misses", True) else ""

    def _nearmiss_text_line() -> str:
        return nearmiss.TEXT_LINE if cfg.get("near_misses", True) else ""

    def _nearmiss_tools() -> list:
        return [nearmiss.TOOL] if cfg.get("near_misses", True) else []

    def base_messages(injects: list[tuple[str, str]], task: str):
        sys_content = (SYSTEM_PROMPT + _nearmiss_rule()
                       + ("\n\n" + TEXT_TOOL_INSTRUCTIONS + _nearmiss_text_line()
                          if cfg["tool_mode"] == "text" else ""))
        for label, content in injects:
            print(f"  inject: {label} ({len(content):,} chars)")
        print(f"  task: {task.splitlines()[0][:110]}")
        # Notes quote the target, so they are checked like a tool result;
        # skill files are ours and are not.
        user = "".join(inject_block(l, injection.guard_output(c, ascii_only=False)
                                    if l.startswith("audit-notes/") else c)
                       for l, c in injects)
        user += f"\n===== TARGET REPO =====\n{repo}\n{hint}\n"
        user += injection.brief_block(inj_scan)
        user += ("\n===== SKILL FILES =====\n"
                 "Everything this phase needs is injected above. Any other "
                 "skill file is readable with read_file under the `skill/` "
                 "prefix — e.g. read_file(\"skill/reference/PRINCIPLES.md\"). "
                 "Never search the filesystem for one. Available: "
                 + ", ".join("skill/" + r for r in _skill_file_index(skill_root))
                 + "\n")
        user += f"\n===== YOUR ASSIGNED PHASE =====\n{task}\n"
        return [{"role": "system", "content": sys_content},
                {"role": "user", "content": user}]

    def gate_stack_profile():
        t = read_note_file(notes, "stack-profile.md", 10**9)
        ok = ("Config & build files" in t) and ("Entropy chain resolution" in t)
        return ok, "stack-profile.md must contain '## Config & build files' and '## Entropy chain resolution' sections"

    def gate_sweeps():
        t = read_note_file(notes, "sweeps.md", 10**9)
        return "## SW-01" in t, "sweeps.md must contain at least a '## SW-01' section (and one section per applicable family)"

    def gate_critical10():
        t = read_note_file(notes, "stack-profile.md", 10**9)
        return "## Critical 10" in t, "stack-profile.md must contain a '## Critical 10 answers' section with file:line evidence per line"

    def gate_findings():
        t = read_note_file(notes, "findings.md", 10**9)
        ok = ("## [F-" in t) or ("no confirmed findings" in t.lower())
        if not ok:
            return ok, "findings.md must contain '## [F-001]'-style findings or an explicit no-confirmed-findings statement + denial log"
        if ev is None:
            return True, ""
        # Severity ceiling, side-channel operands, follow-through and
        # self-refutation are checked where each finding is written, so the
        # report does not inherit twenty of them to repair at once.
        res = ev.validate_findings(t, "findings.md")
        ev.write_record(res, notes / "findings-validation.json",
                        log_dir / "findings-validation.jsonl")
        return res.ok, res.gate_text()

    # updated by the phase loop before each gate call so validation records
    # carry the attempt number (visible in harness-log/entropy-validation.jsonl)
    run_ctx = RunCtx()

    def gate_entropy():
        # cheap substring pre-flight first: a missing file gives one clean
        # message, not 40 cascade failures from the validator
        t = read_note_file(notes, "entropy.md", 10**9)
        need = ["## Layer M", "## Layer O", "## Layer A", "## Layer T",
                "Chain:", "## Layer resilience matrix"]
        missing = [n for n in need if n not in t]
        if len(t) <= 400:
            missing.append("(file too short / not written)")
        if missing:
            return False, ("entropy.md must contain the four '## Layer' sections "
                           "(N/A + reason is fine), the resilience matrix, and at least "
                           "one '## Chain:' table; missing: " + ", ".join(missing))
        if ev is None or prov is None:
            return True, ""
        res = ev.validate_entropy(
            t, repo, skill_root, prov,
            {**cfg, "module": module, "model": run_ctx.get("model") or cfg["model"],
             "phase": run_ctx.get("phase") or "phase2b", "attempt": run_ctx["attempt"]})
        ev.write_record(res, notes / "entropy-validation.json",
                        log_dir / "entropy-validation.jsonl")
        cmp_row = res.derived.get("comparison_row")
        if cmp_row:
            (notes / "entropy-comparison.json").write_text(
                json.dumps(cmp_row, indent=2), encoding="utf-8")
        return res.ok, res.gate_text()

    def fill_tx_leads(t: str) -> str:
        """A missing `lead:` on a non-DEFECT entry has exactly one right value;
        write it in rather than spend a repair round asking for it. Called by
        the per-chunk bind/cover gates too -- most of the misses land there."""
        t, n_filled = ev.fill_missing_lead(t)
        if n_filled:
            _atomic_write_text(notes / "tx-semantics.md", t)
            print(f"  [gate] filled `- lead: none found` in {n_filled} "
                  f"non-DEFECT entr{'y' if n_filled == 1 else 'ies'}")
        return t

    def gate_txsemantics():
        # cheap substring pre-flight, same reasoning as gate_entropy
        t = read_note_file(notes, "tx-semantics.md", 10**9)
        need = ["## Applicability", "## Decision inventory", "### Entry TX-",
                "## Verdict block"]
        missing = [n for n in need if n not in t]
        if len(t) <= 400:
            missing.append("(file too short / not written)")
        if missing:
            return False, ("tx-semantics.md must contain the Applicability "
                           "table, the Decision inventory, a '### Entry TX-nn' "
                           "block per applicable entry, and the verdict block; "
                           "missing: " + ", ".join(missing))
        if ev is None or prov is None:
            return True, ""
        t = fill_tx_leads(t)
        res = ev.validate_txsemantics(
            t, repo, skill_root, prov,
            {**cfg, "module": module, "model": run_ctx.get("model") or cfg["model"],
             "phase": run_ctx.get("phase") or "phase2c", "attempt": run_ctx["attempt"]})
        ev.write_record(res, notes / "tx-semantics-validation.json",
                        log_dir / "tx-semantics-validation.jsonl")
        return res.ok, res.gate_text()

    def gate_report():
        t = read_note_file(notes, "report.md", 10**9)
        missing = []
        if "Critical 10" not in t:
            missing.append("the Critical 10 table")
        if not ("Coverage" in t or "coverage" in t):
            missing.append("the coverage statement")
        # An audit that only lists problems cannot tell a well-built device from
        # a shallowly-reviewed one, and the evidence for the other half is
        # already sitting in tx-semantics.md's CLEAN verdicts.
        if "## Strengths" not in t:
            missing.append("the '## Strengths' section (design + implementation)")
        # only demand the entropy section when phase2b actually produced an artifact
        if (notes / "entropy.md").exists() and "Entropy source analysis" not in t:
            missing.append("the '## Entropy source analysis (M/O/A/T)' section")
        if (notes / "tx-semantics.md").exists() and "Transaction semantics" not in t:
            missing.append("the '## Transaction semantics' section")
        if missing:
            return False, "report.md is missing: " + ", ".join(missing)
        # machine-checkable subset over the report (citations, placeholders,
        # table shape, FM closure). Gating, with corrective re-prompts;
        # listing phase5_report in fatal_gates additionally aborts the repo
        # when the retries do not clear it.
        if ev is not None and prov is not None:
            res = ev.validate_report(
                t, repo, skill_root, prov,
                {**cfg, "module": module, "model": run_ctx.get("model") or cfg["model"],
                 "notes_dir": str(notes),
                 "phase": "phase5_report", "attempt": run_ctx["attempt"]})
            ev.write_record(res, notes / "report-validation.json")
            # Failing the gate and aborting the run are separate knobs, and
            # conflating them left the report unchecked in practice: the
            # findings were printed to the console where the model never sees
            # them, so nothing was ever repaired. Run 4 shipped three reports
            # that passed every gate while carrying 13, 25 and 36 citation
            # errors between them, including 21 basenames that each name from
            # eight to seventeen different files.
            #
            # Fail the gate so the corrective re-prompt runs; fatal_gates still
            # decides whether an UNFIXED failure aborts the repo, and the
            # no-progress breaker bounds the loop either way.
            if not res.ok:
                return False, res.gate_text()
        return True, ""

    def _deps_inject(cap_chars: int = 20000):
        """The dependency manifest, when there is library source to point at.

        It has been written since --libs landed and read by nobody, which is how
        one run came to cite `vendor/embit-0.8.0/psbt.py:956` — a path that never
        existed, in a file the model never opened. It cannot cite what it was
        never shown, and left to guess it guesses plausibly and confidently. The
        manifest carries each package's real `readable at` root.
        """
        if not (notes / "dependencies.md").exists():
            return []
        return [("audit-notes/dependencies.md",
                 read_note_file(notes, "dependencies.md", cap_chars))]

    def _facts_inject():
        """reference/PLATFORM_FACTS.md, cut to the sections this target needs.

        The audit model is a dense ~27B: it reasons well from what it is
        shown and does not carry much platform knowledge. Every section of
        the sheet is a fact a real run got wrong -- libsecp256k1 signs low-S,
        BIP-341 commits every input amount, SAMD51 has no SECS/CECS -- and
        each wrong version became a confident, cited, false finding.
        """
        doc = read_skill_file(skill_root, "reference/PLATFORM_FACTS.md")
        picked = platformfacts.select(
            doc, read_note_file(notes, "stack-profile.md", 10**9),
            read_note_file(notes, "sweeps.md", 10**9),
            read_note_file(notes, "dependencies.md", 10**9))
        return [("reference/PLATFORM_FACTS.md (sections for this target)",
                 picked)] if picked else []

    phases = [
        ("phase0_recon",
         lambda: base_messages(
             [("runbook/RUNBOOK.md", read_skill_file(skill_root, "runbook/RUNBOOK.md")),
              ("reference/DEVICE_PROFILES.md", read_skill_file(skill_root, "reference/DEVICE_PROFILES.md")
               if cfg["inject_device_profiles"] else "(not injected)")],
             "Execute Phase 0 (Recon & scoping) of the runbook EXACTLY. Use list_dir/read_file/grep on the "
             "target repo. Write audit-notes/stack-profile.md via write_note, following the runbook template "
             "INCLUDING the mandatory sections '## Config & build files governing security symbols' and "
             "'## Entropy chain resolution' (placeholder is fine for the latter; it is filled in Phase 2). "
             "Mark every principle P-01..P-26 applicable/N-A. "
             + module_directive +
             "Finish: PHASE DONE."),
         gate_stack_profile),
        ("phase1_sweeps",
         lambda: base_messages(
             [("reference/REGEX_SWEEPS.md", read_skill_file(skill_root, "reference/REGEX_SWEEPS.md")),
              ("runbook/RUNBOOK.md (Phase 1 rules)", read_skill_file(skill_root, "runbook/RUNBOOK.md")),
              ("audit-notes/stack-profile.md", read_note_file(notes, "stack-profile.md", cap))],
             "Execute Phase 1 (Automated sweeps) EXACTLY. Run every applicable SW family AS WRITTEN — use the "
             "grep tool with each recipe's pattern over the WHOLE tree including external/ and submodules. "
             "Write audit-notes/sweeps.md via write_note: one '## SW-XX' section per applicable family with "
             "hit counts and hits, INCLUDING SW-01's valued inventory, guard list, and per-guard dead-guard "
             "verdicts, and SW-03's entropy inventory. Do not analyze yet. Finish: PHASE DONE."),
         gate_sweeps),
        ("phase2_critical10",
         lambda: base_messages(
             [("SKILL.md", read_skill_file(skill_root, "SKILL.md")),
              (module_file, read_skill_file(skill_root, module_file)),
              ("reference/EXAMPLES_C.md", read_skill_file(skill_root, "reference/EXAMPLES_C.md")),
              ("reference/EXAMPLES_PYTHON.md", read_skill_file(skill_root, "reference/EXAMPLES_PYTHON.md")),
              ("audit-notes/stack-profile.md", read_note_file(notes, "stack-profile.md", cap)),
              ("audit-notes/sweeps.md", read_note_file(notes, "sweeps.md", cap))],
             f"Execute Phase 2 EXACTLY, starting with the Critical 10 fast pass: answer all ten lines, each with "
             f"file:line evidence from files you OPENED (open-file rule; read ex-c-01b first for the entropy "
             f"line). Append '## Critical 10 answers' to stack-profile.md (write_note append=true), and complete "
             f"the '## Entropy chain resolution' section (macro -> function -> branch -> source, file:line per "
             f"hop). Then walk the module's Phase-2 checklist and append new leads to sweeps.md. "
             f"Finish: PHASE DONE."),
         gate_critical10),
    ]

    # Phase 2b — M/O/A/T entropy source analysis (optional, --no-entropy).
    # Runs after the Critical 10 (the chain is freshly resolved in stack-profile.md)
    # and before the deep dives, so its E-xx leads become real findings in phase 3,
    # and before the U-B umbrella pass, which must stay an independent re-derivation.
    if cfg["entropy_phase"]:
        # Four short append-mode passes, for the same reason phase 2c is split:
        # on a real run this artifact came back with 7 of its 18 sections simply
        # never written, and the repair loop then INTRODUCED 20 new errors while
        # fixing 13 — a full rewrite of a 26k-char file damaging correct work.
        # Each pass owns a few sections and its gate judges only those. The
        # verdict block sits at the END of the §11 skeleton so appending works.
        _ent_examples = ENTROPY_EXAMPLES.get(module, ENTROPY_EXAMPLES["A"])

        def _ent_injects(extra_notes=True):
            exf, exids = _ent_examples
            out = [("reference/ENTROPY_TAXONOMY.md",
                    read_skill_file(skill_root, "reference/ENTROPY_TAXONOMY.md")),
                   (f"{exf} (entropy examples)",
                    extract_sections(read_skill_file(skill_root, exf), exids))]
            # ex-py-03/04 (fake health test, non-CSPRNG mnemonic) are the two
            # most transferable entropy examples, and module B spans both
            # Android/Java and Python-on-Linux targets — so carry them unless
            # the module's own examples already are the Python ones.
            if exf != "reference/EXAMPLES_PYTHON.md":
                out.append(("reference/EXAMPLES_PYTHON.md (entropy examples)",
                            extract_sections(read_skill_file(
                                skill_root, "reference/EXAMPLES_PYTHON.md"),
                                ["ex-py-03", "ex-py-04"])))
            out.append((module_file, read_skill_file(skill_root, module_file)))
            if extra_notes:
                out += [("audit-notes/stack-profile.md",
                         read_note_file(notes, "stack-profile.md", cap)),
                        ("audit-notes/sweeps.md",
                         read_note_file(notes, "sweeps.md", cap))]
            return out + _facts_inject()

        def _ent_gate(own_sections, need_strings):
            """Gate one chunk: substring pre-flight, then the full validator
            filtered to the sections this pass owns. Sections a later pass will
            write are not this pass's problem."""
            def g():
                t = read_note_file(notes, "entropy.md", 10**9)
                missing = [n for n in need_strings if n not in t]
                if missing:
                    return False, ("entropy.md is missing: " + ", ".join(missing)
                                   + " — write the sections this pass owns")
                if ev is None or prov is None:
                    return True, ""
                res = ev.validate_entropy(
                    t, repo, skill_root, prov,
                    {**cfg, "module": module, "model": run_ctx.get("model") or cfg["model"],
                     "phase": run_ctx.get("phase", ""),
                     "attempt": run_ctx["attempt"]})
                def owned(f):
                    if f.severity != "error":
                        return False
                    hay = (f.section or "") + " " + (f.table or "")
                    return any(s.lower() in hay.lower() for s in own_sections)
                mine = [f for f in res.failures if owned(f)]
                if not mine:
                    return True, ""
                res.failures = mine
                return False, res.gate_text()
            return g

        def make_ent_sources():
            return base_messages(
                _ent_injects(),
                "Entropy pass 1 of 4 — SOURCES. Create audit-notes/entropy.md "
                "with write_note containing ONLY: the '# Entropy Source "
                "Analysis' header line carrying the pinned commit supplied "
                "above, then '## Entropy source inventory', then the four "
                "sections '## Layer M — Metal', '## Layer O — Operating "
                "System', '## Layer A — Application', '## Layer T — Touch'. "
                "Do NOT write chains, mixing, matrices or the verdict block — "
                "later passes own those. "
                "Inventory every entropy source reachable in the shipped "
                "product, including vendored submodules, one row each with its "
                "file:line, determinism label, draw event, adversary access and "
                "credited bits. Credited bits need a machine-checkable basis: "
                "'<bits> [basis:vendor|standard|assumption|UNKNOWN] (<where>)'. "
                "NEVER derive credited bits from output width — a hash of 128 "
                "bits is still 128 bits (§3 rule 7), and a continuous health "
                "test is not a basis either (§7 rule 6). "
                "Each '## Layer' section gets one subsection per source, or the "
                "literal 'N/A — <reason>'; silence is not a result. For every T "
                "source state the enforced count, whether a skip path exists, "
                "the conditioning function, the mapping method and whether an "
                "independent reproduction path is documented. "
                "Finish: PHASE DONE.")

        def make_ent_chains():
            return base_messages(
                _ent_injects() + [("audit-notes/entropy.md",
                                   read_note_file(notes, "entropy.md", cap))],
                "Entropy pass 2 of 4 — CHAINS. The inventory and the four Layer "
                "sections are already written (injected above); do NOT rewrite "
                "them. APPEND (write_note append=true) exactly these sections: "
                "'## Chain: mnemonic / seed generation', '## Chain: signing "
                "nonce', and one '## Chain: <consumer>' for any other consumer "
                "present (IV/salt, session, pairing, blinding). "
                "Resolve each chain hop by hop with ONE file:line per hop, "
                "opening every file you cite. Give width_in and width_out in "
                "BITS per hop — a bare integer means bits, 'N bytes' means N*8; "
                "'128 or 256', '256 (SHA-256 digest)', 'variable' and "
                "'n/a (passthrough)' are all acceptable, but a word count is "
                "NOT a width: a 12-word mnemonic is 128 bits, not '12 words'. "
                "When a loop draws a FRESH value each iteration and concatenates "
                "them (e.g. a 32-bit TRNG word read 8 times for 32 bytes), add a "
                "hop with Op 'concat' after the per-iteration hop, citing the "
                "loop, width_in = per-iteration bits, width_out = the total; the "
                "per-iteration width is then not the chain's width. "
                "Set Op per hop from read / combine:<COMBINER> / expand / "
                "transport / consume — every 'combine:' hop must have a matching "
                "site in the next pass. If the target generates no seeds, say so "
                "with evidence rather than inventing a chain. "
                "State the weakest link and justify it in prose. "
                "Finish: PHASE DONE.")

        def make_ent_mixing():
            return base_messages(
                _ent_injects(extra_notes=False)
                + [("audit-notes/entropy.md",
                    read_note_file(notes, "entropy.md", cap))],
                "Entropy pass 3 of 4 — MIXING AND DEGRADATION. The inventory, "
                "Layer sections and chains are already written (injected "
                "above); do NOT rewrite them. APPEND (write_note append=true) "
                "exactly: '## Mixing & combiners', '## Mixing site detail', "
                "'## Degradation matrix'. "
                "This is the most important pass in the entropy analysis. For "
                "every site where entropy is combined, write a '### Site "
                "<file:line>' block with every required key. Per-input widths, "
                "not a total. State the independence claim and JUSTIFY it — two "
                "sources off the same clock are not independent and credit once. "
                "For a HASH combiner, say why the concatenation is injective; "
                "'n/a-commutative' is legal only for XOR and must be justified. "
                "Record degenerate_input_check: whether an all-zero buffer, a "
                "short read or an unmodified caller buffer would be DETECTED — "
                "a boolean success return is not sufficient, so give the "
                "checking file:line or the literal 'none found'. Where a site "
                "takes input from an external party, open the surrounding "
                "function AND the protocol state machine, and record whether the "
                "device commits to its own contribution before receiving theirs "
                "and whether the prior contribution is later revealed. "
                "The Degradation matrix needs TWO rows per source: one for "
                "'returns error' and one for 'returns success with constant/zero "
                "output' — these have different detection stories and only the "
                "first is usually handled. Finish: PHASE DONE.")

        def make_ent_assemble():
            return base_messages(
                _ent_injects(extra_notes=False)
                + [("audit-notes/entropy.md",
                    read_note_file(notes, "entropy.md", cap))],
                "Entropy pass 4 of 4 — ASSEMBLE. Everything above is already "
                "written (injected); do NOT rewrite it. APPEND (write_note "
                "append=true) the remaining sections in this order: "
                "'## Layer resilience matrix' (per layer: the detection "
                "mechanism with file:line, what that detection CANNOT catch, "
                "what the chain still delivers if this layer yields zero, and "
                "which layers survive independently — then the cross-layer "
                "detection answer and a survivability verdict naming which "
                "single-layer total failures the chain survives and which "
                "layers are single points of failure); '## Determinism "
                "summary'; \"## Project's own RNG self-tests\" (classify each as "
                "source-level or output-level — output-level tests on a PRNG "
                "always pass and prove nothing); '## Failure modes observed' "
                "(paste each FM's §9 catalogue definition VERBATIM — the "
                "validator string-matches it, and repurposing an id corrupts "
                "aggregation; use FM-GAP when nothing fits); '## Open leads for "
                "Phase 3' (E-01..E-nn); '## Unresolved hops / missing "
                "artifacts'; then '## Verdict block' and '## Comparison row' as "
                "```json fences. In the verdict block, seed_chain.bits is what "
                "the chain actually DELIVERS. Finish: PHASE DONE.")

        _LAYERS = ["Layer M", "Layer O", "Layer A", "Layer T",
                   "Entropy source inventory"]
        phases.append(("phase2b_ent_sources", make_ent_sources,
                       _ent_gate(_LAYERS,
                                 ["## Entropy source inventory", "## Layer M",
                                  "## Layer O", "## Layer A", "## Layer T"])))
        phases.append(("phase2b_ent_chains", make_ent_chains,
                       _ent_gate(["Chain:"], ["## Chain:"])))
        phases.append(("phase2b_ent_mixing", make_ent_mixing,
                       _ent_gate(["Mixing", "Degradation"],
                                 ["## Mixing & combiners", "## Degradation matrix"])))
        phases.append(("phase2b_ent_assemble", make_ent_assemble, gate_entropy))

    # Phase 2c — transaction semantics (optional, --no-txsemantics).
    # The class where every cryptographic check passes and the user still loses
    # funds. Runs after 2b and before the deep dives so its TXL-nn leads become
    # findings with severity floors applied, and before the U-G umbrella pass,
    # which must stay an independent re-derivation.
    if cfg["txsemantics_phase"]:
        # Split into four short append-mode passes. Evidence from the first real
        # run: a single session opened at 76 validator errors and the repair loop
        # moved 4 of them, because write_note overwrites (so "repair" means
        # "rewrite 39k chars") and the gate text shows only the first 12 failures.
        # Smaller jobs produce fewer errors to begin with, and each gate checks
        # only its own slice. The verdict block sits at the END of the §11
        # skeleton precisely so pure appending works.
        _tx_spec = read_skill_file(skill_root, "reference/TX_SEMANTICS.md")
        try:
            from entropy_validator import txtaxonomy as _txt
            _tx_cat = _txt.parse_tx_catalogue(_tx_spec)
        except Exception:
            _tx_cat = {}
        try:
            from entropy_validator import capability as _capmod, citations as _cits
            _forced = sorted(_capmod.probe(_cits.RepoIndex(repo)).forced_ids)
        except Exception:
            _forced = []
        _bind_ids = sorted(i for i, e in _tx_cat.items()
                           if i != "TX-GAP" and e.model == "binding")
        _cover_ids = sorted(i for i, e in _tx_cat.items()
                            if i != "TX-GAP"
                            and e.model in ("coverage", "catalogue-only"))
        if not _bind_ids and not _cover_ids:          # catalogue unreadable
            _bind_ids = sorted(i for i in _tx_cat if i != "TX-GAP")

        def _tx_spec_for(ids):
            """Spec with §10 sliced to the entries this chunk judges."""
            head = _tx_spec.split("## §10")[0]
            tail = ("## §11" + _tx_spec.split("## §11", 1)[1]
                    if "## §11" in _tx_spec else "")
            detail = extract_sections(_tx_spec, list(ids)) if ids else ""
            mid = ("## §10 Entry detail (this pass's entries)\n\n" + detail
                   + "\n\n") if detail else ""
            return head + mid + tail

        def _tx_slice_gate(chunk_ids, need_strings, want_blocks):
            """Gate one chunk: substring pre-flight, then the full validator
            filtered to this chunk's TX ids. Structural failures from the
            not-yet-written sections are ignored until the final pass."""
            def g():
                t = read_note_file(notes, "tx-semantics.md", 10**9)
                missing = [n for n in need_strings if n not in t]
                if missing:
                    return False, "tx-semantics.md is missing: " + ", ".join(missing)
                absent = [i for i in want_blocks if "### Entry " + i not in t]
                if absent:
                    return False, ("no '### Entry <id>' block for: "
                                   + ", ".join(absent)
                                   + " — write one per APPLICABLE entry "
                                     "assigned to this pass")
                if ev is None or prov is None:
                    return True, ""
                t = fill_tx_leads(t)
                res = ev.validate_txsemantics(
                    t, repo, skill_root, prov,
                    {**cfg, "module": module, "model": run_ctx.get("model") or cfg["model"],
                     "phase": run_ctx.get("phase", ""),
                     "attempt": run_ctx["attempt"]})
                mine = [f for f in res.failures
                        if f.severity == "error" and f.subject in set(chunk_ids)]
                if not mine:
                    return True, ""
                res.failures = mine
                return False, res.gate_text()
            return g

        def _mk_tx_entries(chunk_ids, label):
            def build():
                return base_messages(
                    [("reference/TX_SEMANTICS.md", _tx_spec_for(chunk_ids)),
                     (module_file, read_skill_file(skill_root, module_file)),
                     ("audit-notes/tx-semantics.md",
                      read_note_file(notes, "tx-semantics.md", cap)),
                     ("audit-notes/stack-profile.md",
                      read_note_file(notes, "stack-profile.md", cap))]
                    + _facts_inject(),
                    "Transaction-semantics pass " + label + ". The "
                    "'## Applicability' table and '## Decision inventory' are "
                    "already written in audit-notes/tx-semantics.md (injected "
                    "above) — do NOT rewrite them. Your ONLY job now is the "
                    "entry blocks for these entries: "
                    + ", ".join(chunk_ids) + ". Write one '### Entry TX-nn' "
                    "block for each of them that the Applicability table marks "
                    "'yes'; skip the ones it marks 'no'. Every key from §11 is "
                    "required; use 'none found' where nothing exists. Include a "
                    "fenced verbatim quote in the ```lang path:a-b form copied "
                    "EXACTLY from the file — the validator compares it byte for "
                    "byte against the pinned tree, so never paraphrase a comment "
                    "and never adjust a line number. "
                    "BINDING: trace where the value each check compares AGAINST "
                    "came from; a request-supplied reference (V-PSBT/V-HOST) "
                    "with no cited promotion means the check constrains nothing. "
                    "Follow each such value to EVERY consumer before concluding a "
                    "constraint is absent — parser classification, UI label, "
                    "re-derivation, display — one file:line per hop, the way the "
                    "entropy chain is resolved. A constraint may sit in a policy "
                    "object, a descriptor or a path schema inside the crypto "
                    "library; and finding A check at the first site does not end "
                    "the enquiry — ask what that check actually constrains. "
                    "COVERAGE: a branch chain must partition its set — cite any "
                    "branch that drops an item and state the economic effect. "
                    "A CLEAN verdict must cite resolving positive evidence, a "
                    "bound reference or a cited promotion, a stated domain, and "
                    "where §8 lists a residual gap, how you exclude it. "
                    "Contested choices (§15) are OBSERVATION, never DEFECT. "
                    "Where several entries share ONE root cause, say so and "
                    "point them at a single TXL lead rather than minting one per "
                    "entry. APPEND to audit-notes/tx-semantics.md with "
                    "write_note append=true — do not overwrite what is already "
                    "there. Finish: PHASE DONE.")
            return build

        def make_tx_scope():
            hint = ("The capability probe found these entries' subject matter "
                    "present in the code; they may NOT be marked 'no': "
                    + ", ".join(_forced) + ". ") if _forced else ""
            return base_messages(
                [("reference/TX_SEMANTICS.md", _tx_spec_for([])),
                 (module_file, read_skill_file(skill_root, module_file)),
                 ("audit-notes/stack-profile.md",
                  read_note_file(notes, "stack-profile.md", cap)),
                 ("audit-notes/sweeps.md", read_note_file(notes, "sweeps.md", cap))],
                "Transaction-semantics pass 1 of 4 — SCOPE ONLY. Do not judge any "
                "entry yet and do not write entry blocks. Create "
                "audit-notes/tx-semantics.md containing exactly: the "
                "'# Transaction Semantics' header line with the pinned commit "
                "supplied above, then '## Applicability', then "
                "'## Decision inventory'. " + hint +
                "The Applicability table must have a row for ALL 30 entries "
                "TX-01..TX-36. 'yes' needs a file:line citation showing the "
                "subject matter exists; 'no' needs either a citation or a "
                "literal absence claim written as 'tokens[a, b, c] — 0 hits', "
                "which the validator RE-RUNS against the tree and refuses if it "
                "hits — so choose tokens that are genuinely absent. "
                "The Decision inventory is the more important artifact: walk the "
                "signing and display code and enumerate EVERY point where the "
                "device asserts something to the user or to itself — 'verified', "
                "'is_mine', 'change', a total, a fee. For each, record what is "
                "judged, what it is judged AGAINST, that reference's provenance "
                "(V-DEVICE / V-DERIVED / V-USER / V-PSBT / V-HOST), any "
                "promotion, the domain, and a verdict. Trace each reference's "
                "ORIGIN through its assignments — a variable named "
                "'verified_path' holding a request-supplied string is V-PSBT. "
                "Finish: PHASE DONE.")

        def make_tx_final():
            return base_messages(
                [("reference/TX_SEMANTICS.md", _tx_spec_for([])),
                 ("audit-notes/tx-semantics.md",
                  read_note_file(notes, "tx-semantics.md", cap))] + _deps_inject()
                + _facts_inject(),
                "Transaction-semantics pass 4 of 4 — ASSEMBLE. The Applicability "
                "table, Decision inventory and all '### Entry' blocks are "
                "already written (injected above). Do NOT rewrite them. APPEND "
                "(write_note append=true) the remaining sections in this order: "
                "'## Defects observed' (one row per DEFECT entry, pasting that "
                "entry's §9 catalogue definition VERBATIM — the validator "
                "string-matches it, and silently repurposing an id corrupts "
                "aggregation), '## Open leads for Phase 3' (TXL-nn, never E-xx; "
                "entries sharing one root cause share one lead), "
                "'## Contested design choices' (TX-Qn observations, never "
                "defects), '## Unresolved / missing artifacts', and finally "
                "'## Verdict block' as a ```json fence. In the verdict block "
                "'applicable' must equal the set marked 'yes' in the "
                "Applicability table, and clean + defect + unverified together "
                "must equal 'applicable' exactly. Finish: PHASE DONE.")

        phases.append(("phase2c_tx_scope", make_tx_scope,
                       _tx_slice_gate([], ["## Applicability",
                                           "## Decision inventory"], [])))
        # One phase per chunk. A single chunk keeps the original name, so
        # `--start-at phase2c_tx_bind` and existing run-state keys still
        # resolve on a catalogue small enough not to split.
        _tx_limit = cfg.get("tx_chunk_max_entries", TX_CHUNK_MAX_ENTRIES)
        for _kind, _ids, _n, _word in (("bind", _bind_ids, "2", "BINDING"),
                                       ("cover", _cover_ids, "3", "COVERAGE")):
            _chunks = chunk_tx_ids(_ids, _tx_limit)
            for _i, _chunk in enumerate(_chunks, 1):
                _suffix = "" if len(_chunks) == 1 else str(_i)
                if _suffix:
                    _label = (f"{_n}.{_i} of 4 — {_word} entries, part "
                              f"{_i} of {len(_chunks)}")
                else:
                    _label = f"{_n} of 4 — {_word} entries"
                phases.append((f"phase2c_tx_{_kind}{_suffix}",
                               _mk_tx_entries(_chunk, _label),
                               _tx_slice_gate(_chunk,
                                              ["## Applicability"], [])))
        phases.append(("phase2c_tx_final", make_tx_final, gate_txsemantics))

    phases.append((
        "phase3_deepdives",
        lambda: base_messages(
            [("reference/FINDING_TEMPLATE.md", read_skill_file(skill_root, "reference/FINDING_TEMPLATE.md")),
             (module_file, read_skill_file(skill_root, module_file)),
             ("audit-notes/sweeps.md", read_note_file(notes, "sweeps.md", cap)),
             ("audit-notes/stack-profile.md", read_note_file(notes, "stack-profile.md", cap))] +
            _deps_inject() +
            ([("audit-notes/entropy.md", read_note_file(notes, "entropy.md", cap))]
             if (notes / "entropy.md").exists() else []) +
            ([("audit-notes/tx-semantics.md",
               read_note_file(notes, "tx-semantics.md", cap))]
             if (notes / "tx-semantics.md").exists() else []) +
            _facts_inject(),
            "Execute Phase 3 (Deep dives) EXACTLY: for EVERY lead in sweeps.md, every open "
            "lead (E-xx) in entropy.md, AND every open lead (TXL-xx) in tx-semantics.md, "
            "open the file, trace across "
            "files, confirm or deny. Confirmed -> append a full finding to audit-notes/findings.md using the "
            "template — fill **Attacker:** and **Impact:** FIRST and keep the severity at or below the "
            "ceiling they allow (the gate rejects anything above it); for a timing claim fill the three "
            "side-channel lines; for a Medium+ 'no check' claim open every caller, the next consumer and "
            "(for build claims) the release build script BEFORE writing it, and cite them in "
            "**Follow-through:**; if your own Layer below names a defence that stops the attack, lower "
            "the severity or add **Why it still lands:** with file:line. When a finding originates from an entropy lead, cite its "
            "E-id and FM-* id in the Root cause, and when it originates from a transaction-semantics lead, "
            "cite its TXL-id and TX-nn id. Denied -> one denial line appended to sweeps.md. Unresolved "
            "-> UNVERIFIED finding naming the missing artifact. Finish: PHASE DONE."),
        gate_findings))

    # umbrella family phases (generated)
    if cfg["umbrella"]:
        principles = read_skill_file(skill_root, "reference/PRINCIPLES.md")
        sweeps_doc = read_skill_file(skill_root, "reference/REGEX_SWEEPS.md")
        wild_doc = read_skill_file(skill_root, "reference/WILD_DEFECTS.md") if cfg["wild_defects"] else ""
        wild_names = target_repo_names(repo, prov.origin if prov else None, cfg["wild_defects_exclude"])
        for fam in cfg["umbrella_families"]:
            ids = UMBRELLA_FAMILIES[fam]
            fam_principles = extract_sections(principles, ids)
            fam_sweeps = extract_sections(sweeps_doc, [i.replace("P", "SW") for i in ids])
            fam_wild = wild_defects_for(wild_doc, ids, wild_names) if wild_doc else ""
            fname = f"umbrella-{fam}.md"

            def make_umbrella(fam=fam, ids=ids, fp=fam_principles, fs=fam_sweeps, fw=fam_wild, fname=fname):
                return base_messages(
                    [(f"principles for {fam}", fp),
                     (f"sweep recipes for {fam}", fs)]
                    + ([(f"defects seen in the wild for {fam} (shapes to look for; never evidence about this repo)", fw)]
                       if fw else [])
                    + [("audit-notes/stack-profile.md", read_note_file(notes, "stack-profile.md", cap))]
                    + _facts_inject(),
                    f"UMBRELLA CHECK — independent redundant pass for family {fam} ({', '.join(ids)}). "
                    f"You do NOT trust any prior audit output. Independently hunt violations of your assigned "
                    f"principles across the WHOLE repo (external/, third_party/, submodules included) using the "
                    f"injected sweep recipes, reading every candidate file fully. Write audit-notes/{fname} via "
                    f"write_note: one section per finding (severity, principle, location, evidence quote, trace, "
                    f"root cause, remediation) OR 'nothing found' PLUS the list of greps run and files read, so "
                    f"silence is auditable. Every finding carries '- **Attacker:**' and '- **Impact:**' "
                    f"(one word each from the FINDING_TEMPLATE 'Severity ceiling' tables: Attacker = "
                    f"remote | input | supply-chain | physical | lab | user-error | code-exec | "
                    f"build-change; Impact = theft | key-exposure | forgery | misdirect | dos | info-leak | "
                    f"hardening) and its severity may not exceed the ceiling they allow — code-exec and "
                    f"build-change are Info, dos/info-leak/hardening and lab-only attacks at most Low, "
                    f"UNVERIFIED at most Low, and the segwit input-amount/fee attack is always "
                    f"'theft'. A timing claim about a comparison also names '**Secret operand:**', "
                    f"'**Attacker operand:**' and '**Adaptive:** yes|no'; two values the user just typed "
                    f"have no secret operand. A Medium+ 'no check' claim carries '**Follow-through:** "
                    f"callers: <file:line> ; consumer: <file:line>' (plus '; release build: <file:line>' "
                    f"for build/config claims).\n"
                    f"If a finding rests on RUNNING something (run_shell, a library probe), it must show a "
                    f"NEGATIVE CONTROL: an input that MUST trigger the behaviour you claim is missing, and "
                    f"the output proving it did. Quote both commands and both outputs. A test that passes "
                    f"proves nothing until you have seen the same test fail. An umbrella pass once probed "
                    f"embit and reported 'BIP39 checksum NOT validated — verified empirically'; its "
                    f"'invalid' mnemonic happened to carry a VALID checksum, the library was validating "
                    f"correctly all along, and that unchecked result overturned a correct finding in the "
                    f"final report. Without a control, state the claim as UNVERIFIED instead.\n"
                    f"Finish: PHASE DONE.")

            def make_gate(fname=fname):
                def g():
                    t = read_note_file(notes, fname, 10**9)
                    return ("(does not exist" not in t and len(t) > 200), \
                           f"audit-notes/{fname} must exist with real content"
                return g

            phases.append((f"phase4_umbrella_{fam}", make_umbrella, make_gate()))

    # A repair started in a fresh conversation, for a phase whose brief and
    # history leave no room to work in. shieldsigner's report brief alone was
    # ~426k chars (every note, capped) -- none of it trimmable -- and with a
    # 180 KB report written, three attempts in a row overflowed the 196k
    # window mid-repair. The gate's error list is self-contained (each item
    # quotes the line to edit), so the repair needs the rules and the file.
    repair_briefs = {
        "phase5_report": lambda: base_messages(
            [("reference/FINDING_TEMPLATE.md", read_skill_file(skill_root, "reference/FINDING_TEMPLATE.md")),
             ("SKILL.md (DoD + severity floors)", read_skill_file(skill_root, "SKILL.md"))],
            "REPORT REPAIR. audit-notes/report.md was written earlier in this phase from the "
            "audit notes; that conversation ran out of context, so this is a new one. The report "
            "failed its gate as listed in the next message. Do NOT rewrite it: fix only the "
            "listed items with edit_note. read_note report.md with start_line/end_line around "
            "an item to see it in place, and read_note any other note you need for a fix "
            "(findings.md, entropy.md, tx-semantics.md, sweeps.md, stack-profile.md, "
            "umbrella-U-*.md). Finish: PHASE DONE."),
    }

    phases.append((
        "phase5_report",
        lambda: base_messages(
            [("reference/FINDING_TEMPLATE.md", read_skill_file(skill_root, "reference/FINDING_TEMPLATE.md")),
             ("SKILL.md (DoD + severity floors)", read_skill_file(skill_root, "SKILL.md")),
             ("audit-notes/stack-profile.md", read_note_file(notes, "stack-profile.md", cap)),
             ("audit-notes/sweeps.md", read_note_file(notes, "sweeps.md", cap)),
             ("audit-notes/findings.md", read_note_file(notes, "findings.md", cap))] +
            ([("audit-notes/entropy.md", read_note_file(notes, "entropy.md",
               int(cfg["entropy_inject_max_chars"])))]
             if (notes / "entropy.md").exists() else []) +
            ([("audit-notes/tx-semantics.md", read_note_file(
               notes, "tx-semantics.md",
               int(cfg["txsemantics_inject_max_chars"])))]
             if (notes / "tx-semantics.md").exists() else []) +
            ([("audit-notes/scope-gaps.md", read_note_file(notes, "scope-gaps.md", cap))]
             if (notes / "scope-gaps.md").exists() else []) +
            [(f"audit-notes/umbrella-{fam}.md", read_note_file(notes, f"umbrella-{fam}.md",
              int(cfg["report_umbrella_max_chars"])))
             for fam in cfg["umbrella_families"] if cfg["umbrella"]] +
            _facts_inject(),
              (f"The target has no git history; the pinned tree hash for this run is "
               f"{prov.sha} (newest file {prov.date}) — use it verbatim in the report "
               f"header's Commit field and describe it as a content-hash pin of the "
               f"source tree, not a commit. "
               if prov is not None and "no-git-history" in prov.exemptions else
              (f"The pinned commit for this run is {prov.sha} ({prov.date}"
               + (f", origin {prov.origin}" if prov.origin else "")
               + ") — use it verbatim in the report header. "
               if prov is not None else "")) +
            "Every quote and citation in the report is machine-checked against the "
            "pinned tree. "
            "Execute Phase 4 (Report) EXACTLY: merge umbrella findings (dedupe by root cause; note independent "
            "rediscoveries; INVESTIGATE contradictions; umbrella files are capped here — use read_note for any "
            "section you need in full), assign severities — every finding, U-* umbrella ones included, "
            "carries **Attacker:** and **Impact:** and stays at or below their ceiling (the gate rejects "
            "it otherwise; see FINDING_TEMPLATE 'Severity ceiling') — and carry forward each finding's "
            "side-channel lines, **Follow-through:** and **Why it still lands:** fields. Every DEFECT in "
            "tx-semantics.md keeps its DEFECT label in the report's TX table and names its finding, says "
            "'remains open: <why>, file:line', or says 'DENIED — <the code that performs the check>, "
            "file:line'; never relabel it CLEAN or N/A because some code was not found. Apply the consistency "
            "rule (no positives contradicting findings). If 'audit-notes/scope-gaps.md' is injected, reproduce "
            "it VERBATIM as a '## Scope gaps / platform caveats' section immediately after the report header "
            "(before the Summary table) — it records code this run could not see. Then "
            "write the Critical 10 table verbatim. If 'audit-notes/entropy.md' is injected, write a "
            "'## Entropy source analysis (M/O/A/T)' section immediately after the Critical 10 table, per the "
            "FINDING_TEMPLATE block: the four-layer table (determinism, draw event, adversary access, "
            "detection, tolerance), the survivability verdict, both resolved chains, the mixing summary, the "
            "deterministic sources, and the self-test posture. RECONCILE it against umbrella-U-B.md — that "
            "pass re-derived the entropy chain independently, so any contradiction must be investigated and "
            "stated, never silently resolved. entropy.md is capped here; use read_note for the full file. "
            "RFC6979/BIP32 determinism is correct — do not report it as a defect. "
            "If 'audit-notes/tx-semantics.md' is injected, write a '## Transaction semantics' section "
            "immediately after the entropy section, per the FINDING_TEMPLATE block: the per-entry verdict "
            "table, the unbound decisions (a check whose reference is request-supplied and unpromoted "
            "constrains nothing), the coverage gaps (any output class that leaves the accounting domain), "
            "and the contested design choices as OBSERVATIONS. A CLEAN verdict carried into the report must "
            "still cite its positive evidence; do not upgrade an UNVERIFIED to CLEAN when merging. "
            "Then write a '## Strengths' section with '### Design' and "
            "'### Implementation' subsections, per the FINDING_TEMPLATE block. This is "
            "not optional and not flattery: it carries the same evidentiary bar as a "
            "finding, and the material already exists. Every CLEAN verdict in "
            "tx-semantics.md has been made to prove itself — cited evidence, a bound "
            "reference, a total domain — and every finding you resolved as DENIED / "
            "MITIGATED / BY DESIGN is a positive result. A design strength removes a "
            "class of attack so the implementation never has to get it right; an "
            "implementation strength is a site where the code does the right thing and "
            "getting it wrong is the usual failure, and it REQUIRES a file:line. Every "
            "entry says what would be worse without it. Never claim a strength at a site "
            "a Medium-or-higher finding cites. Then write the coverage "
            "statement for all 26 principles with evidence per 'applied', and under it "
            "an '### Untraced code' list: every file or component the audit could not "
            "trace by reading (a language, generated or minified code, a binary, missing "
            "source), each with its path and why -- gather them from the notes -- or the "
            "line 'None.' Output: audit-notes/report.md via "
            "write_note, per the FINDING_TEMPLATE report format. Finish: PHASE DONE."),
        gate_report))

    # phase6_freeform: the audit the model plans itself (freeform.py)
    def _freeform_pin() -> str:
        if prov is None:
            return "The tree is a read-only snapshot."
        if "no-git-history" in prov.exemptions:
            return (f"The tree has no git history; it is pinned by content hash "
                    f"{prov.sha}.")
        return f"The tree is pinned at commit {prov.sha} ({prov.date})."

    _EXPLORE_TEXT_LINE = ("\n- explore(tasks=[...]) — delegate focused investigations "
                          "to sub-agents, run in parallel; returns their reports as "
                          "text (explore(task) for one)")

    # phase7_blind's tree: a comment-blind copy, built when the phase starts,
    # and its own shell container holding only that copy (no notes mounted:
    # they quote the comments the pass must not see)
    blind_state = {"repo": None, "sandbox": None}
    _blind_lock = threading.Lock()

    def _use_blind_tree(tb):
        with _blind_lock:
            if blind_state["repo"] is None:
                root = Path(cfg.get("blind_cache_dir")
                            or notesdir.cache_dir(notes, repo)).expanduser()
                dest = root / run_id
                if root.is_dir():
                    # The harness's own copies for earlier run ids: stale —
                    # but only past a TTL. A second audit of the same repo may
                    # be mid-blind-pass right now; deleting its tree under it
                    # corrupts that run, and _blind_lock only serializes this
                    # process.
                    ttl = float(cfg.get("blind_cache_ttl_hours", 72)) * 3600
                    now = time.time()
                    for old in root.iterdir():
                        if old.name in (run_id, f".{run_id}.json",
                                        f"{run_id}.no-notes"):
                            continue
                        try:
                            if now - old.stat().st_mtime < ttl:
                                continue
                        except OSError:
                            continue
                        if old.is_dir():
                            shutil.rmtree(old, ignore_errors=True)
                        else:
                            old.unlink(missing_ok=True)
                # copied, not hard-linked: an editor writing the target in
                # place must not change the copy under a running pass
                decomment.blind_tree(repo, dest, link=False, log=print)
                blind_state["repo"] = dest.resolve()
                if tb.sandbox is not None:
                    empty = root / f"{run_id}.no-notes"
                    empty.mkdir(parents=True, exist_ok=True)
                    blind_state["sandbox"] = sandbox.ShellSandbox(
                        tb.sandbox.engine, dest, empty, cfg)
        tb.repo = blind_state["repo"]
        tb._file_cache = None
        tb.sandbox = blind_state["sandbox"]

    def make_pass(p):
        def build():
            sys_content = freeform.system_prompt(p) + _nearmiss_rule() + (
                "\n\n" + TEXT_TOOL_INSTRUCTIONS + _EXPLORE_TEXT_LINE
                + _nearmiss_text_line()
                if cfg["tool_mode"] == "text" else "")
            task_text = freeform.task(_freeform_pin(), int(cfg[f"{p.key}_explorers"]), p)
            print(f"  task: {task_text.splitlines()[0][:110]}")
            user = (f"===== TARGET REPO =====\n{repo}\n{hint}\n"
                    + injection.brief_block(inj_scan)
                    + f"\n===== YOUR TASK =====\n{task_text}\n")
            return [{"role": "system", "content": sys_content},
                    {"role": "user", "content": user}]
        return build

    def gate_pass(p):
        def gate():
            t = read_note_file(notes, p.report, 10**9)
            ok, why = freeform.check_structure(t, p)
            if not ok:
                return False, why
            if ev is not None and prov is not None:
                # the blind pass quoted the blind copy; its lines are the
                # original's, its comments are not
                tree = (blind_state["repo"] or repo) if p.blind else repo
                res = ev.validate_freeform(
                    t, tree, prov, {**cfg, "notes_dir": str(notes)},
                    artifact=p.report, record_name=f"{p.key}-validation.json")
                ev.write_record(res, notes / f"{p.key}-validation.json")
                if not res.ok:
                    return False, res.gate_text()
            return True, ""
        return gate

    for _p in freeform.PASSES:
        if cfg[f"{_p.key}_phase"]:
            phases.append((_p.phase, make_pass(_p), gate_pass(_p)))

    # phase selection
    names = [p[0] for p in phases]
    full_phase_names = list(names)
    if args.only:
        phases = [p for p in phases if p[0] == args.only]
        if not phases:
            raise SystemExit(f"no such phase: {args.only}; have {names}")
    elif args.start_at:
        if args.start_at not in names:
            raise SystemExit(f"no such phase: {args.start_at}; have {names}")
        phases = phases[names.index(args.start_at):]

    # ---- run identity / fingerprint -------------------------------------
    # A "run" = one target repo state + one audit configuration. Interrupted
    # runs resumed with --start-at share the fingerprint of the original
    # invocation, so their stats MERGE into the same run entry instead of
    # overwriting it; a different repo/config gets its own entry, so stats
    # from different targets can never be silently mixed.
    def _git_ref(r: Path) -> str:
        try:
            from entropy_validator import gitsafe
            p = subprocess.run(gitsafe.cmd(r, "rev-parse", "HEAD"), env=gitsafe.env(),
                               capture_output=True, text=True, timeout=10)
            if p.returncode == 0:
                return p.stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            pass
        return ""

    repo_label = repo.name
    # the pinned provenance sha replaces the ad-hoc rev-parse; date/origin
    # stay OUT of the fingerprint so run ids stay stable
    git_ref = prov.sha if prov is not None else _git_ref(repo)
    fingerprint = {
        "repo_name": repo_label,
        "git_head": git_ref,
        "module": module,
        "umbrella": bool(cfg["umbrella"]),
        "umbrella_families": list(cfg["umbrella_families"]) if cfg["umbrella"] else [],
        "phase_plan": full_phase_names,
        "model": cfg["model"],
        "skill_root": str(skill_root),
        "notes_dirname": cfg["notes_dirname"],
    }
    if cfg.get("comment_blind"):
        fingerprint["comment_blind"] = True     # absent otherwise: old ids hold
    canonical = json.dumps(fingerprint, sort_keys=True)
    import hashlib
    fp_sha = hashlib.sha256(canonical.encode()).hexdigest()[:8]
    if args.force_run_id:
        run_id = args.force_run_id
        print(f"[run] forced run id: {run_id}")
    else:
        run_id = f"{repo_label}-{time.strftime('%Y%m%d')}-{fp_sha}"
    stats_path = notes / "harness-stats.json"
    state_path = notes / "harness-run-state.json"
    harness_ver = Path(__file__).stat().st_mtime

    def _load_json(p: Path):
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    state = _load_json(state_path)
    if args.resume and (args.start_at or args.only):
        raise SystemExit("--resume picks the phases itself; drop --start-at/--only")
    if args.resume and not (state and state.get("phases_completed")):
        raise SystemExit(f"--resume: no completed phases recorded in {state_path}")
    # A fresh full run starts its own near-miss record; an earlier run's leads
    # (perhaps on another commit) are kept aside, not merged in or deleted.
    _nm_old = notes / nearmiss.JSONL
    if _nm_old.exists() and not (args.resume or args.start_at or args.only):
        _nm_aside = _nm_old.with_name(
            f"dismissed-leads.{time.strftime('%Y%m%d-%H%M%S')}.jsonl")
        _nm_old.rename(_nm_aside)
        print(f"[near-misses] earlier leads kept as {_nm_aside.name}")
    if (args.start_at or args.only or args.resume) and state and not args.force_run_id:
        if state.get("run_id") != run_id:
            print(f"[resume] WARNING: this invocation's fingerprint does not match the "
                  f"previous run that wrote {state_path.name}")
            print(f"[resume]   previous: {state.get('run_id')}")
            print(f"[resume]   current : {run_id}")
            diffs = [k for k in sorted(set(fingerprint) | set(state.get('fingerprint', {})))
                     if fingerprint.get(k) != state.get('fingerprint', {}).get(k)]
            if diffs:
                print(f"[resume]   differing field(s): {', '.join(diffs)}")
            print(f"[resume] Resuming would mix phases from two different configurations. "
                  f"If you are SURE the notes on disk belong to this configuration, re-run "
                  f"with --force-run-id {state.get('run_id')}")
            raise SystemExit(2)
        done = state.get("phases_completed", [])
        start_name = args.only or args.start_at or full_phase_names[0]
        expected = full_phase_names[:full_phase_names.index(start_name)]
        missing = [p for p in expected if p not in done]
        if args.resume:
            pass
        elif missing:
            print(f"[resume] note: per {state_path.name}, these earlier phases never "
                  f"completed: {', '.join(missing)} — their notes may be missing/stale.")
        else:
            print(f"[resume] run {run_id}: all {len(done)} earlier phase(s) complete; "
                  f"resuming at {start_name}.")
    elif not (args.start_at or args.only):
        if state and state.get("run_id") != run_id and state.get("phases_completed"):
            print(f"[run] NOTE: {state_path.name} belongs to a different run "
                  f"({state.get('run_id')}). This full run starts fresh and will "
                  f"overwrite the notes; its stats are kept under a separate run id.")

    resume_done = []
    if args.resume:
        resume_done = [n for n in names if n in set(state.get("phases_completed", []))]
        left = [n for n in names if n not in resume_done]
        if not left:
            raise SystemExit(f"--resume: run {run_id} has completed every phase")
        print(f"[resume] run {run_id}: {len(resume_done)} phase(s) done; "
              f"running {len(left)}: {', '.join(left)}")
        phases = [p for p in phases if p[0] in left]

    _pause_key = pause.install()
    print(f"Target repo : {target_repo}"
          + (f"  (audited as its comment-blind copy {repo})" if blind_repo else ""))
    print(f"Notes dir   : {notes}")
    print(f"Model       : {cfg['model']} @ {cfg['base_url']}")
    print(f"Sampling    : {_sampling_str(cfg)}")
    print("Target text : " + ("ASCII only -- other characters reach the model as <non-ASCII:N>"
                              if cfg.get("tool_output_ascii", True) else
                              "UNICODE -- non-English text reaches the model unmasked "
                              "(tool_output_ascii false)"))
    _pb = prompt_budget_tokens(cfg)     # raises before any request if unsatisfiable
    if cfg.get("min_reply_tokens"):
        _pbc = prompt_budget_tokens(cfg, calibrated=True)
        print(f"Context     : {int(cfg['context_tokens']):,} tokens; prompt guard at "
              f"~{_pb // 1000}k, ~{_pbc // 1000}k once the server's token counts "
              f"calibrate it (replies keep at least {int(cfg['min_reply_tokens']):,}, "
              f"up to {int(cfg.get('max_tokens') or 0):,})")
    else:
        print(f"Context     : {int(cfg['context_tokens']):,} tokens; prompt guard at "
              f"~{_pb // 1000}k (reply reserve {int(cfg.get('max_tokens') or 0):,}), "
              f"trims to ~{int(_pb * float(cfg.get('context_trim_target', 0.6))) // 1000}k")
    if _pause_key:
        print(f"Pause       : {_pause_key} to pause/resume between steps "
              f"(Ctrl+C still aborts)")
    # A model that is not resident turns every phase into a JIT-load
    # abort on a 15s backoff; check once instead.
    if pooled:
        for b in backends:
            print(f"Backend     : {b.describe()} @ {b.cfg.get('base_url')}")
    if not args.no_model_preflight:
        for b in backends:
            if b.load:
                # loaded on demand, by the phase that needs it
                if not _lms_cli():
                    raise SystemExit(f"[model] backend {b.name} has `load`, which needs "
                                     f"the LM Studio `lms` CLI; it was not found")
                continue
            preflight_model(b.cfg)
    print(f"Run id      : {run_id}")
    if cfg.get("injection_scan", True):
        t0 = time.time()
        # In the run's container when there is one: nothing operates on the
        # target in the host OS. The host walk is the fallback when no engine
        # is running, and the line below says which ran.
        where = "host"
        if toolbox.sandbox is not None:
            try:
                inj_scan = toolbox.sandbox.scan_injection()
                where = "container"
            except sandbox.SandboxError as e:
                print(f"[injection] container scan failed ({e}); scanning on the host")
                inj_scan = injection.scan_repo(toolbox)
        else:
            inj_scan = injection.scan_repo(toolbox)
        injection.save(notes, inj_scan)
        c = inj_scan["counts"]
        print(f"Inj. scan   : {inj_scan['files_scanned']} files in {time.time() - t0:.1f}s, "
              f"in the {where} -- "
              f"{c.get('high', 0)} high, {c.get('medium', 0)} medium, {c.get('low', 0)} low "
              f"(audit-notes/injection-scan.json)")
        for h in [h for h in inj_scan["hits"] if h["severity"] == "high"][:10]:
            print(f"   ! {h['file']}:{h['line']}  {h['category']}")
        # A run config's model_screen changes only the keys it names.
        ms_conf = {**DEFAULTS["model_screen"], **(cfg.get("model_screen") or {})}
        if ms_conf.get("enabled"):
            # On by default: a model reads every window of the target's prose
            # for text aimed at AI reviewers (harness/model_screen.py). Its hits
            # join the scan above; a failure is reported, never silent.
            ms = model_screen.run_for_audit(
                ms_conf, toolbox, inj_scan,
                audit_cfg=backends[0].cfg if pooled else cfg)
            injection.save(notes, inj_scan)
            (notes / "model-screen.json").write_text(json.dumps(
                {**model_screen.summary(ms), "hit_list": model_screen.scan_hits(ms)},
                indent=1, ensure_ascii=False), encoding="utf-8")
            if "error" not in ms:
                s1 = ms.get("stage1") or {}
                unj = s1.get("unjudged", 0)
                print(f"Model screen: {ms['windows_screened']} windows in {ms['secs']:.0f}s -- "
                      f"{len(ms['hits'])} flagged (audit-notes/model-screen.json)"
                      + (f" -- WARNING: {unj} window(s) could not be judged"
                         f" ({(s1.get('errors') or ['no error recorded'])[0][:200]})"
                         if unj else ""))
            else:
                # The comment above promises "a failure is reported, never
                # silent" — the module's own print does not cover every
                # failure path, so print here too.
                print(f"Model screen: FAILED ({ms['error']}) — the prose "
                      f"screen did not run; the code-driven injection scan "
                      f"above still did (audit-notes/model-screen.json)")
    else:
        inj_scan = None
        print("Inj. scan   : disabled (injection_scan false)")
    print(f"Phases      : {[p[0] for p in phases]}\n")

    resume_cmd = (f'python "{Path(__file__).resolve()}" --config "{cpath.resolve()}" '
                  f"--repo \"{target_repo}\"")
    if args.module:
        resume_cmd += f" --module {args.module}"
    if args.no_umbrella:
        resume_cmd += " --no-umbrella"

    def _resume_hint(phase):
        # In a pool, phases after `phase` may already be done; --start-at
        # would run them again.
        return f"{resume_cmd} --resume" if pooled else f"{resume_cmd} --start-at {phase}"

    def _first_unfinished(sched, fns, stats, fallback):
        return next((n for n in fns if n not in stats
                     and (sched is None or n not in sched.done)), fallback)

    # ---- the pool: one client per backend slot, shared run totals ----------
    base_toolbox = toolbox
    run_usage = RunUsage()
    phase_fns = {n: (bm, g) for n, bm, g in phases}
    phase_overrides = cfg.get("phase_categories") or None
    phase_overrides, _ff_note = phasepool.freeform_fallback(
        backends, list(phase_fns), phase_overrides)
    if _ff_note:
        print(f"[pool] {_ff_note}")
    try:
        phasepool.check_coverage(backends, list(phase_fns), phase_overrides)
    except ValueError as e:
        raise SystemExit(f"[config] backends: {e}")
    # Two phases redrawing one spinner line garble it; the per-phase lines
    # still print.
    Spinner.enabled = sum(b.slots for b in backends) == 1
    _clients, _clients_lock = {}, threading.Lock()

    def slot_client(backend, slot):
        with _clients_lock:
            c = _clients.get((backend.name, slot))
            if c is None:
                c = client if not pooled else ChatClient(backend.cfg)
                c.shared = run_usage
                if backend.load:
                    # a model lost mid-phase comes back with its own context
                    def _reload(_cfg, b=backend):
                        _RESIDENT.pop(b.device, None)
                        try:
                            ensure_resident(b, backends)
                            return True
                        except RuntimeError as e:
                            print(f"  [api] {e}")
                            return False
                    c.reload_hook = _reload
                _clients[(backend.name, slot)] = c
            return c

    all_stats = {}
    current_phase = phases[0][0] if phases else "phase0_recon"
    fatal_error = None
    interrupted = False
    sched = None
    wall_t0 = time.time()
    try:
        # One phase, start to finish, on the backend the scheduler chose. Its
        # own client (per backend slot, so learned quirks like a refused
        # sampler param carry over) and its own ToolBox copy (call counters and
        # the repeat cache are per conversation; the sandbox is shared).
        def make_explorer(name, lead_tb, client, log, explorer_stats,
                          p=freeform.FREEFORM, backend=None):
            """explore for an independent pass: sub-conversations with fresh
            contexts and the read-only tools, run inside the tool call -- up to
            `<key>_explorer_parallel` at once, capped at the backend's slots.
            Each sub-agent has its own client (the lead's is busy waiting), so
            they fill the server slots the lead leaves idle; the KV budget is
            per server, so they still queue when memory is short. They inherit
            the lead's tree and sandbox (the blind copy, for the blind pass)."""
            sub_tools = [x for x in TOOLS
                         if x["function"]["name"] in freeform.EXPLORER_TOOL_NAMES
                         ] + _nearmiss_tools()
            slots = backend.slots if backend is not None else 1
            parallel = max(1, min(int(cfg.get(f"{p.key}_explorer_parallel", 1)), slots))
            issued = [0]
            lock = threading.Lock()

            class _LockedLog:
                def write(self, s):
                    with lock:
                        log.write(s)

            slog = _LockedLog()

            def _client():
                c = ChatClient(client.cfg)
                # what the lead's client has learned about this server
                c._drop_params = set(getattr(client, "_drop_params", set()))
                c._wrap_params = set(getattr(client, "_wrap_params", set()))
                c._native_failed = getattr(client, "_native_failed", False)
                c._no_stream = getattr(client, "_no_stream", False)
                c.shared = getattr(client, "shared", None)
                c.tools = sub_tools
                return c

            def _one(k, limit, task_text):
                sub = copy.copy(lead_tb)
                sub.allowed_tools = freeform.EXPLORER_TOOL_NAMES | (
                    {nearmiss.TOOL_NAME} if sub.nearmiss_enabled else set())
                sub.phase_name = f"{name}/explore-{k}"
                sub.explorer = None
                sub.calls = 0
                sub._last_call, sub._repeats = (None, ""), 0
                sys_e = freeform.explorer_system_prompt(p) + _nearmiss_rule() + (
                    "\n\n" + TEXT_TOOL_INSTRUCTIONS + _nearmiss_text_line()
                    if cfg["tool_mode"] == "text" else "")
                msgs = [{"role": "system", "content": sys_e},
                        {"role": "user", "content":
                            freeform.explorer_task(task_text, _freeform_pin(), p)}]
                print(f"  [{name}] explore {k}/{limit}: "
                      f"{task_text.strip().splitlines()[0][:100]}")
                slog.write(json.dumps({"role": "explore", "n": k, "task": task_text}) + "\n")
                c = _client()
                c.phase_label = f"{name}/explore-{k}"
                final, st = run_conversation(
                    c, sub, msgs, f"{name}/explore-{k}", slog,
                    max_calls=int(cfg[f"{p.key}_explorer_tool_calls"]),
                    explorer=True)
                with lock:
                    explorer_stats.append(st)
                text = re.sub(r"(?i)\bPHASE DONE\b", "", final or "").strip()
                cap = freeform.EXPLORER_RESULT_MAX_CHARS
                if len(text) > cap:
                    text = text[:cap] + "\n[... explorer report truncated ...]"
                print(f"  [{name}] explore {k} done: {st.get('tool_calls', 0)} tool "
                      f"calls, {len(text):,} chars back")
                return (f"[explorer {k} report -- {st.get('tool_calls', 0)} tool calls; "
                        f"its findings are leads to verify]\n"
                        + (text or "(the explorer returned nothing)"))

            def _explore(tasks):
                limit = int(cfg[f"{p.key}_explorers"])
                with lock:
                    n = max(0, min(len(tasks), limit - issued[0]))
                    first = issued[0] + 1
                    issued[0] += n
                if n == 0:
                    return (f"REFUSED: all {limit} sub-agents for this phase are "
                            f"used; continue the investigation yourself")
                jobs = [(first + i, t) for i, t in enumerate(tasks[:n])]
                if len(jobs) > 1:
                    print(f"  [{name}] explore: {len(jobs)} sub-agents, "
                          f"{min(parallel, len(jobs))} at a time")
                results = {}
                fatal = []

                def run(job):
                    k, t = job
                    try:
                        results[k] = _one(k, limit, t)
                    except (BudgetExceeded, FatalAPIError) as e:
                        fatal.append(e)
                    except Exception as e:     # one failed sub-agent is a report, not a crash
                        results[k] = (f"[explorer {k} failed: {type(e).__name__}: "
                                      f"{str(e)[:300]}]")

                if parallel == 1 or len(jobs) == 1:
                    for job in jobs:
                        run(job)
                        if fatal:
                            break
                else:
                    with concurrent.futures.ThreadPoolExecutor(
                            max_workers=min(parallel, len(jobs))) as ex:
                        list(ex.map(run, jobs))
                if fatal:
                    raise fatal[0]
                out = [results[k] for k, _t in jobs if k in results]
                if len(tasks) > n:
                    out.append(f"REFUSED: {len(tasks) - n} task(s) not started -- the "
                               f"phase's {limit} sub-agents are used")
                return "\n\n".join(out)
            return _explore

        def run_phase(name, backend, slot):
            nonlocal module, module_file
            build_messages, gate = phase_fns[name]
            ensure_resident(backend, backends)
            client = slot_client(backend, slot)
            toolbox = copy.copy(base_toolbox)
            toolbox._last_call, toolbox._repeats = (None, ""), 0
            toolbox.phase_name = name
            toolbox.nearmiss_enabled = bool(cfg.get("near_misses", True))
            client.phase_label = name
            client.req_count = 0
            client.last_note = ""
            print(f"=== {name} ===" + (f"  [{backend.name}]" if pooled else ""))
            log_path = log_dir / f"{name}.jsonl"
            # the client is per slot and outlives the phase: the free-form
            # pass's tool list must not stay on it
            client.tools = (TOOLS + _nearmiss_tools()) if _nearmiss_tools() else None
            explorer_stats = []
            with open(log_path, "w", encoding="utf-8") as _raw_log:
                # The lead conversation and the explorer threads write this
                # file concurrently; without a shared lock their long JSON
                # lines interleave and corrupt the transcript.
                _log_lock = threading.Lock()

                class _PhaseLog:
                    def write(self, s):
                        with _log_lock:
                            _raw_log.write(s)
                log = _PhaseLog()
                messages = build_messages()
                log.write(json.dumps({"role": "init", "chars": sum(len(m["content"]) for m in messages)}) + "\n")
                own = freeform.BY_PHASE.get(name)
                if own is not None:
                    toolbox.own_pass = own
                    if own.blind:
                        _use_blind_tree(toolbox)
                    client.tools = TOOLS + [freeform.EXPLORE_TOOL] + _nearmiss_tools()
                    toolbox.explorer = make_explorer(name, toolbox, client, log,
                                                     explorer_stats, own, backend)
                toolbox.calls = 0
                t0 = time.time()
                merged = {"requests": 0, "prompt_tokens": 0, "completion_tokens": 0,
                          "cached_tokens": 0, "reasoning_tokens": 0,
                          "max_prompt_chars": 0, "tool_calls": 0, "context_trims": 0}
                # Jade's report gate went 27 -> 14 -> 4 -> 1 errors and
                # stopped one attempt short of clean. It was converging,
                # not stuck; the no-progress breaker already handles the
                # case where an attempt changes nothing.
                if name.startswith(("phase2b_", "phase2c_")):
                    max_repairs = int(cfg.get("entropy_gate_retries",
                                              cfg["gate_retries"]))
                elif name == "phase5_report":
                    max_repairs = int(cfg.get("report_gate_retries",
                                              cfg["gate_retries"]))
                elif name in freeform.BY_PHASE:
                    max_repairs = int(cfg.get(
                        f"{freeform.BY_PHASE[name].key}_gate_retries",
                        cfg["gate_retries"]))
                else:
                    max_repairs = int(cfg["gate_retries"])
                prev_why = None
                for attempt in range(max_repairs + 1):
                    # Each attempt gets its own tool budget: the cap check in
                    # run_conversation is absolute against toolbox.calls, so
                    # without this reset a repair that starts after attempt 0
                    # burned the phase's calls begins in note-tools-only mode
                    # and cannot re-read a file to fix the citation it was
                    # told to fix — the gate then fails on retries that would
                    # otherwise converge.
                    toolbox.calls = 0
                    final, st = run_conversation(client, toolbox, messages, name, log)
                    convs = [st]
                    own_p = freeform.BY_PHASE.get(name)
                    if own_p is not None and attempt == 0:
                        need = min(int(cfg.get(f"{own_p.key}_min_explorers", 0)),
                                   int(cfg[f"{own_p.key}_explorers"]))
                        if len(explorer_stats) < need:
                            print(f"  [{name}] finished after {len(explorer_stats)} "
                                  f"explore call(s); sending it back once for depth "
                                  f"(min {need})")
                            nudge = freeform.depth_nudge(len(explorer_stats), need, own_p)
                            messages.append({"role": "user", "content": nudge})
                            log.write(json.dumps({"role": "user", "content": nudge}) + "\n")
                            toolbox.calls = 0
                            final, st2 = run_conversation(client, toolbox, messages,
                                                          name, log)
                            convs.append(st2)
                            merged["depth_nudged"] = True
                    for st in convs:
                        for k in ("requests", "prompt_tokens", "completion_tokens",
                                  "cached_tokens", "reasoning_tokens",
                                  "tool_calls", "context_trims"):
                            merged[k] += st.get(k, 0)
                        merged["max_prompt_chars"] = max(merged["max_prompt_chars"],
                                                         st["max_prompt_chars"])
                    run_ctx.update(phase=name, attempt=attempt + 1,
                                   model=backend.cfg.get("model"))
                    # A staged rewrite becomes the artifact only here, and only if
                    # it is complete — so the gate always reads a whole document.
                    promote_note_parts(notes, name)
                    ok, why = gate()
                    # An attempt that leaves the gate text byte-identical fixed
                    # nothing; further attempts repeat it. One run spent three
                    # attempts on the same 3 errors and another six on the same
                    # 5 — together ~2.5h and 38M tokens for no change. Stop and
                    # let the phase report what it could not fix.
                    sig = blocking_signature(why)
                    # ...except for a file that does not exist yet: its gate
                    # text is identical until it is written, so "no change"
                    # is not "stuck". passport2's U-A was stopped after one
                    # repair, two unused, while the model was still working.
                    # by the file itself: deep dives' gate says "must
                    # contain", and the breaker stopped flash-next's after
                    # one repair with findings.md never written
                    gate_file = _gate_file(name)
                    artifact_missing = not ok and (
                        bool(re.search(r"must exist|is missing", why or ""))
                        or (gate_file is not None
                            and not _read_art(notes, gate_file).strip()))
                    if not ok and sig == prev_why and not artifact_missing:
                        print(f"  [{name}] no change since the last attempt — "
                              f"stopping repairs (still: {why.splitlines()[0]})")
                        break
                    prev_why = sig
                    if ok:
                        print(f"=== {name} gate OK ===\n")
                        break
                    if attempt < max_repairs:
                        print(f"  [{name}] GATE FAILED: {why} — corrective re-prompt "
                              f"({attempt + 1}/{max_repairs})")
                        # phase5 repairs a document like the others do.
                        # Left out of this branch it got the generic
                        # "complete it now using write_note", which on a
                        # 56 KB report means a FULL REWRITE per attempt:
                        # Jade spent 44.9M tokens over 195 requests and
                        # four rewrites, regenerating sections that were
                        # already correct from memory each time.
                        if name.startswith(("phase2b_", "phase2c_")) \
                                or name in ("phase5_report", *freeform.BY_PHASE):
                            art = _phase_artifact(name)
                            repair = (f"GATE CHECK FAILED: {why}\n"
                                      f"Fix ONLY the items listed above, and fix them "
                                      f"with edit_note — one small edit per error, "
                                      f"each remedy names the exact replacement.\n"
                                      f"Every 'edit this line:' above is the row "
                                      f"VERBATIM — pass it as old_string. Do NOT go "
                                      f"looking for the L-numbers with grep or awk: "
                                      f"they shift as soon as your first edit lands, "
                                      f"and the rest of this list would then point at "
                                      f"the wrong rows. The quoted text does not move.\n"
                                      f"DO NOT rewrite {art}. Re-emitting the whole "
                                      f"document to change a few cells regenerates it "
                                      f"from memory and introduces new errors in the "
                                      f"parts that were already correct — that is why "
                                      f"the error list keeps changing instead of "
                                      f"shrinking. A {len(_read_art(notes, art)):,}-char "
                                      f"document does not need rewriting to fix "
                                      f"{why.count(chr(10)) or 1} item(s).\n"
                                      f"Only if a whole section is genuinely missing, "
                                      f"append it with write_note append=true.\n"
                                      f"Work through the list in order, one "
                                      f"edit_note per item: make the first edit now "
                                      f"rather than planning every fix before "
                                      f"acting.\n"
                                      f"Then reply PHASE DONE.")
                        elif artifact_missing:
                            repair = (f"GATE CHECK FAILED: {why}. The file does not "
                                      f"exist yet. Your NEXT tool call must be "
                                      f"write_note for it, written from what you have "
                                      f"already found -- do not read, grep or verify "
                                      f"anything else first. Mark what you have not "
                                      f"confirmed UNVERIFIED; you can append to the "
                                      f"file afterwards. Then reply PHASE DONE.")
                        else:
                            repair = (f"GATE CHECK FAILED: {why}. Complete it now using "
                                      f"the tools (write_note), then reply PHASE DONE.")
                        messages = repair_context(messages, client,
                                                  repair_briefs.get(name), name)
                        messages.append({"role": "user", "content": repair})
                    else:
                        if name in (cfg.get("fatal_gates") or []):
                            raise GateFailure(
                                f"{name} gate failed after {max_repairs} repair "
                                f"attempt(s): {why}")
                        print(f"  [{name}] GATE FAILED after retries: {why} — continuing anyway "
                              f"(review {log_path})")
                # The phase is over; a staging file that never completed is now
                # dead weight and must not be mistaken for input by a later phase.
                promote_note_parts(notes, name, final=True)
                if explorer_stats:
                    for k in ("requests", "prompt_tokens", "completion_tokens",
                              "cached_tokens", "reasoning_tokens", "tool_calls",
                              "context_trims"):
                        merged[k] += sum(s.get(k, 0) for s in explorer_stats)
                    merged["max_prompt_chars"] = max(
                        [merged["max_prompt_chars"]]
                        + [s.get("max_prompt_chars", 0) for s in explorer_stats])
                    merged["explorers"] = len(explorer_stats)
                client.tools = None
                merged["seconds"] = round(time.time() - t0, 1)
                merged["gate_ok"] = bool(ok)
                merged["gate_attempts"] = attempt + 1
                merged["backend"] = backend.name
                merged["model"] = backend.cfg.get("model")
                fb = client.sampler_fallback()
                if fb:
                    merged["sampler_fallback"] = fb
                all_stats[name] = merged
                print(f"  [{name}] phase done | "
                      + (f"{backend.name} | " if pooled else "")
                      + f"{_fmt_time(merged['seconds'])} | req {merged['requests']} | "
                      f"in {_fmt_tok(merged['prompt_tokens'])} | "
                      f"out {_fmt_tok(merged['completion_tokens'])} tok | "
                      f"maxctx ~{_fmt_tok(merged['max_prompt_chars'] // 4)} tok | "
                      + (f"cache {100 * merged['cached_tokens'] // max(1, merged['prompt_tokens'])}% | "
                         if merged["cached_tokens"] else "")
                      + (f"trims {merged['context_trims']} | " if merged["context_trims"] else "")
                      + f"tools {merged['tool_calls']} | "
                      f"gate {'OK' if merged['gate_ok'] else 'FAIL'} (x{merged['gate_attempts']})")
                for crit in phase_criticals(notes, name):
                    print(f"  [{name}] CRITICAL: {crit}")
                # The module override is re-read after EVERY phase, not just
                # recon: the phase-2 task text invites appending the Critical 10
                # answers to stack-profile.md, and the module directive says to
                # record the override there without naming a phase — an override
                # written in phase 1 or 2 used to be silently ignored.
                prof = read_note_file(notes, "stack-profile.md", 10**9)
                mov = re.search(r"MODULE_OVERRIDE:\s*([A-E])\b", prof)
                if mov and mov.group(1) != module:
                    module = mov.group(1)
                    module_file = MODULE_FILES[module]
                    print(f"  [module] agent override: using module {module} "
                          f"({module_file}) for all later phases")
                elif name == "phase0_recon" and mov:
                    print(f"  [module] agent confirmed module {module}")
                elif name == "phase0_recon" and module == "AUTO":
                    # Record the fallback, not "AUTO": validation records and
                    # the run fingerprint must say which module was used.
                    module = "A"
                    module_file = MODULE_FILES["A"]
                    print("  [module] no override recorded by recon; continuing with module A")
            return merged

        # One backend with one slot dispatches in the usual order, one phase
        # at a time. A pool runs whatever the dependency graph allows.
        sched = phasepool.Scheduler(
            backends, list(phase_fns),
            category_of=lambda p: phasepool.phase_category(p, phase_overrides))
        done, failure = sched.run(run_phase, already_done=resume_done)
        if failure is not None:
            current_phase = failure[0]
            raise failure[1]
    except KeyboardInterrupt:
        interrupted = True
        current_phase = _first_unfinished(sched, phase_fns, all_stats, current_phase)
        print("\n[interrupted] Ctrl+C — stopping cleanly.")
        print(f"Partial artifacts are in {notes}")
        print(f"Resume with: {_resume_hint(current_phase)}")
    except BudgetExceeded as e:
        # Not transient: resuming as-is re-hits the ceiling and loops. Say so
        # instead of printing the generic "resume with" hint.
        fatal_error = e
        print(f"\n[error] phase {current_phase} stopped by a per-run budget "
              f"ceiling: {e}")
        print(f"Partial artifacts are in {notes}")
        print("This is a ceiling, not a server failure: raising the "
              "max_run_* setting in the config (or setting it to 0) is the "
              "only way past it; a plain resume will stop at the same place.")
    except RuntimeError as e:
        fatal_error = e
        print(f"\n[error] phase {current_phase} hit a fatal error: {e}")
        print(f"Partial artifacts are in {notes}")
        print(f"Resume with: {_resume_hint(current_phase)}")
    # the scheduler finishes phases in whatever order they complete
    all_stats = {n: all_stats[n] for n in full_phase_names if n in all_stats}

    if not all_stats:
        # Returning here gave exit 0, so a run that died in phase0 and
        # wrote nothing reported OK to the batch while a run that
        # completed fourteen phases reported FAILED. Nothing completed is
        # never success.
        print("No phases completed.")
        if interrupted:
            sys.exit(130)
        sys.exit(2 if fatal_error is not None else 5)

    # ---- persist run state + merge stats into the multi-run store -------
    prov_record = ({"commit": prov.sha, "commit_date": prov.date,
                    "origin": prov.origin, "dirty": prov.dirty,
                    "exemptions": list(prov.exemptions),
                    "empty_submodules": list(prov.empty_submodules)}
                   if prov is not None else None)
    state_payload = {"run_id": run_id, "fingerprint": fingerprint,
                     "target_repo": str(repo),
                     "provenance": prov_record,
                     # recorded, not fingerprinted: runs from before the atlas still resume
                     "wild_defects": bool(cfg["umbrella"] and cfg["wild_defects"]),
                     # A different run_id means the configuration changed (the
                     # fingerprint warning above): the old run's completed
                     # phases say nothing about this one, and inheriting them
                     # let a later --resume skip phases that never ran.
                     "phases_completed": sorted(
                         (set((state or {}).get("phases_completed", []))
                          | set(all_stats))
                         if (state or {}).get("run_id") == run_id
                         else set(all_stats)),
                     "last_phase": current_phase,
                     "resume_command": _resume_hint(current_phase),
                     "updated": time.strftime("%Y-%m-%d %H:%M:%S")}
    state_path.write_text(json.dumps(state_payload, indent=2), encoding="utf-8")

    store = _load_json(stats_path)
    runs = {}
    if isinstance(store, dict):
        if isinstance(store.get("runs"), dict):
            runs = store["runs"]
        elif "phases" in store:
            # legacy single-run format (pre-fingerprint) — preserve it under a
            # legacy id rather than discarding it
            print(f"[stats] upgrading legacy single-run {stats_path.name} into multi-run format")
            runs = {f"legacy-{store.get('target_repo', 'unknown')}": store}
    entry = runs.get(run_id) or {
        "model": cfg["model"], "base_url": cfg["base_url"],
        "target_repo": str(repo), "git_head": git_ref,
        "fingerprint_sha": fp_sha, "first_seen": time.strftime("%Y-%m-%d %H:%M:%S"),
        "phases": {}, "runs": 0}
    entry["phases"].update(all_stats)          # resumed phases merge in, not overwrite
    if prov_record is not None:
        entry["provenance"] = prov_record
    entry["runs"] = int(entry.get("runs", 0)) + 1
    entry["last_seen"] = time.strftime("%Y-%m-%d %H:%M:%S")
    entry["harness_mtime"] = harness_ver
    runs[run_id] = entry

    # .get: phases merged in from a run recorded before a key existed lack it
    totals = {k: sum(s.get(k, 0) for s in entry["phases"].values())
              for k in ("requests", "prompt_tokens", "completion_tokens",
                        "cached_tokens", "reasoning_tokens",
                        "tool_calls", "context_trims")}
    totals["seconds"] = round(sum(s.get("seconds", 0) for s in entry["phases"].values()), 1)
    # In a pool phases overlap, so their sum is not how long the run took.
    entry["wall_seconds"] = round(float(entry.get("wall_seconds", 0))
                                  + (time.time() - wall_t0), 1)
    totals["wall_seconds"] = entry["wall_seconds"]
    entry["totals"] = totals
    stats_path.write_text(json.dumps({"runs": runs}, indent=2), encoding="utf-8")
    if len(runs) > 1:
        print(f"[stats] {len(runs)} run(s) stored in {stats_path.name}: "
              + ", ".join(sorted(runs)))

    print("\n=== Stats (per phase) ===")
    print(f"{'phase':28} {'req':>4} {'tok-in':>9} {'tok-out':>9} {'maxctx~tok':>10} "
          f"{'tools':>6} {'time':>8}  gate" + ("  backend" if pooled else ""))
    for n, s in all_stats.items():
        print(f"{n:28} {s['requests']:>4} {_fmt_tok(s['prompt_tokens']):>9} "
              f"{_fmt_tok(s['completion_tokens']):>9} {_fmt_tok(s['max_prompt_chars'] // 4):>10} "
              f"{s['tool_calls']:>6} {_fmt_time(s['seconds']):>8}  {'OK' if s['gate_ok'] else 'FAIL'}"
              + (f"  {s.get('backend', '')}" if pooled else ""))
    print(f"{'TOTAL':28} {totals['requests']:>4} {_fmt_tok(totals['prompt_tokens']):>9} "
          f"{_fmt_tok(totals['completion_tokens']):>9} {'':>10} {totals['tool_calls']:>6} "
          f"{_fmt_time(totals['seconds']):>8}")
    if pooled:
        print(f"{'WALL':28} {'':>4} {'':>9} {'':>9} {'':>10} {'':>6} "
              f"{_fmt_time(totals['wall_seconds']):>8}")
    print(f"\nStats written to {stats_path}")
    append_run_metadata(notes, cfg, run_id, all_stats, totals, prov_record, started)
    if inj_scan is not None:
        inj_scan["git_hazards"] = git_hazards
    for _p in freeform.PASSES:
        if cfg[f"{_p.key}_phase"]:
            ff_model = (all_stats.get(_p.phase) or {}).get("model", "")
            if freeform.write_report_section(notes, ff_model, _p):
                print(f"[report] {_p.key} pass compared with report.md "
                      f"('{_p.section_heading[3:]}')")
    # After the passes' sections, so leads their findings cover land in the
    # appendix. Never fails the run: it only reads what the phases recorded.
    try:
        _nm = nearmiss.write(notes, f"{repo.name}. {_freeform_pin()}")
        if _nm is not None:
            print(f"[report] near misses: {_nm['leads']} lead(s) at {_nm['sites']} "
                  f"site(s), {_nm['open']} to settle -> {notes / nearmiss.REPORT}")
    except Exception as e:
        print(f"[report] near-misses.md not written: {type(e).__name__}: {e}")
    if cfg.get("near_miss_verifier") and (notes / nearmiss.JSONL).exists():
        # never fails the run: the near misses are already written without it
        try:
            import nearmiss_verify
            nearmiss_verify.main(["--config", str(cfg["near_miss_verifier"]),
                                  "--notes", str(notes),
                                  "--parallel", str(int(cfg.get("near_miss_verifier_parallel", 2)))]
                                 + ([] if cfg.get("allow_shell", True) else ["--no-shell"]))
        except (Exception, SystemExit) as e:
            print(f"[report] near-miss verifier did not finish: {type(e).__name__}: {e}")
    if cfg.get("perfile_phase") and not interrupted and fatal_error is None:
        # never fails the run: its findings get their own report.md section
        try:
            import perfile
            perfile.main(["--config", str(cpath), "--notes", str(notes), "--repo", str(repo),
                          "--parallel", str(int(cfg.get("perfile_parallel", 4))),
                          "--verify-min", str(cfg.get("perfile_verify_min") or "Medium"),
                          "--allow-moved"]
                         + (["--verify-config", str(cfg["perfile_verify_config"])]
                            if cfg.get("perfile_verify_config") else [])
                         + ([] if cfg.get("allow_shell", True) else ["--no-shell"]))
        except (Exception, SystemExit) as e:
            print(f"[report] per-file pass did not finish: {type(e).__name__}: {e}")
    if cfg.get("permodule_phase") and not interrupted and fatal_error is None:
        try:
            import permodule
            permodule.main(["--config", str(cpath), "--notes", str(notes), "--repo", str(repo),
                            "--parallel", str(int(cfg.get("permodule_parallel", 2))),
                            "--verify-min", str(cfg.get("permodule_verify_min") or "Medium"),
                            "--allow-moved"]
                           + (["--selective"] if cfg.get("permodule_selective") else [])
                           + [a for g in (cfg.get("permodule_exclude") or [])
                              for a in ("--exclude", str(g))]
                           + (["--verify-config", str(cfg["permodule_verify_config"])]
                              if cfg.get("permodule_verify_config") else [])
                           + ([] if cfg.get("allow_shell", True) else ["--no-shell"]))
        except (Exception, SystemExit) as e:
            print(f"[report] per-module pass did not finish: {type(e).__name__}: {e}")
    if bin_items is not None:
        binaries.write_report_section(notes, bin_items)
    injection.write_report_section(notes, inj_scan)
    # Last: the notes quote the target and the model wrote them, so make them
    # safe to open -- no image fetched, no HTML run -- by whatever renders them.
    _df, _dn = defang.defang_notes(notes)
    if _dn:
        print(f"[report] made {_dn} image link(s)/HTML tag(s) inert in {_df} note(s)")
    print(f"Artifacts in {notes}")
    if fatal_error is not None:
        sys.exit(2)
    if interrupted:
        sys.exit(130)
    if any(not s["gate_ok"] for s in all_stats.values()):
        sys.exit(3)


def self_test(cfg, toolbox: ToolBox):
    tmp = Path(cfg["target_repo"]).resolve()
    print(f"self-test against repo: {tmp}")
    print(toolbox.dispatch("write_note", {"filename": "selftest.txt", "content": "hello"}))
    print(toolbox.dispatch("read_note", {"filename": "selftest.txt"}))
    print(toolbox.dispatch("grep", {"pattern": "hello", "path": cfg["notes_dirname"]}))
    print(toolbox.dispatch("list_dir", {"path": cfg["notes_dirname"]}))
    (tmp / cfg["notes_dirname"] / "selftest.txt").unlink()
    print("self-test OK")


if __name__ == "__main__":
    main()
