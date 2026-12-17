#!/usr/bin/env python3
"""A pool of model backends, and a scheduler that runs phases across them.

The pipeline used to be one model, one phase at a time. The runs showed two
things that make that wasteful:

- the phases are less sequential than their order suggests. The seven umbrella
  families need only phase0's stack profile; the entropy (2b) and transaction
  (2c) tracks never read each other's artifact; only deep dives and the report
  need everything.
- the models differ in what they are good at. 27b's evidence was reliable and
  its gates usually passed first time, but its conclusions were shallow (0 of 4
  contested tx verdicts, no findings on pico-signer); flash and DeepSeek got
  those right. So the volume work and the judgement can go to different
  backends.

Three ideas, kept separate so each can be tested without a model:

CATEGORIES  what kind of work a phase is -- `author` (one coherent writer:
            recon, report), `legwork` (sweeps, inventories), `judge`
            (verdicts, chain composition, confirm/deny). Each backend lists the
            categories it serves.
TRACKS      phases that share a prompt prefix (the entropy phases all carry
            entropy.md; the umbrella families share the umbrella brief). A
            backend that ran a track keeps it when it can: on a machine with
            slow prefill a cold prefix costs minutes, so a STICKY backend
            (the default for one-slot backends) prefers its own track's next
            phase and declines another track's work while its own still has
            some coming.
GRAPH       phase_deps(): the real data dependencies, so independent phases run
            together, bounded by each backend's slots (a local machine that
            handles one request at a time is `slots: 1`).
DEVICES     backends that share one GPU (`device`) cannot be resident at once.
            The scheduler runs one of them at a time and stays on the one
            that is loaded while it still has ready work, so a run swaps
            models a few times rather than per phase. A backend with `load`
            is loaded on demand by the runner (LM Studio's `lms`).

With no `backends` in the config the pool is the single configured model with
one slot, and the scheduler runs the phases in their usual order.
"""

from __future__ import annotations

import fnmatch
import json
import queue
import threading
from dataclasses import dataclass, field
from pathlib import Path

CATEGORIES = ("author", "legwork", "judge", "freeform", "blind", "checklist")
#: `freeform` is phase6_freeform alone: the audit a model plans itself (see
#: freeform.py); `blind` is phase7_blind alone, the same pass on a
#: comment-blind copy; `checklist` is phase8_checklist alone, the same pass
#: briefed with an area checklist. A backend that lists only one runs that pass and
#: nothing else; a backend with no `categories` serves every category.
#: The independent passes (see INDEPENDENT_PASSES).
INDEPENDENT_PASSES = ("phase6_freeform", "phase7_blind", "phase8_checklist")

#: First match wins. Overridable per run with `phase_categories` in the config.
DEFAULT_PHASE_CATEGORIES = (
    ("phase0_recon", "author"),
    ("phase5_report", "author"),
    ("phase1_sweeps", "legwork"),
    ("phase2_critical10", "legwork"),
    ("phase4_umbrella_*", "legwork"),
    ("phase2b_*", "judge"),
    ("phase2c_*", "judge"),
    ("phase3_deepdives", "judge"),
    ("phase6_freeform", "freeform"),
    ("phase7_blind", "blind"),
    ("phase8_checklist", "checklist"),
)

#: What a backend entry may take from a referenced config file. Only how to
#: TALK to the model -- never notes_dirname, the sandbox or the target, which
#: belong to the run.
CLIENT_KEYS = frozenset({
    "model", "base_url", "api_key", "api_key_env", "api_key_file", "sampling",
    "temperature", "max_tokens", "context_tokens", "context_safety_margin",
    "context_trim_target", "request_timeout", "max_retries", "retry_delay",
    "tool_mode", "stream", "rate_limit_retries", "rate_limit_wait",
    "rate_limit_max_wait", "server_down_wait",
    # the server's shared KV pool and its slots (see KVBudget in audit_runner)
    "kv_pool_tokens", "kv_reply_reserve", "server_slots",
})


def phase_category(name: str, overrides: dict | None = None) -> str:
    for pat, cat in list((overrides or {}).items()) + list(DEFAULT_PHASE_CATEGORIES):
        if fnmatch.fnmatch(name, pat):
            return cat
    return "judge"


def phase_track(name: str) -> str:
    if name in ("phase0_recon", "phase1_sweeps", "phase2_critical10"):
        return "recon"
    if name.startswith("phase2b_"):
        return "entropy"
    if name.startswith("phase2c_"):
        return "tx"
    if name.startswith("phase4_umbrella_"):
        return "umbrella"
    if name == "phase3_deepdives":
        return "deepdives"
    if name == "phase5_report":
        return "report"
    if name == "phase6_freeform":
        return "freeform"
    if name == "phase7_blind":
        return "blind"
    if name == "phase8_checklist":
        return "checklist"
    return name


def phase_deps(order: list[str]) -> dict[str, set[str]]:
    """Each phase's data dependencies among the phases in `order` (a phase not
    in the list -- skipped, or done by an earlier invocation -- counts as done).
    `order` is the usual sequence; it stays a valid topological order."""
    present = set(order)
    deps: dict[str, set[str]] = {}
    for i, n in enumerate(order):
        tr = phase_track(n)
        earlier = order[:i]
        if n == "phase0_recon":
            d: set[str] = set()
        elif n == "phase1_sweeps":
            d = {"phase0_recon"}
        elif n == "phase2_critical10":
            d = {"phase1_sweeps"}
        elif tr in ("entropy", "tx"):
            prev = [m for m in earlier if phase_track(m) == tr]
            # each track is a chain of edits to one artifact
            d = {prev[-1]} if prev else {"phase2_critical10", "phase1_sweeps"}
        elif tr == "umbrella":
            d = {"phase0_recon"}          # it injects only the stack profile
        elif n == "phase3_deepdives":
            d = {m for m in earlier if phase_track(m) in ("recon", "entropy", "tx")}
        elif n in INDEPENDENT_PASSES:
            # last, after the report they are compared with; not after each
            # other, so on two backends they run side by side
            d = {m for m in earlier if m not in INDEPENDENT_PASSES}
        else:                             # the report, or a phase not known here
            d = set(earlier)
        deps[n] = {x for x in d if x in present}
    return deps


@dataclass
class Backend:
    name: str
    cfg: dict
    slots: int = 1
    categories: tuple = CATEGORIES
    sticky: bool = False
    busy: set = field(default_factory=set)      # slot indices in use
    last_track: str | None = None
    device: str | None = None                   # backends sharing a GPU
    load: dict | None = None                    # {"model", "context_length", ...}

    def free_slot(self) -> int | None:
        for i in range(self.slots):
            if i not in self.busy:
                return i
        return None

    def describe(self) -> str:
        return (f"{self.name} ({self.cfg.get('model')}, {self.slots} slot"
                f"{'s' if self.slots != 1 else ''}, {'/'.join(self.categories)}"
                f"{', sticky' if self.sticky else ''}"
                + (f", device {self.device}" if self.device else "")
                + (f", loads at {int(self.load['context_length']):,} ctx"
                   if self.load and self.load.get("context_length") else "")
                + ")")


def build_pool(cfg: dict, base_dir: Path, resolve_key=None) -> list[Backend]:
    """Backends from `cfg["backends"]`, or the single configured model.

    An entry is {"name", "config"?, "slots"?, "categories"?, "sticky"?, ...}.
    "config" names an existing config file (relative to base_dir) whose
    client settings -- model, endpoint, key, sampling, context -- the backend
    uses; any CLIENT_KEYS in the entry itself override it.
    """
    entries = cfg.get("backends")
    if not entries:
        return [Backend("default", dict(cfg), 1, CATEGORIES, False)]
    pool, seen = [], set()
    for e in entries:
        name = str(e.get("name") or "").strip()
        if not name or name in seen:
            raise ValueError(f"every backend needs a unique name (got {name!r})")
        seen.add(name)
        merged = {k: v for k, v in cfg.items() if k != "backends"}
        src = None
        if e.get("config"):
            src = Path(e["config"])
            src = src if src.is_absolute() else Path(base_dir) / src
            extra = json.loads(src.read_text(encoding="utf-8"))
            # a key source in the file replaces the base config's key source
            for k in ("api_key", "api_key_env", "api_key_file"):
                merged.pop(k, None)
            merged.update({k: v for k, v in extra.items() if k in CLIENT_KEYS})
        own = {k: v for k, v in e.items() if k in CLIENT_KEYS}
        if any(k in own for k in ("api_key", "api_key_env", "api_key_file")):
            for k in ("api_key", "api_key_env", "api_key_file"):
                merged.pop(k, None)
        merged.update(own)
        if resolve_key is not None:
            resolve_key(merged, src or (Path(base_dir) / "config.json"))
        cats = tuple(e.get("categories") or CATEGORIES)
        bad = sorted(set(cats) - set(CATEGORIES))
        if bad:
            raise ValueError(f"backend {name}: unknown categories {bad}; "
                             f"use {', '.join(CATEGORIES)}")
        slots = max(1, int(e.get("slots", 1)))
        load = e.get("load")
        if load is not None:
            if not isinstance(load, dict):
                raise ValueError(f"backend {name}: load must be an object")
            load = dict(load)
            load.setdefault("model", merged.get("model"))
            if load["model"] != merged.get("model"):
                # lms names the loaded model by its key; requests must match
                raise ValueError(f"backend {name}: load.model {load['model']!r} "
                                 f"must equal model {merged.get('model')!r}")
            if load.get("context_length") and "context_tokens" not in own:
                merged["context_tokens"] = int(load["context_length"])
        device = e.get("device") or ("local" if load is not None else None)
        pool.append(Backend(name, merged, slots, cats,
                            bool(e.get("sticky", slots == 1)), device=device, load=load))
    return pool


def freeform_fallback(pool: list[Backend], phases: list[str], overrides=None):
    """-> (overrides, note). phase6_freeform and phase7_blind are on by
    default, and a pool written before them lists its categories without
    `freeform` or `blind`, so it would refuse to start. Then the author
    backend -- the one that writes the report -- runs the pass, unless
    `phase_categories` already places it."""
    notes = []
    for ph in INDEPENDENT_PASSES:
        cat = phase_track(ph)
        if (ph not in phases or any(cat in b.categories for b in pool)
                or any(fnmatch.fnmatch(ph, k) for k in (overrides or {}))):
            continue
        overrides = {**(overrides or {}), ph: "author"}
        notes.append(f"no backend lists '{cat}'; {ph} runs on the author backend")
    return overrides, "; ".join(notes) or None


def check_coverage(pool: list[Backend], phases: list[str], overrides=None) -> None:
    """Every phase's category must have a backend, or the run would stall."""
    need = {phase_category(p, overrides) for p in phases}
    have = {c for b in pool for c in b.categories}
    missing = sorted(need - have)
    if missing:
        raise ValueError(f"no backend serves categor{'y' if len(missing) == 1 else 'ies'} "
                         f"{', '.join(missing)}; add it to a backend's 'categories'")


def pool_signature(pool: list[Backend]) -> str:
    """For the run fingerprint and the report: which models did the work."""
    if len(pool) == 1 and pool[0].name == "default":
        return str(pool[0].cfg.get("model"))
    return "pool[" + ", ".join(f"{b.name}={b.cfg.get('model')}" for b in pool) + "]"


class SchedulerAborted(RuntimeError):
    """The scheduler stopped with phases still pending (a stop event was set).
    Distinct from a phase failure and from success: an aborted plan is neither,
    and returning (done, None) let a caller record an aborted run as complete.
    A RuntimeError subclass so callers that already guard `except RuntimeError`
    treat an abort as a fatal-but-handled stop rather than an uncaught crash."""


class Scheduler:
    """Dispatch phases to backends as their dependencies complete.

    runner(name, backend, slot) does the phase and returns its stats; it runs
    in its own thread. An exception from it stops further dispatch: phases
    already running finish, and run() reports the first failure.
    """

    def __init__(self, pool: list[Backend], order: list[str], deps=None,
                 category_of=None, track_of=None, log=print):
        self.pool = pool
        self.order = list(order)
        self.deps = deps if deps is not None else phase_deps(self.order)
        self.category_of = category_of or phase_category
        self.track_of = track_of or phase_track
        self.log = log
        self.done: dict[str, dict] = {}
        self.running: dict[str, tuple[Backend, int]] = {}
        self.resident: dict[str, Backend] = {}       # device -> backend last given work
        self.dispatch_log: list[tuple[str, str, int]] = []   # (phase, backend, slot)

    # -- choice
    def _free(self, b: Backend) -> int | None:
        """A free slot, unless another backend on the same device is running."""
        if b.device and any(o is not b and o.device == b.device and o.busy
                            for o in self.pool):
            return None
        return b.free_slot()

    def _would_swap(self, b: Backend, ready: list[str], taken: set) -> bool:
        """Giving b work would unload the device's resident model while that
        model still has ready work of its own."""
        r = self.resident.get(b.device) if b.device else None
        if r is None or r is b:
            return False
        return any(p not in taken and self._eligible(r, p) for p in ready)

    def _ready(self, pending: list[str]) -> list[str]:
        return [p for p in pending if self.deps.get(p, set()) <= set(self.done)]

    def _eligible(self, b: Backend, phase: str) -> bool:
        return self.category_of(phase) in b.categories

    def _keeps_track(self, b: Backend, pending: list[str]) -> bool:
        """A sticky backend holds out for its own track while that track still
        has a phase this backend could run whose only unfinished dependencies
        are running on this backend (i.e. it is next in line here)."""
        if not (b.sticky and b.last_track):
            return False
        mine = {p for p, (rb, _s) in self.running.items() if rb is b}
        for p in pending:
            if self.track_of(p) == b.last_track and self._eligible(b, p):
                unfinished = self.deps.get(p, set()) - set(self.done)
                if unfinished <= mine:
                    return True
        return False

    def _assign(self, pending: list[str]) -> list[tuple[str, Backend, int]]:
        out = []
        ready = self._ready(pending)
        taken = set()
        # pass 1: every free STICKY backend first takes the next phase of its
        # own track. Only sticky ones: a 4-slot ninfer kept handing each freed
        # slot to the next umbrella family, and phase2_critical10 -- the head
        # of the longest chain -- waited 1.5h behind all seven.
        for b in self.pool:
            while b.sticky and self._free(b) is not None and b.last_track:
                nxt = next((p for p in ready if p not in taken
                            and self.track_of(p) == b.last_track
                            and self._eligible(b, p)), None)
                if nxt is None or self._would_swap(b, ready, taken):
                    break
                slot = self._free(b)
                b.busy.add(slot)
                if b.device:
                    self.resident[b.device] = b
                taken.add(nxt)
                out.append((nxt, b, slot))
        # pass 2: the rest, in the usual order, to the best free backend
        for p in ready:
            if p in taken:
                continue
            best = None
            for idx, b in enumerate(self.pool):
                if self._free(b) is None or not self._eligible(b, p):
                    continue
                if self._would_swap(b, ready, taken):
                    continue
                if (b.last_track and b.last_track != self.track_of(p)
                        and self._keeps_track(b, [q for q in pending if q not in taken])):
                    continue
                score = (0 if b.last_track == self.track_of(p) else
                         1 if b.last_track is None else 2, idx)
                if best is None or score < best[0]:
                    best = (score, b)
            if best is not None:
                b = best[1]
                slot = self._free(b)
                b.busy.add(slot)
                if b.device:
                    self.resident[b.device] = b
                taken.add(p)
                out.append((p, b, slot))
        return out

    # -- execution
    def run(self, runner, already_done=(), stop: threading.Event | None = None):
        """-> (done stats, first failure as (phase, exception) or None)."""
        stop = stop or threading.Event()
        for p in already_done:
            self.done[p] = {}
        pending = [p for p in self.order if p not in self.done]
        results: queue.Queue = queue.Queue()
        failure = None

        def work(phase, b, slot):
            try:
                results.put((phase, b, slot, runner(phase, b, slot), None))
            except BaseException as e:            # reported, never swallowed
                results.put((phase, b, slot, None, e))

        while pending or self.running:
            if failure is None and not stop.is_set():
                for phase, b, slot in self._assign(pending):
                    pending.remove(phase)
                    self.running[phase] = (b, slot)
                    b.last_track = self.track_of(phase)
                    self.dispatch_log.append((phase, b.name, slot))
                    threading.Thread(target=work, args=(phase, b, slot), daemon=True,
                                     name=f"phase-{phase}").start()
            if not self.running:
                if pending and failure is None and not stop.is_set():
                    blocked = ", ".join(pending[:4])
                    raise RuntimeError(f"scheduler stalled: nothing running and "
                                       f"nothing assignable ({blocked} ...)")
                break
            try:
                phase, b, slot, stats, err = results.get(timeout=0.5)
            except queue.Empty:
                continue
            self.running.pop(phase, None)
            b.busy.discard(slot)
            if err is None:
                self.done[phase] = stats or {}
            elif failure is None:
                failure = (phase, err)
        if failure is None and stop.is_set() and pending:
            # Stopped with phases never dispatched: not a success. Report it as
            # a distinguishable failure so a caller that branches only on
            # `failure` cannot record an aborted plan as complete.
            blocked = ", ".join(pending[:4])
            failure = (pending[0], SchedulerAborted(
                f"scheduler stopped with {len(pending)} phase(s) unrun: {blocked}"))
        return self.done, failure
