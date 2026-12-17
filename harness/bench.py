#!/usr/bin/env python3
"""Benchmark model backends on small audit tasks with known answers.

A full run takes hours and answers "which model is better" only in
aggregate. This asks one question at a time -- a single TX-catalogue verdict,
one deep-dive question, one inventory -- that a past run's review settled
by hand against the code, so each backend can be scored per task, in
minutes, on the kind of work the pool would give it (harness/pool.py's
categories: legwork, judge, author).

Each task runs through the harness's own tool loop (run_conversation, the
same ToolBox and, unless --no-shell, the same sandbox) with a short brief
instead of a phase's injections, and must end with a JSON answer block. The
score is the share of the task's checks that pass: the verdict, a citation in
the right place, the key facts named (a wrong verdict keeps only a quarter
of the credit for the others); for an inventory, recall, tag accuracy and
precision against the expected sites.

    python bench.py --targets-dir /path/to/targets \\
        --backend 27b=config.json --backend flash=config.flash.json \\
        --backend deepseek=config.deepseek.json
    python bench.py --list
    python bench.py ... --task 'tx1*' --repeat 3
    python bench.py ... --comment-blind       # the same tasks with no comments
    python bench.py ... --parallel 4          # four tasks at once per backend

--parallel N runs N tasks at once per backend, each its own conversation.
A server whose concurrent requests share one KV pool should set
kv_pool_tokens (and server_slots) in its config: the harness then sends a
request only while the reserved contexts in flight fit (audit_runner.KVBudget).

--comment-blind runs every task on a copy of its target with the comments,
docstrings and documentation removed (decomment.py; line numbers kept, so
the scoring is unchanged). Against a normal run it shows how much a model
leans on what the code says about itself, which a hostile repo controls.

Task files live in bench/tasks/*.json, one per target, with the target's
pinned commit; a checkout at a different commit is skipped (the expected
line numbers would be wrong). Results and per-task logs go to
bench/results/<timestamp>/ (ignored by git).
"""

from __future__ import annotations

import argparse
import copy
import fnmatch
import json
import os
import re
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import audit_runner as AR                                 # noqa: E402

TASK_DIR = HERE / "bench" / "tasks"
CACHE_DIR = HERE / "bench" / "cache"
RESULTS_DIR = HERE / "bench" / "results"

ANSWER_FORMATS = {
    "verdict": (
        "Answer with ONE fenced json block as the last thing in your final "
        "message, then the line PHASE DONE:\n"
        "```json\n"
        '{"verdict": "DEFECT or CLEAN", "evidence": ["path/to/file.py:123", "..."], '
        '"reason": "two to four sentences: the decisive code and why"}\n'
        "```\n"
        "Cite only lines you have read with a tool. Do not write notes: for this "
        "task the answer block is the whole deliverable."),
    "inventory": (
        "Answer with ONE fenced json block as the last thing in your final "
        "message, then the line PHASE DONE:\n"
        "```json\n"
        '{"items": [{"site": "path/to/file.py:123", "tag": "one of the tags above"}, "..."]}\n'
        "```\n"
        "One item per site. Cite only lines you have read with a tool. Do not "
        "write notes: for this task the answer block is the whole deliverable."),
}


# ---------------------------------------------------------------- tasks

def load_tasks(paths=None) -> list[dict]:
    out = []
    for p in sorted(paths or TASK_DIR.glob("*.json")):
        doc = json.loads(Path(p).read_text(encoding="utf-8"))
        for t in doc.get("tasks", []):
            t = dict(t)
            # a task may name its own target (scorecard tasks span many commits)
            t["target"] = dict(t.get("target") or doc["target"])
            t["source"] = str(p)
            if t.get("kind") not in ANSWER_FORMATS:
                raise ValueError(f"{p}: task {t.get('id')}: kind must be one of "
                                 f"{', '.join(ANSWER_FORMATS)}")
            out.append(t)
    ids = [t["id"] for t in out]
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        raise ValueError(f"duplicate task ids: {', '.join(dup)}")
    return out


def section(text: str, heading: str) -> str:
    """The section that starts with a heading line beginning `heading`, up to
    the next heading of the same or a higher level."""
    lines = text.splitlines()
    level = len(heading) - len(heading.lstrip("#"))
    for i, ln in enumerate(lines):
        if ln == heading or ln.startswith(heading + " "):
            j = i + 1
            while j < len(lines):
                m = re.match(r"^(#+)\s", lines[j])
                if m and len(m.group(1)) <= level:
                    break
                j += 1
            return "\n".join(lines[i:j]).strip()
    raise KeyError(f"heading not found: {heading!r}")


# Kept as it was when the scorecard baselines were run (freeform.BLIND_NOTE
# has since grown a line about blanked data files), so bench results compare.
BLIND_NOTE = (
    "This copy of the target has had every comment, docstring and documentation "
    "file removed. Line numbers are unchanged: the blank lines are where the "
    "comments were. Judge from the code alone.")


def build_messages(cfg: dict, task: dict, repo: Path, skill_root: Path,
                   blind: bool = False) -> list[dict]:
    sys_content = AR.SYSTEM_PROMPT + ("\n\n" + AR.TEXT_TOOL_INSTRUCTIONS
                                      if cfg.get("tool_mode") == "text" else "")
    user = ""
    for inj in task.get("inject", []):
        text = (skill_root / inj["file"]).read_text(encoding="utf-8")
        body = section(text, inj["heading"]) if inj.get("heading") else text
        label = inj["file"] + (f" ({inj['heading'].lstrip('# ')})" if inj.get("heading") else "")
        user += AR.inject_block(label, body)
    user += f"\n===== TARGET REPO =====\n{repo}\n"
    if blind:
        user += BLIND_NOTE + "\n"
    user += ("\n===== BENCH TASK =====\n"
             "This is one focused question, not a whole phase. Use list_dir, "
             "grep, read_file and (if available) run_shell on the target as "
             "you would in an audit, then answer.\n\n"
             + task["question"].strip() + "\n\n" + ANSWER_FORMATS[task["kind"]] + "\n")
    return [{"role": "system", "content": sys_content},
            {"role": "user", "content": user}]


# ---------------------------------------------------------------- scoring

def parse_answer(text: str) -> dict | None:
    """The last JSON object in the reply: a fenced block if there is one."""
    text = text or ""
    for block in reversed(re.findall(r"```(?:json)?\s*\n(.*?)```", text, re.S)):
        try:
            obj = json.loads(block)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
    dec = json.JSONDecoder()
    found = None
    for m in re.finditer(r"\{", text):
        try:
            obj, _end = dec.raw_decode(text, m.start())
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and ({"verdict", "items"} & set(obj)):
            found = obj
    return found


_CITE = re.compile(r"`?([^\s:`'\"]+?):(\d+)(?:\s*[-\u2013]\s*(\d+))?")


def _cites(evidence, file: str, lines=None, tol: int = 0) -> bool:
    for e in evidence or []:
        for m in _CITE.finditer(str(e)):
            path = m.group(1).replace("\\", "/").lstrip("./")
            if not (path == file or path.endswith("/" + file)):
                continue
            if not lines:
                return True
            a = int(m.group(2))
            b = int(m.group(3) or a)
            if a - tol <= lines[1] and b + tol >= lines[0]:
                return True
    return False


def score(task: dict, answer: dict | None, final_text: str) -> dict:
    exp = task["expect"]
    checks: list[tuple[str, float, float]] = []      # (name, weight, 0..1)
    ans = answer or {}
    if task["kind"] == "verdict":
        v = str(ans.get("verdict", "")).upper()
        want = exp["verdict"].upper()
        other = "CLEAN" if want == "DEFECT" else "DEFECT"
        # Word-boundary match, not substring: `"CLEAN" in "UNCLEAN"` is True,
        # so a model answering "UNCLEAR"/"UNCLEAN"/"NOT CLEAN" used to earn the
        # full 3-point verdict credit for the wrong verdict — the heaviest
        # check, on the exact axis the bench measures. \bCLEAN\b does not match
        # inside UNCLEAN (no boundary between N and C).
        def _names(s, word):
            return re.search(rf"\b{word}\b", s) is not None
        checks.append(("verdict", 3,
                       float(_names(v, want) and not _names(v, other))))
        if exp.get("evidence_any"):
            hit = any(_cites(ans.get("evidence"), s["file"], s.get("lines"), 2)
                      for s in exp["evidence_any"])
            checks.append(("evidence", 1, float(hit)))
        prose = " ".join([str(ans.get("reason", "")), final_text or ""])
        for i, group in enumerate(exp.get("keywords_all", [])):
            checks.append((f"names:{group[0]}", 1,
                           float(any(re.search(p, prose, re.I) for p in group))))
        # The defect's actual mechanism, looked for in the stated reason only.
        # In the first bench, small models got TX-16 "right" by claiming a
        # re-derivation check trusts the fingerprint (it doesn't), and F-001
        # "right" with an invented change mismatch: the verdict was a guess.
        mech = exp.get("mechanism")
        if mech:
            said = " ".join([str(ans.get("reason", ""))]
                            + [str(e) for e in ans.get("evidence") or []])
            # `min` distinct terms must appear: one generic term (HMAC, buffer)
            # also appears in answers about a different defect in the same file
            n = sum(1 for p in mech["any"] if re.search(p, said, re.I))
            checks.append(("mechanism", 2, float(n >= int(mech.get("min", 1)))))
    else:
        tol = int(exp.get("line_tolerance", 3))
        items = [i for i in ans.get("items", []) if isinstance(i, dict)]
        want = exp["items"]
        found = tagged = 0
        used = set()
        for w in want:
            f, ln = w["site"].rsplit(":", 1)
            for k, it in enumerate(items):
                if k not in used and _cites([it.get("site")], f, [int(ln), int(ln)], tol):
                    used.add(k)
                    found += 1
                    if str(it.get("tag", "")).strip().lower() == w["tag"]:
                        tagged += 1
                    break
        checks.append(("recall", 2, found / len(want)))
        checks.append(("tags", 2, tagged / len(want)))
        checks.append(("precision", 1, (len(used) / len(items)) if items else 0.0))
    total = sum(w for _n, w, _v in checks)
    sc = sum(w * v for _n, w, v in checks) / total
    named = dict((n, v) for n, _w, v in checks)
    lucky = (task["kind"] == "verdict" and named.get("verdict") == 1
             and named.get("mechanism") == 0)
    if lucky:
        sc = min(sc, 0.5)              # right call, wrong reason: not a pass
    if task["kind"] == "verdict" and not checks[0][2]:
        # The verdict is the answer. Right file, wrong call is what 27b did on
        # TX-14: worth a little for looking in the right place, never a pass.
        rest = checks[1:]
        sc = 0.25 * (sum(w * v for _n, w, v in rest) / sum(w for _n, w, _v in rest)
                     if rest else 0.0)
    return {"score": round(sc, 3),
            "checks": {n: round(v, 3) for n, _w, v in checks},
            "answered": answer is not None,
            "passed": (sc >= 0.75 and not lucky
                       and (task["kind"] != "verdict" or named.get("verdict") == 1)),
            "right_for_wrong_reason": lucky,
            "verdict": ans.get("verdict") if task["kind"] == "verdict" else None}


# ---------------------------------------------------------------- running

def load_backend(spec: str) -> tuple[str, dict, Path]:
    name, _, path = spec.rpartition("=")
    p = Path(path)
    if not p.is_absolute() and not p.exists():
        p = HERE / p
    if not p.exists():
        raise SystemExit(f"[bench] backend config not found: {path}")
    if not name:
        stem = p.stem
        name = stem.split(".", 1)[1] if stem.startswith("config.") else stem
    cfg = dict(AR.DEFAULTS)
    cfg.update(json.loads(p.read_text(encoding="utf-8")))
    cfg.pop("backends", None)
    AR.resolve_api_key(cfg, p)
    return name, cfg, p


def target_commit(repo: Path) -> str:
    import subprocess
    from entropy_validator import gitsafe
    try:
        r = subprocess.run(gitsafe.cmd(repo, "rev-parse", "HEAD"), env=gitsafe.env(),
                           capture_output=True, text=True, timeout=20)
        return r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def target_key(task) -> str:
    t = task["target"]
    return f"{t['name']}@{t['commit'][:12]}" if t.get("materialize") else t["name"]


def materialize(repo: Path, name: str, commit: str, cache_dir: Path | None = None) -> Path:
    """The tree at `commit`, extracted once into bench/cache (git is only read;
    the tar filter refuses absolute paths, traversal and links out of the tree)."""
    dest = (cache_dir or CACHE_DIR) / f"{name}@{commit[:12]}"
    done = dest / ".bench-materialized"
    if done.exists():
        return dest
    # Parallel tasks on one commit extract it once; the others wait for it
    # (two at once collided on the shared .tar on Windows). The threading lock
    # serializes threads in THIS process; the file lock serializes across
    # processes (a pool driver and a manual rescore, or CI matrix jobs sharing
    # bench/cache) — a threading.Lock alone let two processes both see `done`
    # missing and extract into the same dest at once, the collision the comment
    # claims is already fixed.
    with _MATERIALIZE_LOCK:
        lock = _MATERIALIZE_LOCKS.setdefault(str(dest), threading.Lock())
    with lock, _cross_process_lock(dest.parent / f".{dest.name}.lock"):
        if not done.exists():
            _extract(repo, commit, dest, done)
    return dest


_MATERIALIZE_LOCK = threading.Lock()
_MATERIALIZE_LOCKS: dict[str, threading.Lock] = {}


class _cross_process_lock:
    """A blocking advisory file lock held for the with-block, across processes.

    Uses msvcrt.locking on Windows and fcntl.flock elsewhere. The OS releases
    it if the holding process dies, so a crashed run cannot wedge the cache.
    Where neither module is available it degrades to the in-process threading
    lock only (no worse than before)."""

    def __init__(self, path: Path, timeout: float = 600.0):
        self.path = Path(path)
        self.timeout = timeout
        self._fh = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.path, "a+b")
        deadline = time.time() + self.timeout
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    self._fh.seek(0)
                    msvcrt.locking(self._fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except OSError:
                if time.time() >= deadline:
                    raise TimeoutError(
                        f"could not take cache lock {self.path} within "
                        f"{self.timeout:.0f}s — another bench process is stuck")
                time.sleep(0.2)

    def __exit__(self, *exc):
        try:
            if os.name == "nt":
                import msvcrt
                self._fh.seek(0)
                msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
        except (OSError, NameError):
            pass
        finally:
            self._fh.close()
        return False


def _extract(repo: Path, commit: str, dest: Path, done: Path) -> None:
    import subprocess
    import tarfile
    from entropy_validator import gitsafe
    dest.mkdir(parents=True, exist_ok=True)
    # To a file first: where symlinks cannot be created (Windows) tarfile
    # copies the link target instead, and that needs a seekable archive.
    tar_path = dest.parent / f".{dest.name}.tar"
    with open(tar_path, "wb") as fh:
        # A timeout: a hung git (a credential prompt on an https origin that
        # slipped past gitsafe.env(), a stuck network mount) would otherwise
        # wedge a worker thread forever while holding the materialize lock.
        r = subprocess.run(gitsafe.cmd(repo, "archive", "--format=tar", commit),
                           env=gitsafe.env(), stdout=fh, stderr=subprocess.PIPE,
                           timeout=600)
    try:
        if r.returncode != 0:
            raise RuntimeError(f"git archive {commit[:12]} failed: "
                               f"{r.stderr.decode('utf-8', 'replace').strip()[:200]}")
        try:
            with tarfile.open(tar_path, mode="r:") as tf:
                tf.extractall(dest, filter="data")
        except (tarfile.TarError, OSError) as e:
            raise RuntimeError(f"extracting {commit[:12]} failed: {e}") from e
    finally:
        tar_path.unlink(missing_ok=True)
    done.write_text(commit, encoding="utf-8")


class Bench:
    def __init__(self, backends, tasks, targets_dir: Path, out: Path, repeat=1,
                 shell=True, max_tool_calls=80, allow_commit_mismatch=False,
                 skill_root: Path | None = None):
        self.backends = backends            # [(name, cfg, path)]
        self.tasks = tasks
        self.targets_dir = targets_dir
        self.out = out
        self.repeat = repeat
        self.shell = shell
        self.max_tool_calls = max_tool_calls
        self.allow_mismatch = allow_commit_mismatch
        self.skill_root = skill_root or (HERE / "..").resolve()
        self.lock = threading.Lock()
        self.parallel = 1                      # --parallel: tasks at once per backend
        self.cache_dir = None
        self.blind = False                     # --comment-blind
        self.blind_stats: dict[str, dict] = {}
        self.results: list[dict] = []
        self.toolboxes: dict[str, AR.ToolBox] = {}
        self.uses: dict[str, int] = {}          # task runs left per target

    def prepare_targets(self) -> list[dict]:
        """Resolve each task's target, check its commit, and set up one
        ToolBox (and sandbox) per target, shared by every backend. A target
        with "materialize": true is that commit extracted with git archive,
        so tasks can ask about any point in a project's history."""
        runnable = []
        base_cfg = copy.deepcopy(self.backends[0][1])
        base_cfg["allow_shell"] = bool(self.shell) and base_cfg.get("allow_shell", True)
        from entropy_validator import textsafety
        textsafety.set_ascii_only(base_cfg.get("tool_output_ascii", True))
        for key in sorted({target_key(t) for t in self.tasks}):
            ts = [t for t in self.tasks if target_key(t) == key]
            name = ts[0]["target"]["name"]
            repo = (self.targets_dir / name).resolve()
            if not repo.is_dir():
                print(f"[bench] {name}: not found under {self.targets_dir}; skipping "
                      f"{len(ts)} task(s)")
                continue
            want = ts[0]["target"].get("commit", "")
            if ts[0]["target"].get("materialize"):
                try:
                    repo = materialize(repo, name, want, self.cache_dir)
                except RuntimeError as e:
                    print(f"[bench] {key}: {e}; skipping {len(ts)} task(s)")
                    continue
                have = want
            else:
                have = target_commit(repo)
            if want and have != want:
                msg = (f"[bench] {name}: checkout is at {have[:12] or 'unknown'}, the "
                       f"tasks were written against {want[:12]}")
                if not self.allow_mismatch:
                    print(msg + f"; skipping {len(ts)} task(s) "
                          f"(--allow-commit-mismatch to run anyway)")
                    continue
                print(msg + "; running anyway, line checks may be off")
            if self.blind:
                import decomment
                dest = (self.cache_dir or CACHE_DIR) / "blind" / f"{name}@{(have or 'head')[:12]}"
                # hard links only into our own extracted copy, never the checkout
                st = decomment.blind_tree(repo, dest, link=bool(ts[0]["target"].get("materialize")))
                self.blind_stats[key] = {k: v for k, v in st.items() if k != "source"}
                repo = dest
            notes = self.out / "notes" / key.replace("@", "_")
            notes.mkdir(parents=True, exist_ok=True)
            tb = AR.ToolBox(base_cfg, repo, notes, skill_root=self.skill_root)
            AR.configure_shell_sandbox(base_cfg, tb)
            self.toolboxes[key] = tb
            self.uses[key] = len(ts) * self.repeat * len(self.backends)
            runnable += ts
        return runnable

    def run_one(self, bname, client, task, rep):
        tb = copy.copy(self.toolboxes[target_key(task)])
        tb._last_call, tb._repeats, tb.calls = (None, ""), 0, 0
        client.cfg["max_tool_calls_per_phase"] = int(task.get("max_tool_calls",
                                                              self.max_tool_calls))
        label = f"{bname}:{task['id']}" + (f"#{rep}" if self.repeat > 1 else "")
        client.phase_label, client.req_count, client.last_note = label, 0, ""
        # The max_run_* ceilings are per audit run, and a task is one run here.
        # The worker's client lives across all its tasks, so without this they
        # read its lifetime usage: Flash Next stopped 19 tasks of 76 at 0s.
        client.shared = AR.RunUsage()
        messages = build_messages(client.cfg, task, tb.repo, self.skill_root, self.blind)
        logp = self.out / "logs" / bname / f"{task['id']}-r{rep}.jsonl"
        logp.parent.mkdir(parents=True, exist_ok=True)
        row = {"backend": bname, "model": client.cfg.get("model"), "task": task["id"],
               "category": task.get("category"), "rep": rep}
        t0 = time.time()
        try:
            with open(logp, "w", encoding="utf-8") as log:
                final, st = AR.run_conversation(client, tb, messages, label, log)
            ans = parse_answer(final)
            row.update(score(task, ans, final))
            row["answer"] = ans
            row["final"] = (final or "")[-6000:]
            row.update({k: st.get(k, 0) for k in
                        ("requests", "prompt_tokens", "completion_tokens",
                         "cached_tokens", "reasoning_tokens", "tool_calls",
                         "context_trims")})
        except Exception as e:                    # one task never stops the bench
            row.update({"score": 0.0, "checks": {}, "answered": False,
                        "error": f"{type(e).__name__}: {e}"})
        row["seconds"] = round(time.time() - t0, 1)
        fb = client.sampler_fallback() if hasattr(client, "sampler_fallback") else {}
        if fb:
            row["sampler_fallback"] = fb
        with self.lock:
            # many materialized targets means many containers: stop each one
            # as soon as nothing else will use it
            key = target_key(task)
            self.uses[key] -= 1
            if self.uses[key] <= 0 and self.toolboxes[key].sandbox is not None:
                self.toolboxes[key].sandbox.stop()
            self.results.append(row)
            print(f"[bench] {label}: score {row['score']:.0%}"
                  + (f" verdict {row.get('verdict')}" if row.get("verdict") else "")
                  + f" | {AR._fmt_time(row['seconds'])}"
                  + (f" | {row['error']}" if row.get("error") else ""))
        return row

    def run_backend(self, bname, cfg, tasks):
        """Every task (times --repeat) on one backend, `parallel` at a time.
        Each worker has its own client and takes the next task when it is
        free; with kv_pool_tokens or server_slots in the config, the requests
        of all workers are admitted against the server's shared pool."""
        jobs = [(task, rep) for rep in range(1, self.repeat + 1) for task in tasks]
        seed0 = (cfg.get("sampling") or {}).get("seed")
        lock = threading.Lock()

        def worker():
            client = AR.ChatClient(copy.deepcopy(cfg))
            while True:
                with lock:
                    if not jobs:
                        return
                    task, rep = jobs.pop(0)
                # The harness pins the seed, so an identical prompt gives an
                # identical answer: a repeat is only a second sample if it moves.
                if seed0 is not None:
                    client.cfg["sampling"]["seed"] = int(seed0) + rep - 1
                self.run_one(bname, client, task, rep)

        n = max(1, min(self.parallel, len(jobs)))
        if n == 1:
            worker()
            return
        threads = [threading.Thread(target=worker, name=f"bench-{bname}-{i}", daemon=True)
                   for i in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

    def run(self):
        tasks = self.prepare_targets()
        if not tasks:
            raise SystemExit("[bench] nothing to run")
        # a redrawn status line is noise in a log or a pipe
        AR.Spinner.enabled = (len(self.backends) == 1 and self.parallel == 1
                              and sys.stdout.isatty())
        threads = [threading.Thread(target=self.run_backend, args=(n, c, tasks),
                                    name=f"bench-{n}", daemon=True)
                   for n, c, _p in self.backends]
        for t in threads:
            t.start()
        while any(t.is_alive() for t in threads):
            for t in threads:
                t.join(timeout=0.5)
        return tasks


def last_reply(log: Path) -> str:
    """The final assistant message in a task's log (for rescoring old runs)."""
    last = ""
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if row.get("role") == "assistant" and not row.get("tool_calls"):
            last = row.get("content") or last
    return last


def rescore(root: Path, tasks: list[dict]) -> int:
    """Score saved runs again with the current task files: the answers are
    kept, so a scoring change needs no model time."""
    by_id = {t["id"]: t for t in tasks}
    n = 0
    for rp in sorted(root.rglob("results.json")):
        doc = json.loads(rp.read_text(encoding="utf-8"))
        for r in doc["results"]:
            t = by_id.get(r["task"])
            if t is None or r.get("error"):
                continue
            final = r.get("final")
            # The stored `final` is truncated to the last 6000 chars (line 449),
            # but the ORIGINAL scoring ran against the full reply — so scoring
            # the truncated copy silently changes keyword scores on rescore.
            # Prefer the full reply from the log; fall back to the stored copy
            # only when the log is gone, and mark it so the row is honest.
            log = rp.parent / "logs" / r["backend"] / f"{r['task']}-r{r['rep']}.jsonl"
            full = last_reply(log) if log.exists() else ""
            if full:
                final = full
            elif final is not None:
                r["final_truncated"] = True
            else:
                final = ""
            ans = parse_answer(final) if final else r.get("answer")
            r.update(score(t, ans, final))
            r["answer"], r["final"] = ans, final[-6000:]
            n += 1
        ran = [by_id[t["id"]] for t in doc["tasks"] if t["id"] in by_id]
        doc["tasks"] = [{k: t[k] for k in ("id", "category", "kind", "target", "expect")}
                        for t in ran]
        rp.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        names = list(doc["backends"])
        (rp.parent / "summary.txt").write_text(summarize(doc["results"], ran, names) + "\n",
                                               encoding="utf-8")
    print(f"[bench] rescored {n} result(s) under {root}")
    return n


def summarize(results: list[dict], tasks: list[dict], backends: list[str]) -> str:
    by = {}
    for r in results:
        by.setdefault((r["task"], r["backend"]), []).append(r)
    w = max([len(t["id"]) for t in tasks] + [10])
    cols = [max(len(b), 16) for b in backends]
    lines = [f"{'task':{w}}  {'cat':8} " + " ".join(f"{b:>{c}}" for b, c in zip(backends, cols))]
    for t in tasks:
        cells = []
        for b, c in zip(backends, cols):
            rs = by.get((t["id"], b), [])
            if not rs:
                cells.append(f"{'-':>{c}}")
                continue
            sc = sum(r["score"] for r in rs) / len(rs)
            sec = sum(r["seconds"] for r in rs) / len(rs)
            cells.append(f"{f'{sc:.0%} {AR._fmt_time(sec)}':>{c}}")
        lines.append(f"{t['id']:{w}}  {t.get('category', ''):8} " + " ".join(cells))
    lines.append("")
    for b in backends:
        rs = [r for r in results if r["backend"] == b]
        if not rs:
            continue
        pin = sum(r.get("prompt_tokens", 0) for r in rs)
        cached = sum(r.get("cached_tokens", 0) for r in rs)
        lines.append(
            f"{b}: mean {sum(r['score'] for r in rs) / len(rs):.0%} over {len(rs)}, "
            f"passed {sum(1 for r in rs if r.get('passed'))}"
            + (f", {sum(1 for r in rs if r.get('right_for_wrong_reason'))} right for the "
               f"wrong reason" if any(r.get('right_for_wrong_reason') for r in rs) else "")
            + " | "
            f"{AR._fmt_time(sum(r['seconds'] for r in rs))} | "
            f"req {sum(r.get('requests', 0) for r in rs)} | in {AR._fmt_tok(pin)}"
            + (f" (cache {100 * cached // max(1, pin)}%)" if cached else "")
            + f" | out {AR._fmt_tok(sum(r.get('completion_tokens', 0) for r in rs))}"
            + f" | errors {sum(1 for r in rs if r.get('error'))}")
    return "\n".join(lines)


def kv_stats(backends) -> dict:
    """Per backend with a KV budget: how full it got and how often a request
    waited for room, to tell a pool that was too small from one never used."""
    out = {}
    for n, c, _p in backends:
        kb = AR.kv_budget(c)
        if kb is not None:
            out[n] = {"pool_tokens": kb.pool, "server_slots": kb.slots,
                      "peak_reserved": kb.peak_used, "peak_in_flight": kb.peak_inflight,
                      "waits": kb.waits, "wait_seconds": round(kb.wait_s, 1)}
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--backend", action="append", default=[], metavar="[NAME=]CONFIG",
                    help="a backend to score, as a harness config file (repeatable)")
    ap.add_argument("--targets-dir", type=Path, help="directory holding the target checkouts")
    ap.add_argument("--tasks", type=Path, action="append",
                    help="task file(s) (default: bench/tasks/*.json)")
    ap.add_argument("--task", action="append", help="only tasks whose id matches (glob)")
    ap.add_argument("--repeat", type=int, default=1, help="runs per task and backend")
    ap.add_argument("--parallel", type=int, default=1,
                    help="tasks run at once per backend, each its own conversation. Set "
                         "kv_pool_tokens / server_slots in a backend's config when its "
                         "parallel requests share one KV pool; the harness then admits "
                         "them only while they fit")
    ap.add_argument("--max-tool-calls", type=int, default=80)
    ap.add_argument("--no-shell", action="store_true", help="no run_shell (no sandbox)")
    ap.add_argument("--allow-commit-mismatch", action="store_true")
    ap.add_argument("--out", type=Path, help="results directory")
    ap.add_argument("--cache-dir", type=Path,
                    help="where materialized commits are extracted (default bench/cache)")
    ap.add_argument("--comment-blind", action="store_true",
                    help="run on copies of the targets with comments and docs removed")
    ap.add_argument("--list", action="store_true", help="list the tasks and exit")
    ap.add_argument("--rescore", type=Path, metavar="DIR",
                    help="score the saved runs under DIR again with the current task files")
    args = ap.parse_args(argv)

    tasks = load_tasks(args.tasks)
    if args.rescore:
        rescore(args.rescore, tasks)
        return 0
    if args.task:
        tasks = [t for t in tasks if any(fnmatch.fnmatch(t["id"], p) for p in args.task)]
    if args.list or not args.backend:
        for t in tasks:
            print(f"{t['id']:24} {t.get('category', ''):8} {t['kind']:9} "
                  f"{t['target']['name']}  expect "
                  + (t["expect"].get("verdict") or f"{len(t['expect']['items'])} items"))
        if not args.backend and not args.list:
            print("\n(no --backend given; nothing run)")
        return 0
    if not args.targets_dir:
        raise SystemExit("--targets-dir is required to run tasks")
    backends = [load_backend(s) for s in args.backend]
    names = [n for n, _c, _p in backends]
    if len(set(names)) != len(names):
        raise SystemExit("backend names must be unique; use NAME=CONFIG")
    out = args.out or RESULTS_DIR / time.strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    for n, c, p in backends:
        print(f"Backend     : {n} ({c.get('model')} @ {c.get('base_url')}) from {p.name}"
              + (f", {args.parallel} at once" if args.parallel > 1 else "")
              + (f", KV pool {AR._fmt_tok(int(c['kv_pool_tokens']))}" if c.get("kv_pool_tokens") else "")
              + (f", {c['server_slots']} server slots" if c.get("server_slots") else ""))
    b = Bench(backends, tasks, args.targets_dir, out, repeat=args.repeat,
              shell=not args.no_shell, max_tool_calls=args.max_tool_calls,
              allow_commit_mismatch=args.allow_commit_mismatch)
    b.cache_dir = args.cache_dir
    b.parallel = max(1, args.parallel)
    b.blind = args.comment_blind
    if b.blind:
        print("Targets     : comment-blind copies (comments, docstrings and docs removed)")
    started = time.strftime("%Y-%m-%d %H:%M:%S")
    try:
        ran = b.run()
    except KeyboardInterrupt:
        print("\n[bench] interrupted; writing what finished")
        ran = tasks
    order = {t["id"]: i for i, t in enumerate(ran)}
    b.results.sort(key=lambda r: (names.index(r["backend"]), order.get(r["task"], 0), r["rep"]))
    doc = {"started": started, "finished": time.strftime("%Y-%m-%d %H:%M:%S"),
           "backends": {n: {"model": c.get("model"), "base_url": c.get("base_url"),
                            "config": str(p), "sampling": c.get("sampling")}
                        for n, c, p in backends},
           "tasks": [{k: t[k] for k in ("id", "category", "kind", "target", "expect")}
                     for t in ran],
           "comment_blind": b.blind,
           "parallel": b.parallel,
           "kv_admission": kv_stats(backends),
           **({"blind_targets": b.blind_stats} if b.blind else {}),
           "results": b.results}
    (out / "results.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")
    table = summarize(b.results, ran, names)
    for n, st in doc["kv_admission"].items():
        table += (f"\n{n}: KV admission peak {AR._fmt_tok(st['peak_reserved'])} reserved"
                  + (f" of {AR._fmt_tok(st['pool_tokens'])}" if st["pool_tokens"] else "")
                  + f", {st['peak_in_flight']} in flight; {st['waits']} request(s) waited "
                  f"{AR._fmt_time(st['wait_seconds'])} in all")
    (out / "summary.txt").write_text(table + "\n", encoding="utf-8")
    print("\n" + table + f"\n\nResults in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
