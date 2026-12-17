"""Where a run's notes live.

By default the notes go OUTSIDE the target repo:

    <notes_root>/<repo name>/<YYYYMMDD-HHMM>-<tag>/     one folder per run
    <notes_root>/<repo name>/_cache/                    blind copies (regenerable)

`notes_root` (config) defaults to "../audits", read relative to the folder that
holds the target: /path/to/targets/krux -> /path/to/audits/krux/... .
An absolute path works too. "" or "in-repo" keeps the old layout, the notes at
<repo>/<notes_dirname>.

The tag comes from notes_dirname with its "audit-notes" prefix dropped
("audit-notes-qwen4" -> "qwen4"; plain "audit-notes" -> "run"), so runs from
different configs sit side by side and a resume finds its own.

A fresh full run always gets a new folder. --resume / --start-at / --only /
--validate-only reuse the newest folder with the same tag (--run-dir names one).

The model never sees any of this: its notes are still `audit-notes/` (the
sandbox mounts them at /repo/audit-notes, the tools map the label).
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

DEFAULT_ROOT = "../audits"
IN_REPO = ("", "in-repo", "repo")
CACHE = "_cache"
_STAMP = re.compile(r"^\d{8}-\d{4}(?:\d{2})?-")


def tag_of(notes_dirname: str) -> str:
    t = re.sub(r"^audit-notes", "", str(notes_dirname or "")).lstrip("-._")
    t = re.sub(r"[^\w.-]+", "-", t).strip("-.")
    return t or "run"


def root_of(cfg: dict, repo: Path) -> Path | None:
    """The audits root for this target, or None for the in-repo layout."""
    raw = cfg.get("notes_root", DEFAULT_ROOT)
    if raw is None or str(raw).strip().lower() in IN_REPO:
        return None
    p = Path(str(raw)).expanduser()
    if not p.is_absolute():
        p = repo.resolve().parent / p
    return p.resolve()


def repo_dir(root: Path, repo: Path) -> Path:
    return root / repo.resolve().name


def runs(root: Path, repo: Path, tag: str | None = None) -> list[Path]:
    """This repo's run folders, oldest first; only `tag`'s when given."""
    d = repo_dir(root, repo)
    if not d.is_dir():
        return []
    out = []
    for e in d.iterdir():
        if not e.is_dir() or not _STAMP.match(e.name):
            continue
        if tag is not None and _STAMP.sub("", e.name, count=1) != tag:
            continue
        out.append(e)
    return sorted(out, key=lambda p: p.name)


def latest(root: Path, repo: Path, tag: str) -> Path | None:
    r = runs(root, repo, tag)
    return r[-1] if r else None


def new_run(root: Path, repo: Path, tag: str, now: float | None = None) -> Path:
    base = repo_dir(root, repo)
    stamp = time.strftime("%Y%m%d-%H%M", time.localtime(now))
    p = base / f"{stamp}-{tag}"
    if p.exists():                      # two starts in one minute
        p = base / f"{time.strftime('%Y%m%d-%H%M%S', time.localtime(now))}-{tag}"
    return p


def resolve(cfg: dict, repo: Path, *, reuse: bool, run_dir: str | None = None,
            now: float | None = None) -> Path:
    """The notes dir for this invocation (not created here)."""
    if run_dir:
        return Path(run_dir).expanduser().resolve()
    root = root_of(cfg, repo)
    if root is None:
        return repo.resolve() / cfg["notes_dirname"]
    tag = tag_of(cfg["notes_dirname"])
    if reuse:
        found = latest(root, repo, tag)
        if found is not None:
            return found
    return new_run(root, repo, tag, now)


def cache_dir(notes: Path, repo: Path) -> Path:
    """Where blind copies go: the repo's shared _cache beside its runs; the
    old sibling `<notes>.blind` for in-repo notes."""
    if _inside(notes, repo):
        return notes.parent / f"{notes.name}.blind"
    return notes.parent / CACHE / "blind"


def tree_dir(notes: Path, repo: Path) -> Path:
    """Parent of the --comment-blind tree (rebuilt each start)."""
    if _inside(notes, repo):
        return notes.parent / f"{notes.name}.tree"
    return notes.parent / CACHE / f"tree-{notes.name}"


def write_target(notes: Path, repo: Path) -> None:
    """Record which tree a run audited, for tools that start from the notes."""
    try:
        (notes / "harness-log").mkdir(parents=True, exist_ok=True)
        (notes / "harness-log" / "target.json").write_text(
            json.dumps({"target_repo": str(repo.resolve())}, indent=1), encoding="utf-8")
    except OSError:
        pass


def target_of(notes: Path) -> Path | None:
    """The tree a run audited: harness-log/target.json, else harness-stats.json,
    else the notes' parent when that is a git checkout (old in-repo layout)."""
    notes = notes.resolve()
    for f, key in ((notes / "harness-log" / "target.json", None),
                   (notes / "harness-stats.json", "runs")):
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if key:
            rs = d.get(key) or {}
            d = rs[list(rs)[-1]] if rs else {}
        t = d.get("target_repo")
        if t and Path(t).is_dir():
            return Path(t)
    if (notes.parent / ".git").exists():
        return notes.parent
    return None


def _inside(p: Path, root: Path) -> bool:
    try:
        p.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False
