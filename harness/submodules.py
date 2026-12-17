# -*- coding: utf-8 -*-
"""Fill the submodules an audit needs, and only those.

shieldsigner carries `seedsigner-os` as a submodule, and `seedsigner-os`
carries buildroot as one of its own. Buildroot is an upstream build system of
roughly a gigabyte; the OS tree around it -- the overlay, the init scripts, the
service definitions, the kernel config -- is a few hundred kilobytes and is
real audit surface.

Two things make the naive handling wrong in opposite directions:

  * `.gitmodules` marks `seedsigner-os` `update = none`, so a fresh
    `git clone --recursive` leaves it EMPTY. Verified on a fixture: the clone
    reports success and the directory has zero entries, so the audit silently
    reads nothing of the OS layer.
  * `git submodule update --init --recursive` the other way recurses straight
    into buildroot and pulls the gigabyte.

The recipe that gets neither wrong, also verified on the fixture:

    git submodule update --init --checkout --depth 1 -- <path>

`--checkout` overrides `update = none` (plain `--init` prints "Skipping
submodule" and leaves it empty), `--depth 1` takes the pinned tree without its
history, and the absence of `--recursive` stops at this level, so a nested
buildroot stays unfetched.

This only ever fills a directory that is missing or empty. It never updates,
resets or re-points a submodule that already has content, so it cannot
overwrite a checkout the operator put there deliberately.
"""

from __future__ import annotations

from entropy_validator import gitsafe
import re
import subprocess
from pathlib import Path

#: Submodules an audit does not read, skipped even when empty and disclosed as
#: a scope gap rather than silently omitted. Deliberately narrow: build systems
#: and binary asset trees only. Anything that could carry a wallet-code path
#: stays in scope, because missing source is worse for an audit than a slow
#: clone -- the standing preference for false positives over misses applies to
#: findings, not to how much of the tree we can see.
DEFAULT_SKIP = (
    r"buildroot",            # upstream OS build system, ~1 GB
    r"crosstool|toolchain",  # compiler construction
    r"screenshots",          # test fixture images
    r"-pcb|kicad|electronics/",   # hardware CAD
)

_TIMEOUT = 900


def _git(repo: Path, *args, timeout=_TIMEOUT):
    # gitsafe: .gitmodules URLs are attacker-chosen, so https only, no hooks,
    # no filter drivers, no credential helper -- see entropy_validator/gitsafe.py
    return subprocess.run(gitsafe.cmd(repo, *args), env=gitsafe.env(),
                          capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)


def declared_paths(repo: Path) -> list[str]:
    """Submodule paths from this repo's own .gitmodules (not recursive)."""
    gm = repo / ".gitmodules"
    if not gm.exists():
        return []
    r = _git(repo, "config", "--file", str(gm), "--get-regexp", r"\.path$",
             timeout=30)
    if r.returncode == 0 and r.stdout.strip():
        return [ln.split(None, 1)[1].strip()
                for ln in r.stdout.splitlines() if " " in ln]
    # .gitmodules is plain INI; parse it directly if git would not
    return re.findall(r"^\s*path\s*=\s*(.+?)\s*$", gm.read_text(
        encoding="utf-8", errors="replace"), re.M)


def is_empty(d: Path) -> bool:
    if not d.is_dir():
        return True
    try:
        return not any(d.iterdir())
    except OSError:
        return True


def should_skip(rel: str, patterns=DEFAULT_SKIP) -> bool:
    return any(re.search(p, rel, re.I) for p in patterns)


def ensure(repo: Path, skip_patterns=DEFAULT_SKIP, depth: int = 2
           ) -> tuple[list[str], list[str], list[tuple[str, str]]]:
    """Fill empty submodules, breadth-first, honouring the skip list.

    `depth` is levels of NESTING to descend, not git's clone depth: 2 reaches
    shieldsigner -> seedsigner-os and stops before seedsigner-os -> buildroot
    would be considered at all. Returns (filled, skipped, failed).
    """
    filled: list[str] = []
    skipped: list[str] = []
    failed: list[tuple[str, str]] = []

    # (containing repo, path prefix for reporting), one entry per nesting level
    frontier = [(repo, "")]
    for _level in range(max(1, depth)):
        nxt = []
        for base, prefix in frontier:
            for rel in declared_paths(base):
                shown = f"{prefix}{rel}"
                target = base / rel
                if should_skip(shown, skip_patterns):
                    if is_empty(target):
                        skipped.append(shown)
                    continue
                if is_empty(target):
                    r = _git(base, "submodule", "update", "--init",
                             "--checkout", "--depth", "1", "--", rel)
                    if r.returncode != 0 or is_empty(target):
                        failed.append(
                            (shown, (r.stderr or r.stdout or "").strip()[:200]))
                        continue
                    filled.append(shown)
                # whether we just filled it or it was already there, its own
                # submodules are the next level down
                if (target / ".gitmodules").exists():
                    nxt.append((target, shown + "/"))
        frontier = nxt
        if not frontier:
            break
    return filled, skipped, failed


def report(repo: Path, skip_patterns=DEFAULT_SKIP, depth: int = 2) -> list[str]:
    """Run `ensure` and return console lines describing what it did."""
    try:
        filled, skipped, failed = ensure(repo, skip_patterns, depth)
    except (OSError, subprocess.SubprocessError) as e:
        return [f"[submodules] skipped: {type(e).__name__}: {e}"]
    lines = []
    if filled:
        lines.append(f"[submodules] filled {len(filled)} empty submodule(s) "
                     f"shallow: {', '.join(filled)}")
    if skipped:
        lines.append(f"[submodules] left empty by policy (scope gap): "
                     f"{', '.join(skipped)}")
    for rel, err in failed:
        lines.append(f"[submodules] could not fill {rel}: {err}")
    return lines
