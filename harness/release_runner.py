#!/usr/bin/env python3
"""release_runner.py — run the phased audit against specific commits or release
ranges of a git repository, using git worktrees (your checkout is never touched).

Each ref gets a full audit_runner.py run in its own worktree with its own
audit-notes/. Afterwards a comparison table, audit-release-summary.json, and a
combined audit-comparison.md (per-ref links + notable cross-commit changes)
are produced — e.g., an affected-version table for a vulnerability class.

Usage:
  python release_runner.py --repo C:/path/to/repo --commits v4.0.0,v4.1.9,HEAD
  python release_runner.py --repo C:/path/to/repo --releases-from v4.0.0 --releases-to v5.6.0
  python release_runner.py --repo C:/path/to/repo --releases-from v4.0.0 --dry-run
  python release_runner.py --repo C:/path/to/repo --commits v5.6.0 -- --no-umbrella
  python release_runner.py --repo https://github.com/coldcard/firmware --commits HEAD

Model/server config comes from the same config.json as audit_runner.py (--config).
Extra args after `--` are forwarded verbatim to audit_runner.py.

Notes (Windows): all git calls run with `core.longpaths=true` and
`GIT_TERMINAL_PROMPT=0`. Submodules are checked out depth-limited (BFS,
default depth 2) so massive nested trees that audits don't need (esp-idf,
pico-sdk, tinyusb/CMSIS) are skipped — use --submodule-depth to change.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

HARNESS = Path(__file__).parent / "audit_runner.py"

URL_RE = re.compile(r"^(https?://\S+|git@\S+|ssh://\S+)$")
GH_SHORTHAND_RE = re.compile(r"^[A-Za-z0-9_.~-]+/[A-Za-z0-9_.~-]+$")
SEC_FILE_RE = re.compile(
    r"rng|entropy|crypto|sign|seed|mnemonic|pin|boot|se_|secure|auth|psbt|usb|ble|nfc|key|trng",
    re.I)


def _looks_like_url(s: str) -> bool:
    return bool(URL_RE.match(s) or (GH_SHORTHAND_RE.match(s) and not Path(s).exists()))


def _git_env(user_url: bool = False):
    """gitsafe's environment: no prompts, https only. A clone of the URL the
    OPERATOR gave may use ssh; nothing the repository names may."""
    from entropy_validator import gitsafe
    env = gitsafe.env()
    if user_url:
        env["GIT_ALLOW_PROTOCOL"] = "https:ssh"
    return env


def _safe_opts(user_url: bool = False) -> list[str]:
    from entropy_validator import gitsafe
    opts = list(gitsafe.safe_opts())
    if user_url:
        # the operator's own `git clone git@...`: ssh allowed for this call only
        try:
            i = opts.index("core.sshCommand=false")
        except ValueError:      # gitsafe reordered its list: nothing to remove
            i = None
        if i is not None:
            del opts[i - 1:i + 1]
        opts += ["-c", "protocol.ssh.allow=always"]
    return opts


def sh(args, check=True, capture=False):
    # Callers pass commands that start with "git"; strip it, then invoke git with
    # core.longpaths (worktree .git metadata nests deep submodule paths on Windows).
    args = [str(a) for a in args]
    if args and args[0] == "git":
        args = args[1:]
    # Only `git clone <url>` carries a URL the operator chose; every other
    # call acts on a repository whose config and .gitmodules are hostile.
    user_url = bool(args) and args[0] == "clone"
    opts = _safe_opts(user_url)
    if not user_url:
        # A checkout (worktree add / checkout / submodule update) runs the
        # repo's own smudge filters — a hostile .git/config could define one
        # that executes code. Blank them by name, exactly as gitsafe.cmd does.
        from entropy_validator import gitsafe
        tgt = None
        if "-C" in args:
            i = args.index("-C")
            if i + 1 < len(args):
                tgt = Path(args[i + 1])
        if tgt is not None and tgt.exists():
            opts = [*opts, *gitsafe.filter_overrides(tgt)]
    r = subprocess.run(["git", *opts] + args,
                       capture_output=capture, text=True, env=_git_env(user_url))
    if check and r.returncode != 0:
        err = (r.stderr or r.stdout or "")[:400] if capture else ""
        raise SystemExit(f"command failed ({r.returncode}): {' '.join(map(str, args))}\n{err}")
    return r


def ensure_repo(repo_arg: str, clone_base: Path | None) -> Path:
    """Resolve a repo argument to a local git repo, cloning if it's a URL or
    GitHub owner/repo shorthand. Reuses existing clones (fetching updates)."""
    if not _looks_like_url(repo_arg):
        return Path(repo_arg).resolve()
    url = repo_arg if URL_RE.match(repo_arg) else f"https://github.com/{repo_arg}"
    name = url.rstrip("/").rsplit("/", 1)[-1]
    if name.endswith(".git"):
        name = name[:-4]
    base = clone_base or (Path.home() / "audit-repos")
    base.mkdir(parents=True, exist_ok=True)
    dest = (base / name).resolve()
    if (dest / ".git").exists():
        print(f"[git] reusing clone {dest} (fetching updates)")
        sh(["git", "-C", dest, "fetch", "--all", "--tags", "--prune"], check=False)
    else:
        print(f"[git] clone {url} -> {dest}")
        sh(["git", "clone", url, str(dest)])
    return dest


def _list_submodule_paths(repo: Path) -> list[str]:
    gm = repo / ".gitmodules"
    if not gm.exists():
        return []
    r = sh(["git", "config", "--file", str(gm), "--get-regexp", r"\.path$"],
           check=False, capture=True)
    return [ln.split(None, 1)[1].strip() for ln in r.stdout.splitlines() if " " in ln]


def _submodule_shallow(repo: Path, reference: Path, timeout: int, recursive: bool) -> bool:
    """One-level submodule checkout (streamed progress, hard timeout, prompt-free)."""
    from entropy_validator import gitsafe
    cmd = gitsafe.cmd(repo, "submodule", "update", "--init", "--jobs", "4")
    if recursive:
        cmd.append("--recursive")
    if reference.exists():
        cmd += ["--reference", str(reference)]
    print(f"[git] submodule update in {repo.name} (streamed, timeout {timeout // 60} min)")
    try:
        r = subprocess.run(cmd, timeout=timeout, env=_git_env())
        return r.returncode == 0
    except subprocess.TimeoutExpired:
        print(f"[git] submodule update TIMED OUT in {repo.name} after {timeout}s")
        return False


def submodule_checkout(wt: Path, reference: Path, depth: int, timeout: int):
    """Depth-limited submodule checkout (BFS). depth 0 = skip; <0 = full recursive.
    Returns (ok, skipped, cutoff) — skipped lists submodule paths that failed or are
    empty after checkout; cutoff is True when the depth limit hid deeper nesting."""
    skipped, cutoff = [], False
    if depth == 0:
        print("[git] submodule checkout skipped (--submodule-depth 0)")
        return True, [f"(all {len(_list_submodule_paths(wt))} top-level submodules)"], False
    if depth < 0:
        ok = _submodule_shallow(wt, reference, timeout, recursive=True)
        if not ok:
            skipped.append("(full recursive checkout failed; see console log)")
        return ok, skipped, False
    ok = True
    frontier = [wt]
    for level in range(1, depth + 1):
        nxt = []
        for repo in frontier:
            subs = _list_submodule_paths(repo)
            if not subs:
                continue
            if level == depth:
                cutoff = True   # deeper nesting exists beyond the limit
            if not _submodule_shallow(repo, reference, timeout, recursive=False):
                ok = False
                skipped.append(f"{repo.relative_to(wt)} (level {level} checkout failed)")
            for s in subs:
                d = repo / s
                if not d.is_dir() or not any(d.iterdir()):
                    skipped.append(f"{d.relative_to(wt)} (empty after checkout)")
                else:
                    nxt.append(d)
        frontier = nxt
        if not frontier:
            break
    return ok, skipped, cutoff


def resolve_refs(repo: Path, commits: str, releases_from: str, releases_to: str) -> list[str]:
    if commits:
        return [c.strip() for c in commits.split(",") if c.strip()]
    tags = sh(["git", "-C", repo, "tag", "--sort=creatordate"], capture=True).stdout.split()
    if not releases_from:
        return ["HEAD"]
    if releases_from not in tags:
        if tags:
            print(f"[refs] '{releases_from}' is not a tag in {repo}. Available tags (last 10): {tags[-10:]}")
        else:
            print(f"[refs] no tags found in {repo}; use --commits with explicit refs (sha/branch/HEAD)")
        raise SystemExit(2)
    refs = tags[tags.index(releases_from):]
    if releases_to and releases_to not in refs:
        refs.append(releases_to)
    return refs


def prepare_worktree(repo: Path, ref: str, root: Path, depth: int = 2,
                     notes_name: str = "audit-notes"):
    sha = sh(["git", "-C", repo, "rev-parse", "--short", ref], capture=True).stdout.strip()
    wt = root / f"{repo.name}-audit-{sha}"
    if not wt.exists():
        print(f"[git] worktree add {wt.name} @ {ref} ({sha})")
        sh(["git", "-C", repo, "worktree", "add", "--detach", wt, ref])
    else:
        print(f"[git] reusing existing worktree {wt.name} @ {ref} ({sha})")
    # Always run: idempotent, and REQUIRED after a previous run died mid-checkout
    # (an existing worktree may have EMPTY submodule dirs from a prior interrupted run).
    ok, skipped, cutoff = submodule_checkout(wt, repo, depth, timeout=900)
    notes = wt / notes_name
    manifest = notes / "scope-gaps.md"
    if skipped or cutoff:
        notes.mkdir(parents=True, exist_ok=True)
        os_line = ("On Windows this is commonly the 260-character MAX_PATH limit on nested "
                   "submodule metadata.") if os.name == "nt" else \
                  "Platform-specific checkout failure on this OS."
        body = ["# Scope gaps / platform caveats (IMPORTANT)", "",
                f"This audit ran on **{platform.system()}** ({platform.platform()}). "
                "The following submodule content could not be checked out:", ""]
        body += [f"- `{s}`" for s in skipped]
        if cutoff:
            body += [f"- (submodule recursion was limited to depth {depth}; deeper nesting "
                     f"was intentionally not checked out)"]
        body += ["", os_line, "",
                 "**Impact:** code inside these directories was NOT visible to this audit — "
                 "sweeps and reviews could not see it, so findings may be incomplete for "
                 "components living there.", "",
                 "**Recommendation:** re-run this audit on Linux (or WSL) with "
                 "`--submodule-depth -1` (full recursive checkout) for complete coverage "
                 "before relying on any absence of findings.", ""]
        manifest.write_text("\n".join(body), encoding="utf-8")
        print(f"[git] scope gaps recorded to audit-notes/scope-gaps.md ({len(skipped)} item(s))")
    elif manifest.exists():
        manifest.unlink()   # clear a stale manifest from an earlier failed attempt
    if not ok:
        print("[git] WARNING: submodule checkout incomplete — continuing anyway. "
              "Missing submodule dirs will appear EMPTY to the auditor; treat as a scope gap.")
    return wt, sha


def ref_date(repo: Path, ref: str) -> str:
    return sh(["git", "-C", repo, "show", "-s", "--format=%cs", ref], capture=True).stdout.strip()


def fmt_tok(n: int) -> str:
    if n >= 1_000_000:
        return f"{n / 1_000_000:,.2f}M"
    if n >= 10_000:
        return f"{n / 1000:,.1f}k"
    return f"{n:,}"


def fmt_time(s: float) -> str:
    s = int(round(s))
    if s >= 3600:
        return f"{s // 3600}h{s % 3600 // 60:02d}m"
    if s >= 60:
        return f"{s // 60}m{s % 60:02d}s"
    return f"{s}s"


def collect_criticals(notes: Path) -> list[str]:
    out = []
    for name in ("report.md", "findings.md"):
        p = notes / name
        if not p.exists():
            continue
        title = None
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            h = re.match(r"^#{2,4}\s+(.+)", line)
            if h:
                title = h.group(1).strip()[:90]
            if re.search(r"\|\s*critical\s*\|", line, re.I) or \
               re.search(r"severity\**\s*[:|]\s*\*{0,2}\s*critical\b", line, re.I):
                t = title or "(finding)"
                if t not in out:
                    out.append(t)
    return out[:10]


def write_comparison_report(root: Path, repo: Path, rows: list[dict], diffs: list[dict]) -> Path:
    """Single combined report: per-ref links + notable cross-commit changes."""
    lines = [f"# Audit comparison: {repo.name}", "",
             f"Generated: {time.strftime('%Y-%m-%d %H:%M')} — refs: "
             f"{', '.join(r['ref'] for r in rows)}", ""]
    for r in rows:
        wt_name = Path(r["notes"]).parent.name
        lines += [f"## {r['ref']} ({r['sha']}, {r['date']})", ""]
        if r["report"]:
            lines.append(f"- **Report:** [{wt_name}/audit-notes/report.md]({wt_name}/audit-notes/report.md)")
        else:
            lines.append("- **Report:** MISSING — run is INCOMPLETE; re-run this ref before comparing")
        lines.append(f"- tokens in/out: {fmt_tok(r['prompt_tokens'])} / {fmt_tok(r['completion_tokens'])}"
                     f" | time: {fmt_time(r['seconds'])} | critical findings: {len(r['critical'])}")
        for c in r["critical"]:
            lines.append(f"  - CRITICAL: {c}")
        lines.append("")
    ent = [r for r in rows if r.get("entropy")]
    if ent:
        lines += ["## Entropy comparison (per model)", "",
                  "| ref | sources (default) | combiner | narrowest hop (bits) "
                  "| survives total failure of | reproducible | visibility |",
                  "|---|---|---|---|---|---|---|"]
        for r in ent:
            e = r["entropy"]
            lines.append(
                f"| {r['ref']} | {', '.join(e.get('default_seed_sources', []))} "
                f"| {e.get('combiner', '?')} | {e.get('narrowest_hop_bits', '?')} "
                f"| {', '.join(e.get('survives_total_failure_of', [])) or '—'} "
                f"| {e.get('user_reproducible', '?')} "
                f"| {e.get('source_visibility', '?')} |")
        lines.append("")
    for d in diffs:
        lines += [f"## Notable changes: {d['from']} → {d['to']}", "",
                  f"- files changed: {d['files_changed']}"]
        sec = [f for f in d["files"] if SEC_FILE_RE.search(f)]
        if sec:
            lines.append(f"- security-relevant files changed ({len(sec)}):")
            lines += [f"  - `{f}`" for f in sec[:20]]
        for c in d["introduced_critical"]:
            lines.append(f"- **INTRODUCED CRITICAL:** {c}")
        for c in d["resolved_critical"]:
            lines.append(f"- **RESOLVED CRITICAL:** {c}")
        if not d["introduced_critical"] and not d["resolved_critical"]:
            lines.append("- no change in Critical findings")
        lines.append("")
    out = root / f"{repo.name}-audit-comparison.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    return out


def main():
    ap = argparse.ArgumentParser(description="Run the audit across commits/releases via git worktrees")
    ap.add_argument("--repo", help="git repo to audit: path, URL, or owner/repo (default: target_repo from config)")
    ap.add_argument("--config", default=str(Path(__file__).parent / "config.json"),
                    help="shared audit config (model/server), default harness/config.json")
    ap.add_argument("--commits", help="explicit comma-separated refs (tags, shas, HEAD)")
    ap.add_argument("--releases-from", help="first tag to audit (all later tags by date + --releases-to)")
    ap.add_argument("--releases-to", default="HEAD", help="final ref appended if not a tag (default HEAD)")
    ap.add_argument("--worktree-root", help="where worktrees are created (default: repo's parent dir)")
    ap.add_argument("--clone-dir", help="where URL repos are cloned (default: ~/audit-repos)")
    ap.add_argument("--submodule-depth", type=int, default=2,
                    help="nested submodule recursion depth: 0=skip, 2=default (covers vendored libs), -1=full recursive")
    ap.add_argument("--cleanup", action="store_true", help="remove worktrees after all runs (artifacts are kept in audit-notes)")
    ap.add_argument("--dry-run", action="store_true", help="list resolved refs and exit (no worktrees, no runs)")
    ap.add_argument("extra", nargs=argparse.REMAINDER,
                    help="args after -- are forwarded to audit_runner.py, e.g. -- --no-umbrella")
    args = ap.parse_args()

    cfg_path = Path(args.config)
    cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {}
    repo_arg = args.repo or cfg.get("target_repo", ".")
    # Dry-run with explicit refs doesn't need the clone at all.
    if args.dry_run and args.commits:
        print(f"Repo : {repo_arg}")
        print(f"Refs : {[c.strip() for c in args.commits.split(',') if c.strip()]}")
        return
    repo = ensure_repo(repo_arg, Path(args.clone_dir).resolve() if args.clone_dir else None)
    if not (repo / ".git").exists():
        raise SystemExit(f"not a git repository: {repo}")
    notes_name = cfg.get("notes_dirname", "audit-notes")
    root = Path(args.worktree_root).resolve() if args.worktree_root else repo.parent

    refs = resolve_refs(repo, args.commits, args.releases_from, args.releases_to)
    extra = [a for a in (args.extra or []) if a != "--"]
    print(f"Repo : {repo}")
    print(f"Refs : {refs}")
    print(f"Roots: {root}\nConfig: {cfg_path}  Forward: {extra or '(none)'}")
    if args.dry_run:
        return

    rows = []
    for ref in refs:
        wt, sha = prepare_worktree(repo, ref, root, depth=args.submodule_depth,
                                   notes_name=notes_name)
        print(f"\n########## RUN {ref} ({sha}) ##########")
        t0 = time.time()
        rc = subprocess.run([sys.executable, str(HARNESS), "--config", str(cfg_path),
                             "--repo", str(wt), *extra]).returncode
        secs = time.time() - t0
        notes = wt / notes_name
        totals = {}
        gates_failed = 0
        stats_p = notes / "harness-stats.json"
        if stats_p.exists():
            sj = json.loads(stats_p.read_text(encoding="utf-8"))
            # audit_runner now writes a multi-run store: {"runs": {run_id: {...}}};
            # pick the entry for this worktree (fall back to the latest entry).
            if isinstance(sj.get("runs"), dict):
                cand = [e for e in sj["runs"].values()
                        if str(wt) in str(e.get("target_repo", ""))]
                sj = (cand or list(sj["runs"].values()))[-1] if sj["runs"] else {}
            totals = sj.get("totals", {})
            gates_failed = sum(1 for s in sj.get("phases", {}).values()
                               if not s.get("gate_ok", True))
        entropy_row = None
        cmp_p = notes / "entropy-comparison.json"
        if cmp_p.exists():
            try:
                entropy_row = json.loads(cmp_p.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pass
        rows.append({"ref": ref, "sha": sha, "date": ref_date(repo, ref),
                     "rc": rc, "seconds": round(secs, 1),
                     "prompt_tokens": totals.get("prompt_tokens", 0),
                     "completion_tokens": totals.get("completion_tokens", 0),
                     "critical": collect_criticals(notes),
                     "notes": str(notes),
                     "report": (notes / "report.md").exists(),
                     "gates_failed": gates_failed,
                     "entropy": entropy_row})

    print("\n=== Release comparison ===")
    print(f"{'ref':24} {'date':12} {'rc':>3} {'crit':>5} {'report':>7} {'tok-in':>9} {'tok-out':>9} {'time':>8}")
    for r in rows:
        print(f"{r['ref']:24} {r['date']:12} {r['rc']:>3} {len(r['critical']):>5} "
              f"{'OK' if r['report'] else 'MISSING':>7} "
              f"{fmt_tok(r['prompt_tokens']):>9} {fmt_tok(r['completion_tokens']):>9} "
              f"{fmt_time(r['seconds']):>8}")
        if r["gates_failed"]:
            print(f"    WARNING: {r['gates_failed']} phase gate(s) failed — run is INCOMPLETE; re-run this ref")
        if not r["report"]:
            print("    WARNING: no report.md produced — re-run this ref")
        for c in r["critical"]:
            print(f"    CRITICAL: {c}")

    print("\nArtifacts per ref:")
    for r in rows:
        print(f"  {r['ref']:24} {r['notes']}")

    # Cross-commit change analysis between consecutive refs
    diffs = []
    for prev, cur in zip(rows, rows[1:]):
        names = sh(["git", "-C", repo, "diff", "--name-only",
                    f"{prev['sha']}..{cur['sha']}"], capture=True).stdout.split()
        stat = sh(["git", "-C", repo, "diff", "--stat",
                   f"{prev['sha']}..{cur['sha']}"], capture=True).stdout.strip()
        introduced = [c for c in cur["critical"] if c not in prev["critical"]]
        resolved = [c for c in prev["critical"] if c not in cur["critical"]]
        diffs.append({"from": prev["ref"], "to": cur["ref"],
                      "files_changed": len(names), "files": names[:60], "stat": stat,
                      "introduced_critical": introduced, "resolved_critical": resolved})
        print(f"\n=== Changes {prev['ref']} -> {cur['ref']} ===")
        print(f"files changed: {len(names)}")
        for n in names[:15]:
            print(f"    {n}")
        if len(names) > 15:
            print(f"    ... +{len(names) - 15} more")
        for c in introduced:
            print(f"    INTRODUCED CRITICAL: {c}")
        for c in resolved:
            print(f"    RESOLVED CRITICAL: {c}")

    summary = root / f"{repo.name}-audit-release-summary.json"
    summary.write_text(json.dumps({"runs": rows, "diffs": diffs}, indent=2), encoding="utf-8")
    print(f"\nSummary written to {summary}")
    comp = write_comparison_report(root, repo, rows, diffs)
    print(f"Comparison report written to {comp}")

    if args.cleanup:
        for r in rows:
            wt = root / f"{repo.name}-audit-{r['sha']}"
            notes = wt / notes_name
            if notes.exists():
                dest = root / f"{repo.name}-audit-notes-{r['sha']}"
                if not dest.exists():
                    shutil.copytree(notes, dest)
                    print(f"[cleanup] artifacts copied to {dest.name}")
            if wt.exists():
                sh(["git", "-C", repo, "worktree", "remove", "--force", wt])
                print(f"[cleanup] worktree removed {wt.name}")


if __name__ == "__main__":
    main()
