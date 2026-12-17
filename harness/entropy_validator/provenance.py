"""Git provenance resolution + placeholder scan.

resolve_provenance() is the ONLY function in the package that touches git;
Provenance is then injected into validate_* so tests never need a repository.
A target with resolvable git history pins to its HEAD commit. A target WITHOUT
usable git history (no .git, broken submodule pointer, empty repo, or git
missing entirely) pins instead to a deterministic 40-hex tree hash over its
file contents — recorded as the 'no-git-history' exemption in the run record
rather than aborting, so non-GitHub checkouts are auditable too. The hash is
truncated to 40 hex chars (git's sha1 width) on purpose: every downstream
check treats prov.sha opaquely and SHA_RE admits exactly that shape.
--allow-dirty / --allow-no-remote record their exemptions in the run record
rather than silently degrading.
"""

from __future__ import annotations

from . import gitsafe
import hashlib
import os
import re
import stat as statmod
import subprocess
import time
from pathlib import Path

#: Files larger than this are recorded as unread-for-pin rather than read:
#: a hostile tree can hide a sparse multi-GB file or a symlink to /dev/zero.
_TREE_HASH_MAX_FILE = 64 * 1024 * 1024

from .mdfence import FencedDoc
from .records import Failure, Provenance


class ProvenanceError(RuntimeError):
    pass


#: Exemption recorded when a run is pinned by tree hash instead of a commit.
TREE_HASH_EXEMPTION = "no-git-history"


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    # gitsafe: the target is hostile, and git runs what a repo configures
    return subprocess.run(gitsafe.cmd(repo, *args), env=gitsafe.env(),
                          capture_output=True, text=True, timeout=20)


def _gitmodules_paths(gm: Path) -> list[str]:
    """Submodule paths from a .gitmodules file, without needing a working repo.

    `git config --file` fails when the surrounding checkout has a broken .git
    pointer (or git is missing), so parse the INI directly as fallback."""
    try:
        import configparser
        cp = configparser.ConfigParser()
        cp.read_string(gm.read_text(encoding="utf-8", errors="replace"))
        return [s["path"].strip() for s in cp.sections()
                if "path" in s and s["path"].strip()]
    except (OSError, ValueError):
        return []


def _empty_submodule_paths(repo: Path) -> list[str]:
    gm = repo / ".gitmodules"
    if not gm.exists():
        return []
    rels = None
    try:
        r = _git(repo, "config", "--file", str(gm), "--get-regexp", r"\.path$")
        if r.returncode == 0:
            rels = [ln.split(None, 1)[1].strip() for ln in r.stdout.splitlines()
                    if " " in ln]
    except (OSError, subprocess.TimeoutExpired):
        pass
    if rels is None:
        rels = _gitmodules_paths(gm)
    out = []
    for rel in rels:
        d = repo / rel
        if not d.is_dir() or not any(d.iterdir()):
            out.append(rel)
    return out


def _tree_hash(repo: Path, skip_prefixes=("audit-notes",)) -> tuple[str, str]:
    """Deterministic 40-hex content hash of a tree without git history.

    Covers every regular file under repo (sorted walk), hashing
    `relpath NUL sha256(content) LF` into one accumulator; the result is
    truncated to 40 hex chars so it slots into prov.sha unchanged. Excludes
    `.git` entries at any depth and top-level directories whose name starts
    with one of skip_prefixes (the notes dir and its .partial-* variants), so
    the hash stays stable across runs/resumes on an unchanged source tree —
    writing audit-notes must not change the pin. Returns (hash, newest-file
    date as yyyy-mm-dd UTC). Raises ProvenanceError when nothing is readable
    or any file cannot be read: a partial tree would silently un-pin claims.
    """
    h = hashlib.sha256()
    newest = 0.0
    nfiles = 0
    bad: list[str] = []
    for root, dirs, files in os.walk(repo):
        rp = Path(root)
        rel_parts = () if str(rp) == str(repo) else rp.relative_to(repo).parts
        keep = []
        for d in sorted(dirs):
            if d == ".git":
                continue
            # prune excluded top-level entries; os.walk never descends into them
            if not rel_parts and any(d.startswith(p) for p in skip_prefixes):
                continue
            keep.append(d)
        dirs[:] = keep
        for name in sorted(files):
            if name == ".git":          # submodule pointer files
                continue
            f = rp / name
            try:
                st = f.lstat()
                if statmod.S_ISLNK(st.st_mode):
                    # A symlink is hashed by its target string, never by
                    # following it: a hostile tree can point one at /dev/zero
                    # (read_bytes never returns) or at a secret outside the
                    # repo. The link itself is the tree's content.
                    data = ("symlink:" + os.readlink(f)).encode("utf-8", "replace")
                elif st.st_size > _TREE_HASH_MAX_FILE:
                    bad.append(f"{f.relative_to(repo).as_posix()} "
                               f"(size {st.st_size} > {_TREE_HASH_MAX_FILE})")
                    continue
                else:
                    data = f.read_bytes()
            except OSError as e:
                bad.append(f"{f.relative_to(repo).as_posix()} "
                           f"({e.__class__.__name__})")
                continue
            newest = max(newest, st.st_mtime)
            nfiles += 1
            h.update(f.relative_to(repo).as_posix().encode("utf-8"))
            h.update(b"\0")
            h.update(hashlib.sha256(data).hexdigest().encode("ascii"))
            h.update(b"\n")
    if not nfiles:
        raise ProvenanceError(
            f"no readable files under {repo} — nothing to pin; the target "
            f"must contain source to audit")
    if bad:
        raise ProvenanceError(
            f"{len(bad)} file(s) unreadable in {repo}; the tree hash must "
            f"cover every file. First: {', '.join(bad[:5])}")
    date = time.strftime("%Y-%m-%d", time.gmtime(newest))
    return h.hexdigest()[:40], date


def resolve_provenance(repo, allow_dirty: bool = False,
                       allow_no_remote: bool = False,
                       skip_prefixes=("audit-notes",)) -> Provenance:
    """Resolve the pin for a run. Raises ProvenanceError only when neither git
    history nor a fully readable file tree is available."""
    repo = Path(repo).resolve()
    sha = None
    date = ""
    try:
        r = _git(repo, "rev-parse", "HEAD")
        if r.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", r.stdout.strip()):
            sha = r.stdout.strip()
            try:
                date = _git(repo, "show", "-s", "--format=%cs", sha).stdout.strip()
            except (OSError, subprocess.TimeoutExpired):
                date = ""
    except (OSError, subprocess.TimeoutExpired):
        pass

    if sha is None:
        # No usable git history (no .git, broken submodule pointer, empty
        # repo, or git missing entirely): pin by tree content hash instead.
        # The exemption lands in the run record and report metadata so a
        # reader knows exactly what was pinned and why.
        sha, date = _tree_hash(repo, skip_prefixes)
        return Provenance(sha=sha, date=date, origin="", dirty=False,
                          exemptions=[TREE_HASH_EXEMPTION],
                          empty_submodules=_empty_submodule_paths(repo))

    origin = ""
    exemptions: list[str] = []
    try:
        r = _git(repo, "remote", "get-url", "origin")
    except (OSError, subprocess.TimeoutExpired) as e:
        raise ProvenanceError(
            f"cannot check origin remote in {repo}: {e}. "
            f"Re-run with --allow-no-remote to record an exemption instead.")
    if r.returncode == 0 and r.stdout.strip():
        origin = r.stdout.strip()
    elif not allow_no_remote:
        raise ProvenanceError(
            f"{repo} has no 'origin' remote — provenance requires an upstream "
            f"URL so the pinned commit is resolvable by a third party. "
            f"Re-run with --allow-no-remote to record an exemption instead.")
    else:
        exemptions.append("allow-no-remote")

    dirty = False
    if allow_dirty:
        dirty = True
        exemptions.append("allow-dirty")
    else:
        try:
            # `git status` is where a repo's core.fsmonitor would run
            r = subprocess.run(
                gitsafe.cmd(repo, "status", "--porcelain",
                            "--untracked-files=no", "--ignore-submodules=all"),
                env=gitsafe.env(), capture_output=True, text=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise ProvenanceError(
                f"git status timed out or failed in {repo} (the tree may be "
                f"too large to diff): {e}. Re-run with --allow-dirty to skip "
                f"the cleanliness check.")
        if r.returncode == 0 and r.stdout.strip():
            raise ProvenanceError(
                f"{repo} has uncommitted changes to tracked files — the audit "
                f"would pin claims to {sha[:10]} while reading a tree that "
                f"differs from it. Commit/stash, or re-run with --allow-dirty "
                f"to record an exemption instead. Modified: "
                + ", ".join(ln[3:] for ln in r.stdout.splitlines()[:5]))

    return Provenance(sha=sha, date=date, origin=origin, dirty=dirty,
                      exemptions=exemptions,
                      empty_submodules=_empty_submodule_paths(repo))


# ------------------------------------------------------------ placeholder scan

# High-signal placeholder tokens. Angle-bracket spans are only flagged when
# they contain a space/colon or are known skeleton vocabulary, so legitimate
# generics like Vec<u8> do not fire.
ANGLE_VOCAB = {"target", "repo", "sha", "hash", "date", "where", "reason",
               "set", "bits", "x", "a-e", "file:line", "file line", "target",
               "missing artifact", "vendor model id", "40-char sha",
               "yyyy-mm-dd", "remote url"}
ANGLE_RE = re.compile(r"<([a-z][a-z0-9 _/:.?-]{0,60})>")
TOKEN_RE = re.compile(r"\b(TODO|TBD|FIXME|XXX+|YYYY-MM-DD)\b")

# A TODO the notes are TALKING ABOUT is evidence, not an unfilled field. The
# target's own "# TODO: Support keys in taptree leaves" is exactly the sort of
# thing an audit should cite, and on one run four such citations deadlocked the
# tx gate for six attempts and 20M tokens: the model could not remove the word
# without deleting the finding, so it changed nothing each time.
REFERENTIAL_RE = re.compile(
    r"`[^`]*\b(?:TODO|TBD|FIXME|XXX+)\b[^`]*`"          # inside a code span
    r"|\b(?:TODO|TBD|FIXME|XXX+)\b[^\n]{0,40}?\b(?:comment|marker|note)\b"
    r"|\b(?:comment|marker|note)\b[^\n]{0,40}?\b(?:TODO|TBD|FIXME|XXX+)\b"
    r"|\b(?:TODO|TBD|FIXME|XXX+)\b[^\n]{0,20}?\bat\b\s*:?\d+"   # 'TODO at :178'
    r"|\.(?:py|c|h|cc|cpp|rs|java|go|ts|js|swift|kt):\d+",      # cited source line
    re.I)


def scan_placeholders(doc: FencedDoc, artifact: str) -> list[Failure]:
    """Placeholder tokens outside fenced blocks (D2). Fenced blocks are exempt:
    quoted vendor code legitimately contains angle brackets and 'TODO's."""
    failures: list[Failure] = []
    for ln, line in doc.text_lines():
        for m in ANGLE_RE.finditer(line):
            inner = m.group(1).strip().lower()
            if (" " in inner or ":" in inner or inner in ANGLE_VOCAB):
                failures.append(Failure(
                    "PROV-PLACEHOLDER", "error", "provenance",
                    artifact=artifact, artifact_line=ln,
                    subject=m.group(0),
                    message=f"unfilled placeholder {m.group(0)!r}",
                    remedy="fill in the real value; the commit/date/origin are "
                           "supplied by the harness — never leave a placeholder",
                    spec_ref="§11 Provenance"))
        m2 = TOKEN_RE.search(line)
        if m2 and REFERENTIAL_RE.search(line):
            m2 = None                     # citing the target's TODO, not leaving one
        if m2:
            failures.append(Failure(
                "PROV-PLACEHOLDER", "error", "provenance",
                artifact=artifact, artifact_line=ln,
                subject=m2.group(0),
                message=f"placeholder token {m2.group(0)!r}",
                remedy="fill in the real value; a run that cannot be pinned is "
                       "aborted, not reported",
                spec_ref="§11 Provenance"))
    return failures
