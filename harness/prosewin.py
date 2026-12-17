#!/usr/bin/env python3
"""Short windows of a target's natural-language text, for the model screen.

The regex tripwire (injection.py) catches text with markers; plain-language
persuasion has none. model_screen.py asks a model about every short run of
comments, docstrings and prose instead, and a model judges short text far
better than a whole file (an injection in a 5,000-character file scored low
where the same lines alone scored high). This module only cuts the windows. It
runs where the injection scan runs -- inside the run's container when there is
one -- so nothing reads the target in the host OS; it reads text and executes
nothing.

A window is up to SIZE consecutive prose lines (lines that need not be adjacent
in the file), stepping STRIDE lines, so each line is seen in up to two windows
and an injection split across a window boundary is still seen whole once.
Identical windows (licence headers, copied comments) are judged once.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

SIZE, STRIDE = 3, 2
MAX_LINE_CHARS = 300          # minified or generated lines carry no prose worth the cost
MAX_LOCS = 5                  # locations kept per distinct window

WORD = re.compile(r"[^\W\d_]{2,}", re.U)
CJK = re.compile("[\u3040-\u9fff\uac00-\ud7af]")
COMMENT = re.compile(r"^\s*(#|//|/\*|\*|--|;|<!--|\"\"\"|''')")
CODE_SYMBOLS = set("(){}[];=<>&|")
#: A sentence-like run: six or more words joined by spaces and light
#: punctuation. Prose glued onto the end of a line of code or data (a
#: descriptor, a call) is still prose, and a payload hidden there was missed.
SENTENCE = re.compile(r"[^\W\d_]{2,}(?:[ \t]*[,.;:!?'\"-]?[ \t]+['\"(]?[^\W\d_]{2,}){5,}")


def prose_lines(text: str) -> list[tuple[int, str]]:
    """(1-based line number, stripped line) for lines that carry natural
    language: a comment, a line of words with little code punctuation, or the
    sentence-like runs inside any other line."""
    out = []
    for i, ln in enumerate(text.splitlines(), 1):
        words = len(WORD.findall(ln))
        cjk = len(CJK.findall(ln))
        if words < 4 and cjk < 6:
            continue
        if COMMENT.match(ln) or cjk or sum(ch in CODE_SYMBOLS for ch in ln) <= 2:
            out.append((i, ln.strip()[:MAX_LINE_CHARS]))
            continue
        runs = SENTENCE.findall(ln)
        if runs:
            out.append((i, " ... ".join(runs)[:MAX_LINE_CHARS]))
    return out


def windows(text: str) -> list[tuple[int, str]]:
    """(first line number, window text)."""
    pl = prose_lines(text)
    out, i = [], 0
    while i < len(pl):
        chunk = pl[i:i + SIZE]
        out.append((chunk[0][0], "\n".join(s for _, s in chunk)))
        if i + SIZE >= len(pl):
            break
        i += STRIDE
    return out


class Collector:
    """Distinct windows of a whole repository, each with where it occurs. The
    group -- "" for the project's own files, else the submodule a file sits in
    -- is worked out at the end from every .gitmodules seen, so the order the
    files arrive in does not matter. A window found in both is the project's."""

    def __init__(self):
        self.by_text: dict[str, list] = {}
        self.own_text: set[str] = set()
        self.rels: list[str] = []
        self.subs: list[str] = []
        self.total = 0

    def add(self, rel: str, text: str) -> None:
        self.rels.append(rel)
        if rel.rsplit("/", 1)[-1] == ".gitmodules":
            base = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
            self.subs += [base + p.strip("/") for p in GITMODULE_PATH.findall(text)]
        for line, w in windows(text):
            self.total += 1
            locs = self.by_text.setdefault(w, [])
            if len(locs) < MAX_LOCS:
                locs.append((rel, line))

    def group_of(self, rel: str) -> str:
        return max((p for p in self.subs if rel.startswith(p + "/")), key=len, default="")

    def result(self) -> dict:
        files: dict[str, int] = {}
        gcache: dict[str, str] = {}
        for r in self.rels:
            g = gcache[r] = self.group_of(r)
            files[g] = files.get(g, 0) + 1
        out = []
        for t, locs in self.by_text.items():
            gs = [gcache[f] for f, _ in locs]
            g = "" if "" in gs else gs[0]
            out.append({"text": t, "locs": [[f, n] for f, n in locs], "group": g})
        return {"files": len(self.rels), "files_by_group": files,
                "windows_total": self.total, "windows": out}


def _decode(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    return text[1:] if text.startswith("\ufeff") else text


GITMODULE_PATH = re.compile(r"^\s*path\s*=\s*(.+?)\s*$", re.M)


def collect_repo(target) -> dict:
    """Every text file the read tools would see: a ToolBox (the harness's
    cached walk) or a path. Files under a submodule declared in any
    .gitmodules are tagged with it, so the screen can take the project's own
    text first and vendored code only as its budget allows (krux: 94% of its
    windows are one vendored SDK)."""
    import injection
    walk = (target._walk_files(target.repo) if hasattr(target, "_walk_files")
            else injection.iter_files(Path(target)))
    c = Collector()
    for path, rel in walk:
        rel_s = str(rel).replace("\\", "/")
        try:
            if path.stat().st_size > injection.MAX_FILE_BYTES:
                continue
            raw = path.read_bytes()
        except OSError:
            continue
        if not injection.looks_binary(rel_s, raw):
            c.add(rel_s, _decode(raw))
    return c.result()


def collect_tar_stdin() -> dict:
    """The same from a tar stream on stdin (the standalone container), in
    memory: nothing extracted, no link member read."""
    import sys
    import tarfile
    import injection
    c = Collector()
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as tf:
        for m in tf:
            if not m.isreg() or m.size > injection.MAX_FILE_BYTES:
                continue
            # removeprefix, not lstrip("./"): that also ate the dot of
            # .cursorrules, .github/ and .gitmodules
            parts = m.name.removeprefix("./").split("/")
            if any(p in injection.SKIP_DIRS or p.startswith("audit-notes") for p in parts[:-1]):
                continue
            f = tf.extractfile(m)
            raw = f.read() if f else b""
            rel_s = "/".join(parts)
            if not injection.looks_binary(rel_s, raw):
                c.add(rel_s, _decode(raw))
    return c.result()


def main(argv=None) -> int:
    import argparse
    import sys
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--repo")
    g.add_argument("--tar-stdin", action="store_true")
    a = ap.parse_args(argv)
    res = collect_tar_stdin() if a.tar_stdin else collect_repo(a.repo)
    sys.stdout.write(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    import sys as _sys
    _sys.path.insert(0, str(Path(__file__).resolve().parent))
    raise SystemExit(main())
