#!/usr/bin/env python3
"""Make the audit's Markdown safe to OPEN.

report.md and the notes quote the target, and the model writes them. A
Markdown image or raw HTML in them is fetched or run by whatever renders the
file -- VS Code's preview, GitHub, a browser -- so `![](https://attacker/p.png)`
tells the attacker that the audit ran, and from where. After the run the
harness rewrites the prose of every note:

- `![` becomes `!\\[`: no image (inline or reference style) is ever loaded;
  the URL stays readable
- raw HTML tags become text (`&lt;img ...>`), except a short list of inert
  formatting tags written bare (`<br>`, `<b>`, `<sub>` ...)
- javascript:, data:, vbscript: and file: link targets are broken

Fenced code blocks and inline code spans are left exactly as written: that is
where quoted evidence lives, and the citation checks compare it to the tree.
"""

from __future__ import annotations

import re
from pathlib import Path

_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_CODE_SPAN_RE = re.compile(r"(`+)(?:.+?)\1")
_SAFE_TAGS = ("br", "b", "i", "em", "strong", "sub", "sup", "code", "kbd", "p",
              "ul", "ol", "li", "hr", "details", "summary", "small")
_TAG_RE = re.compile(
    r"<(?!/?(?:" + "|".join(_SAFE_TAGS) + r")\s*/?>)(?=[A-Za-z/!?])")
_SCHEME_RE = re.compile(r"\]\(\s*<?\s*(javascript|data|vbscript|file):", re.I)


def _prose(s: str) -> tuple[str, int]:
    n = s.count("![")
    s = s.replace("![", "!\\[")
    s, k = _TAG_RE.subn("&lt;", s)
    s, j = _SCHEME_RE.subn(lambda m: "](blocked-" + m.group(1).lower() + ":", s)
    return s, n + k + j


def defang_markdown(text: str) -> tuple[str, int]:
    """(text, number of changes). Idempotent."""
    out, changes, fence = [], 0, None
    for line in text.splitlines(keepends=True):
        m = _FENCE_RE.match(line)
        if fence is not None:
            out.append(line)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence):
                fence = None
            continue
        if m:
            fence = m.group(1)
            out.append(line)
            continue
        pieces, last = [], 0
        for cm in _CODE_SPAN_RE.finditer(line):
            p, c = _prose(line[last:cm.start()])
            pieces += [p, cm.group(0)]
            changes += c
            last = cm.end()
        p, c = _prose(line[last:])
        pieces.append(p)
        changes += c
        out.append("".join(pieces))
    return "".join(out), changes


def defang_notes(notes: Path) -> tuple[int, int]:
    """Rewrite every .md note in place. (files changed, total changes)."""
    files = total = 0
    for p in sorted(Path(notes).glob("*.md")):
        try:
            t = p.read_text(encoding="utf-8")
        except OSError:
            continue
        new, n = defang_markdown(t)
        if n:
            p.write_text(new, encoding="utf-8")
            files += 1
            total += n
    return files, total
