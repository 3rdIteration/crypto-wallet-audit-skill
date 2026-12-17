"""Fence-aware region scanner for markdown notes.

`split_fences()` is the substrate for everything else: the placeholder scan's
"outside fenced blocks" rule, code-block <-> citation association, and table
scanning all need to know which lines are fenced code and which are prose.

A fence opens on a line of >=3 backticks or tildes (up to 3 leading spaces) and
closes on a line of the same char with length >= the opening run and nothing
else on the line. That closing rule is what lets a ````markdown outer fence
contain ```json inner fences without terminating early.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")


@dataclass
class Region:
    kind: str            # "text" | "fence"
    start: int           # 1-based first line of the region
    end: int             # 1-based last line of the region (inclusive)
    info: str = ""       # fence info string ("" for text regions)
    char: str = ""       # fence char ("`" or "~")
    length: int = 0      # opening fence length
    closed: bool = True  # False when the fence runs to EOF (FENCE-UNCLOSED)


@dataclass
class FencedDoc:
    text: str
    lines: list[str]
    regions: list[Region] = field(default_factory=list)

    @property
    def unclosed(self) -> list[Region]:
        return [r for r in self.regions if r.kind == "fence" and not r.closed]

    @property
    def fences(self) -> list[Region]:
        return [r for r in self.regions if r.kind == "fence"]

    def fence_at(self, line_no: int) -> Region | None:
        for r in self.regions:
            if r.kind == "fence" and r.start <= line_no <= r.end:
                return r
        return None

    def in_fence(self, line_no: int) -> bool:
        return self.fence_at(line_no) is not None

    def text_lines(self):
        """Yield (line_no, line) for lines outside any fence."""
        for r in self.regions:
            if r.kind == "text":
                for i in range(r.start, r.end + 1):
                    yield i, self.lines[i - 1]

    def fence_body(self, region: Region) -> list[tuple[int, str]]:
        """(line_no, line) pairs strictly inside a fence region."""
        first = region.start + 1
        last = region.end - 1 if region.closed else region.end
        return [(i, self.lines[i - 1]) for i in range(first, last + 1) if first <= last]


def mask_fences(text: str) -> str:
    """`text` with every line strictly inside a CLOSED fence blanked to spaces.

    Same length, same line breaks, so a match's offsets in the mask index the
    original text. A regex that splits a note on headings runs on this:
    run over the raw text, `^##` also matches lines inside quoted code, and a
    finding whose evidence quoted a README's `## Why it exists` ended the
    report's Findings section there, so the ten write-ups after it read as
    missing (REP-FINDINGS-PARTIAL).

    Fence marker lines are kept. An unclosed fence is left as it is:
    blanking it would hide the rest of the note and turn a stray ``` into
    "missing" findings. FENCE-UNCLOSED is the check that reports it.
    """
    doc = split_fences(text)
    inside = {i for r in doc.fences if r.closed for i, _ in doc.fence_body(r)}
    if not inside:
        return text
    out = []
    for n, ln in enumerate(text.splitlines(keepends=True), start=1):
        if n in inside:
            body = ln.splitlines()[0]
            out.append(" " * len(body) + ln[len(body):])
        else:
            out.append(ln)
    return "".join(out)


def split_fences(text: str) -> FencedDoc:
    lines = text.splitlines()
    n = len(lines)
    regions: list[Region] = []
    i = 0
    text_start = 1  # 1-based start of the pending text region
    while i < n:
        m = OPEN_RE.match(lines[i])
        if not m:
            i += 1
            continue
        run, info = m.group(1), m.group(2).strip()
        char, length = run[0], len(run)
        open_line = i + 1
        close_re = re.compile(r"^ {0,3}" + re.escape(char) + "{" + str(length) + r",}\s*$")
        j = i + 1
        closed = False
        while j < n:
            if close_re.match(lines[j]):
                closed = True
                break
            j += 1
        if open_line - 1 >= text_start:
            regions.append(Region("text", text_start, open_line - 1))
        end = (j + 1) if closed else n
        regions.append(Region("fence", open_line, end, info, char, length, closed))
        i = (j + 1) if closed else n
        text_start = i + 1
    if text_start <= n:
        regions.append(Region("text", text_start, n))
    return FencedDoc(text, lines, regions)
