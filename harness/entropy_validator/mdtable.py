"""Markdown table parser + parse_kv_blocks() for the ### Site bullet form.

Tables require a delimiter row (a no-delimiter run of pipe lines is a parse
failure, TBL-NODELIM — the §11 skeleton bug this whole package exists to catch).
Cell splitting is a scanner, not str.split('|'): it honours backslash escapes
and backtick code spans so pipes inside `a|b` are literal. A missing trailing
pipe is tolerated.

Tables bind to meaning BY SECTION HEADING, never by column-guessing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .mdfence import FencedDoc

HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
DELIM_CELL_RE = re.compile(r"^:?-{1,}:?$")


@dataclass
class Table:
    section: str                       # nearest preceding heading text ("" if none)
    start: int                         # header line number (1-based)
    header: list[str]                  # raw header cell texts
    rows: list[tuple[int, list[str]]]  # (line_no, raw cells)
    has_delim: bool = True

    @property
    def columns(self) -> list[str]:
        return [norm_col(c) for c in self.header]

    def col(self, cells: list[str], name: str) -> str:
        """Cell text for a normalised column name ("" when absent/short row)."""
        cols = self.columns
        if name not in cols:
            return ""
        i = cols.index(name)
        return cells[i].strip() if i < len(cells) else ""


@dataclass
class KvBlock:
    site: str                          # the <file:line> token from '### Site <ref>'
    line: int                          # heading line number
    kv: dict = field(default_factory=dict)          # normalised key -> value
    kv_lines: dict = field(default_factory=dict)    # normalised key -> line no


@dataclass
class ParseIssue:
    id: str          # TBL-NODELIM | TBL-ORPHAN-ROW | TBL-MULTI
    line: int
    section: str
    message: str
    raw: str = ""


def split_cells(line: str) -> list[str]:
    """Split a GFM table line into raw cell texts (unescaped, stripped).

    Scanner: backslash escapes the next char; backtick runs open/close code
    spans; '|' only splits outside both. A missing trailing pipe is tolerated.
    """
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    cells: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n:
            buf.append(s[i + 1])
            i += 2
            continue
        if ch == "`":
            m = re.match(r"`+", s[i:])
            run = m.group(0)
            close = s.find(run, i + len(run))
            if close == -1:            # unterminated span: treat rest as literal
                buf.append(s[i:])
                i = n
                continue
            buf.append(s[i:close + len(run)])
            i = close + len(run)
            continue
        if ch == "|":
            cells.append("".join(buf).strip())
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail or (s and not s.endswith("|")):
        cells.append(tail)
    return cells


def is_delim_row(cells: list[str]) -> bool:
    return bool(cells) and all(DELIM_CELL_RE.match(c.replace(" ", "")) for c in cells)


def norm_col(name: str) -> str:
    """Normalise a column name: lowercase, strip backticks/**, drop a
    parenthesised suffix, '/'->'_', drop trailing '?', non-alnum runs -> '_'."""
    s = name.strip()
    s = s.replace("`", "").replace("**", "")
    s = re.sub(r"\s*\([^)]*\)\s*$", "", s)   # trailing "(+where claimed)" etc.
    s = s.strip().rstrip("?").strip()
    s = s.lower().replace("/", "_")
    s = re.sub(r"[^a-z0-9]+", "_", s).strip("_")
    return _COL_SYNONYMS.get(s, s)


_COL_SYNONYMS = {
    "": "num",
    "site_file_line": "file_line",
    "location_file_line": "file_line",
    "location": "file_line",
    "fileline": "file_line",
    "symbol": "source_symbol",
    "inputs": "input_ids",
    "input_id": "input_ids",
    "credited": "credited_bits",
    "claimed": "claimed_bits",
    "combiner_function": "combiner",
}


def parse_tables(doc: FencedDoc) -> tuple[list[Table], list[ParseIssue]]:
    """Find GFM tables in the text regions of doc. Returns (tables, issues)."""
    tables: list[Table] = []
    issues: list[ParseIssue] = []
    section_at: dict[int, str] = {}
    current = ""
    for ln, line in doc.text_lines():
        h = HEADING_RE.match(line)
        if h:
            current = h.group(2).strip()
        section_at[ln] = current

    # group consecutive pipe-lines into runs
    runs: list[list[tuple[int, str]]] = []
    for ln, line in doc.text_lines():
        if line.lstrip().startswith("|"):
            if runs and runs[-1][-1][0] == ln - 1:
                runs[-1].append((ln, line))
            else:
                runs.append([(ln, line)])
    for run in runs:
        start = run[0][0]
        section = section_at.get(start, "")
        if len(run) == 1:
            issues.append(ParseIssue(
                "TBL-ORPHAN-ROW", start, section,
                "isolated table row not attached to any table", run[0][1].strip()))
            continue
        header = split_cells(run[0][1])
        if len(run) < 2 or not is_delim_row(split_cells(run[1][1])):
            issues.append(ParseIssue(
                "TBL-NODELIM", start, section,
                "table has no |---| delimiter row; rewrite the table with a "
                "delimiter row directly under the header", run[0][1].strip()))
            continue
        rows = [(ln, split_cells(raw)) for ln, raw in run[2:]]
        tables.append(Table(section, start, header, rows, has_delim=True))

    by_section: dict[str, int] = {}
    for t in tables:
        by_section[t.section] = by_section.get(t.section, 0) + 1
        if by_section[t.section] == 2:
            issues.append(ParseIssue(
                "TBL-MULTI", t.start, t.section,
                f"section '{t.section}' contains more than one table; only the "
                f"first is read — merge them"))
    return tables, issues


SITE_HEADING_RE = re.compile(r"^###\s+Site\s+(\S+)\s*$")
KV_RE = re.compile(r"^[-*]\s+([A-Za-z_][A-Za-z0-9_ ]*?)\s*:\s*(.*)$")


def parse_kv_blocks(doc: FencedDoc, heading_re: re.Pattern = SITE_HEADING_RE) -> list[KvBlock]:
    """Parse '### <heading> <subject>' headings followed by '- key: value' bullets.

    Defaults to the '### Site <file:line>' form used by the entropy mixing
    detail. `heading_re` must capture the block subject in group(1); pass a
    different pattern to read another block flavour (e.g. TX entry blocks).

    Fenced code inside a block is safe: doc.text_lines() skips fence delimiters
    and bodies, so a verbatim quote never terminates the block.
    """
    blocks: list[KvBlock] = []
    cur: KvBlock | None = None
    for ln, line in doc.text_lines():
        h = heading_re.match(line.strip())
        if h:
            cur = KvBlock(h.group(1), ln)
            blocks.append(cur)
            continue
        if cur is not None:
            k = KV_RE.match(line.strip())
            if k:
                key = norm_col(k.group(1))
                cur.kv[key] = k.group(2).strip()
                cur.kv_lines[key] = ln
            elif line.strip().startswith("#"):
                # a heading ends the block
                cur = None
            # A prose line between bullets does NOT end the block. It used to,
            # which silently truncated every key after it and reported them as
            # missing — on a real run the model misdiagnosed that as a fence
            # problem and rewrote the artifact three times chasing it. Only a
            # heading (or the next block heading) terminates.
    return blocks
