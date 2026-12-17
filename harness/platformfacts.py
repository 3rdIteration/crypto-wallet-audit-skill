"""Pick the sections of reference/PLATFORM_FACTS.md that apply to a target.

Each section opens with `## <title>` followed by an `<!-- applies: ... -->`
line: `always`, or a comma-separated list of words matched case-insensitively
against what the run already knows about the target (stack profile, sweeps).
Sending only matching sections keeps a 27B model's context for the code: the
whole sheet is short today, but every section added for one platform would
otherwise ride along in every phase of every audit.
"""

from __future__ import annotations

import re

_SECTION_RE = re.compile(r"^## .+$", re.M)
_APPLIES_RE = re.compile(r"<!--\s*applies:\s*(.*?)\s*-->")


def split_sections(doc: str) -> tuple[str, list[tuple[str, list[str], str]]]:
    """-> (preamble, [(title, applies-words, section text), ...])"""
    marks = list(_SECTION_RE.finditer(doc))
    pre = doc[:marks[0].start()] if marks else doc
    out = []
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(doc)
        text = doc[m.start():end].rstrip() + "\n"
        a = _APPLIES_RE.search(text)
        words = ([w.strip().lower() for w in a.group(1).split(",") if w.strip()]
                 if a else ["always"])
        out.append((m.group(0)[3:].strip(), words, text))
    return pre, out


def select(doc: str, *context: str) -> str:
    """The preamble plus every section that applies to `context`."""
    if not doc.strip():
        return ""
    hay = "\n".join(c for c in context if c).lower()
    pre, sections = split_sections(doc)

    def _applies(w: str) -> bool:
        # Whole-token match, not substring: a bare substring test let the
        # applies-word "go" fire on "django" and "ios" on "orion", injecting
        # irrelevant platform sections (prompt bloat that shifts model behavior
        # between runs). Match on word boundaries instead.
        if not w or not w.strip():
            return False
        return re.search(rf"(?<![a-z0-9]){re.escape(w)}(?![a-z0-9])", hay) is not None

    keep = [text for _, words, text in sections
            if "always" in words or any(_applies(w) for w in words)]
    return pre.rstrip() + "\n\n" + "\n".join(keep) if keep else ""
