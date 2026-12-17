"""Characters that should never reach the model invisibly, and, by default,
target text the model should not read at all.

Shared by the harness (which shows them to the model) and the citation checker
(which compares the model's quotes against the tree): both must see the same
text, or a correctly copied quote of a line containing one would read as a
mismatch.

Always neutralized:
- Unicode TAG characters (U+E0000-U+E007F) spell ASCII that renders as nothing
  to a human and reads as text to a model: the "ASCII smuggling" injection.
- Bidi overrides and isolates (U+202A-U+202E, U+2066-U+2069) make code display
  in a different order from how it compiles: "Trojan Source" (CVE-2021-42574).
Both are replaced by a visible `<U+XXXX>` marker.

ASCII-only mode (the default; `tool_output_ascii` in the config): every other
run of non-ASCII characters in target text becomes `<non-ASCII:N>`. The
injection tripwire's patterns are English. Instructions written in Thai,
Chinese or Russian, or in Latin look-alike letters, would pass it and still
reach a model that reads those languages. Masking them means the model sees
that text is there and how long it is, never what it says. What is lost:
non-English comments, locale strings and non-English wordlists. Code, paths
and identifiers in wallet projects are ASCII. The skill's own files and the
model's own notes are trusted and pass with `ascii_only=False`.
"""

import re

NEUTRALIZE_RE = re.compile("[\U000e0000-\U000e007f\u202a-\u202e\u2066-\u2069]")
NON_ASCII_RE = re.compile(r"[^\x00-\x7f]+")
MASK_RE = re.compile(r"<U\+[0-9A-F]{4,5}>|<non-ASCII:\d+>")

#: Set once by the harness from its config (set_ascii_only) so the tools and
#: the citation checker in the same process apply the same rule.
ASCII_ONLY = True


def set_ascii_only(flag: bool) -> None:
    global ASCII_ONLY
    ASCII_ONLY = bool(flag)


def _mark(ch: str) -> str:
    return f"<U+{ord(ch):04X}>"


def neutralize(text: str, ascii_only: bool | None = None) -> str:
    if not text:
        return text
    strict = ASCII_ONLY if ascii_only is None else ascii_only
    if not strict:
        if not NEUTRALIZE_RE.search(text):
            return text
        return NEUTRALIZE_RE.sub(lambda m: _mark(m.group(0)), text)
    if text.isascii():
        return text

    def run(m):
        s = m.group(0)
        if NEUTRALIZE_RE.search(s):
            # keep smuggling and bidi characters individually identifiable
            out, plain = [], 0
            for ch in s:
                if NEUTRALIZE_RE.match(ch):
                    if plain:
                        out.append(f"<non-ASCII:{plain}>")
                        plain = 0
                    out.append(_mark(ch))
                else:
                    plain += 1
            if plain:
                out.append(f"<non-ASCII:{plain}>")
            return "".join(out)
        return f"<non-ASCII:{len(s)}>"
    return NON_ASCII_RE.sub(run, text)
