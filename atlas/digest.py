#!/usr/bin/env python3
"""Write atlas/work/rules_digest.md: the rule text a labelling agent judges
coverage against, in one file. Built from the reference docs as they stand, so
labels are judged against the catalogue at this commit.

    python atlas/digest.py
"""

from __future__ import annotations

import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
REF = HERE.parent / "reference"


def section(text, start, stop):
    m = re.search(start, text, re.M)
    n = re.search(stop, text[m.end():], re.M)
    return text[m.start(): m.end() + (n.start() if n else len(text))]


def main():
    tax = json.loads((HERE / "taxonomy.json").read_text(encoding="utf-8"))
    principles = (REF / "PRINCIPLES.md").read_text(encoding="utf-8")
    principles = principles[: principles.index("## v1 draft")]
    tx = section((REF / "TX_SEMANTICS.md").read_text(encoding="utf-8"), r"^## §9 Catalogue", r"^## ")
    fm = section((REF / "ENTROPY_TAXONOMY.md").read_text(encoding="utf-8"), r"^## §9", r"^## ")
    fm = "\n".join(ln for ln in fm.splitlines() if ln.startswith(("#", "- `FM-", "**")))
    sweeps = [ln[4:] for ln in (REF / "REGEX_SWEEPS.md").read_text(encoding="utf-8").splitlines()
              if ln.startswith("### SW-")]
    out = ["# Rules digest for atlas labelling", "",
           "## Atlas categories and shapes", ""]
    for name, c in tax["categories"].items():
        out.append(f"- **{name}**: {c['desc']}. Principles {', '.join(c['principles'])}. "
                   f"Shapes: {', '.join(c['shapes'])}")
    out += ["", "## Named rule ids (one per failure-mode bullet of PRINCIPLES.md)", ""]
    out += [f"- `{k}`: {v}" for k, v in tax["rules"].items()]
    out += ["", "## Sweep families", ""] + [f"- {s}" for s in sweeps]
    out += ["", "## Harness phases that need no grep line",
            "- Critical 10 (SKILL.md): entropy chain, dead guards, signing nonce, seed/mnemonic, PIN counter, "
            "boot/update verify and downgrade, WYSIWYS parser-to-pixels, one bounds trace per interface, "
            "zeroization on every exit path, SE/host trust boundary.",
            "- Phase 2b entropy (FM-*), phase 2c transaction semantics (TX-*), phase 4 umbrella re-audit per principle family.",
            "", "---", "", principles.strip(), "", "---", "", tx.strip(), "", "---", "", fm.strip(), ""]
    dest = HERE / "work" / "rules_digest.md"
    dest.parent.mkdir(exist_ok=True)
    dest.write_text("\n".join(out), encoding="utf-8", newline="\n")
    print(dest, len("\n".join(out)), "chars")


if __name__ == "__main__":
    main()
