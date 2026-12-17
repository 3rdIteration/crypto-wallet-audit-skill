"""Near misses: code the audit saw was wrong but dropped.

A phase that notices a defect -- a missing reset, an unchecked return, state
left behind -- but cannot build a path to it usually writes "could not
construct a path, not a finding" into an umbrella note and moves on. That is
where SeedSigner #1102 sat for three weeks: one run noted that
`sign_message_data` was missing from the Home reset and dismissed it.

So every audit phase gets one more tool, `record_dismissed_lead`. The harness
appends each call, tagged with the phase, to audit-notes/dismissed-leads.jsonl.
At the end of the run it writes audit-notes/near-misses.md:
- one entry per code site, with every phase that saw it (independent sightings
  rank first);
- leads at code a reported finding already cites, moved to an appendix;
- sorted by what is at stake;
- headed by a brief for a stronger model (or a person) to settle each lead.

The cheap model stays the one that reads everything; the expensive one reads
only this file and the code it points at (nearmiss_verify.py runs it, one
conversation per lead, and its verdicts are merged in here). No model call
happens in this file.

    python -I nearmiss.py NOTES_DIR      rebuild near-misses.md from the JSONL
"""
from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path

TOOL_NAME = "record_dismissed_lead"
JSONL = "dismissed-leads.jsonl"
REPORT = "near-misses.md"
SECTION_HEADING = "## Near misses (written by the harness)"
#: per conversation (a phase, or one explorer): enough for any honest phase
MAX_PER_CONVERSATION = 40
#: two sightings this close in one file are taken to be the same code
GROUP_SLACK = 3
#: a lead this close to a reported finding's location is taken to be covered
COVER_SLACK = 5
#: nearmiss_verify.py's answers, per code site, and their write-up
VERDICTS = "near-miss-verdicts.json"
VERDICTS_MD = "near-miss-verdicts.md"
VERDICT_NAMES = ("REAL", "NOT REAL", "UNSURE")

#: most at stake first
STAKES = ("signing", "secrets", "tx-review", "auth", "device-state", "dos", "other")
STAKE_HELP = {
    "signing": "what gets signed, or with which key",
    "secrets": "seed, keys or passphrase exposed or left behind",
    "tx-review": "what the user is shown before approving",
    "auth": "PIN, unlock, wipe, attempt counters",
    "device-state": "settings, flow state, persistence",
    "dos": "the device hangs, crashes or bricks",
    "other": "anything else",
}

RULE = (
    "8. RECORD WHAT YOU DROP. When you see code that is wrong -- state left "
    "behind, a missing reset or check, an unchecked return, an off-by-one, a "
    "path that fails open -- but you leave it out of your findings because you "
    "could not build a path to it, it looks unreachable or latent, or it seems "
    "'only robustness', call record_dismissed_lead once for it. It is one call: "
    "it does not go in your notes or the report and it is not a finding. A "
    "stronger reviewer will try to reach it. Do NOT record a lead you cleared by "
    "showing the code is right, nor search noise; DO record a defect you could "
    "not show reachable. 'I could not construct a path' is exactly the case. "
    "But when input an attacker can influence (host, QR code, file, card, peer) "
    "does reach the defect -- an unchecked length into a fixed buffer, a skipped "
    "verification -- it is a finding, marked unverified if you cannot show the "
    "whole attack, not a dismissed lead.")

TOOL = {"type": "function", "function": {
    "name": TOOL_NAME,
    "description": (
        "Record code that is wrong but that you are NOT reporting as a finding, "
        "because you could not show it reachable or harmful. One call per lead; "
        "it is kept out of your notes and the report, for a stronger reviewer to "
        "settle. Not for leads you cleared by showing the code is correct."),
    "parameters": {"type": "object", "properties": {
        "location": {"type": "string",
                     "description": "repo path and line(s) of the defect: src/a/b.py:120 or src/a/b.py:120-131"},
        "defect": {"type": "string",
                   "description": "what the code does wrong, concretely (one or two sentences)"},
        "why_dismissed": {"type": "string",
                          "description": "why you are not reporting it, e.g. which path you tried and what stopped it"},
        "would_matter_if": {"type": "string",
                            "description": "the caller, input, flow order or setting that would make it real"},
        "stake": {"type": "string", "enum": list(STAKES),
                  "description": "what is at stake if it is real: " + "; ".join(
                      f"{k} = {v}" for k, v in STAKE_HELP.items())}},
        "required": ["location", "defect", "why_dismissed", "would_matter_if"]}}}

TEXT_LINE = ("\n- record_dismissed_lead(location, defect, why_dismissed, would_matter_if, "
             "stake=\"other\") — record code that is wrong but that you are not reporting "
             "(see rule 8); stake is one of " + ", ".join(STAKES))

LOC_RE = re.compile(r"^\s*`?([\w./+-]+\.[A-Za-z0-9_+-]{1,12}|[\w./+-]+):(\d+)(?:\s*[-–]\s*(\d+))?`?\s*$")

_lock = threading.Lock()


def parse_location(loc: str):
    """(path, first, last) or None."""
    m = LOC_RE.match(loc or "")
    if not m:
        return None
    a = int(m.group(2))
    b = int(m.group(3) or a)
    return m.group(1).lstrip("./"), min(a, b), max(a, b)


def record(notes: Path, conversation: str, loc: tuple, defect: str, why: str,
           would: str, stake: str) -> str:
    """Append one lead; the message the model sees."""
    notes = Path(notes)
    stake = stake if stake in STAKES else "other"
    for name, val in (("defect", defect), ("why_dismissed", why),
                      ("would_matter_if", would)):
        if len((val or "").strip()) < 10:
            return f"ERROR: {TOOL_NAME} needs a real {name} (a sentence, not a word)"
    with _lock:
        path = notes / JSONL
        rows = load(notes)
        mine = [r for r in rows if r.get("conversation") == conversation]
        if len(mine) >= MAX_PER_CONVERSATION:
            return (f"REFUSED: {MAX_PER_CONVERSATION} leads already recorded in this "
                    f"conversation. Record only defects you could not show reachable.")
        key = (loc[0], loc[1], loc[2], defect.strip())
        if any((r["path"], r["first"], r["last"], r["defect"].strip()) == key
               for r in mine):
            return "Already recorded. Continue."
        row = {"n": len(rows) + 1, "conversation": conversation,
               "phase": conversation.split("/")[0], "path": loc[0],
               "first": loc[1], "last": loc[2], "defect": defect.strip(),
               "why_dismissed": why.strip(), "would_matter_if": would.strip(),
               "stake": stake, "time": time.strftime("%Y-%m-%d %H:%M:%S")}
        notes.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return (f"Recorded dismissed lead #{row['n']} ({loc[0]}:{loc[1]}"
            + (f"-{loc[2]}" if loc[2] != loc[1] else "") + "). It stays out of your "
            "notes and the report. Continue.")


def load(notes: Path) -> list[dict]:
    p = Path(notes) / JSONL
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(r, dict) and {"path", "first", "last", "defect"} <= set(r):
            out.append(r)
    return out


def _near(a, b, slack) -> bool:
    pa, a1, a2 = a
    pb, b1, b2 = b
    same = pa == pb or pa.endswith("/" + pb) or pb.endswith("/" + pa)
    return same and a1 <= b2 + slack and b1 <= a2 + slack


def group(rows: list[dict]) -> list[list[dict]]:
    """Sightings of the same code site, in first-seen order."""
    groups: list[list[dict]] = []
    for r in rows:
        loc = (r["path"], r["first"], r["last"])
        for g in groups:
            if any(_near(loc, (x["path"], x["first"], x["last"]), GROUP_SLACK) for x in g):
                g.append(r)
                break
        else:
            groups.append([r])
    return groups


def reported_findings(notes: Path) -> list:
    """(id, [(path, a, b)]) for every finding in the reports this run wrote."""
    try:
        import freeform
    except ImportError:
        return []
    notes = Path(notes)
    out = []
    rep = notes / "report.md"
    if rep.exists():
        out += [(it.fid, it.locations) for it in
                freeform.parse_report(rep.read_text(encoding="utf-8", errors="replace"))]
    for p in freeform.PASSES:
        f = notes / p.report
        if f.exists():
            out += [(it.fid, it.locations) for it in
                    freeform.parse(f.read_text(encoding="utf-8", errors="replace"), p)]
    return out


def _span(g: list[dict]):
    return g[0]["path"], min(x["first"] for x in g), max(x["last"] for x in g)


def _loc_text(path, a, b) -> str:
    return f"{path}:{a}" + (f"-{b}" if b != a else "")


def _stake(g: list[dict]) -> str:
    return min((x.get("stake", "other") for x in g),
               key=lambda s: STAKES.index(s) if s in STAKES else len(STAKES))


def _phases(g: list[dict]) -> list[str]:
    seen = []
    for x in g:
        if x["phase"] not in seen:
            seen.append(x["phase"])
    return seen


def _first_sentence(s: str, n: int = 110) -> str:
    s = " ".join(s.split())
    m = re.match(r"(.+?[.;])(\s|$)", s)
    s = (m.group(1) if m else s).rstrip(";")
    return s if len(s) <= n else s[:n - 1].rstrip() + "…"


BRIEF = """Each lead below is code that a cheaper model judged to be wrong but did not report, usually because it could not show a path to it. Settle each one by reading the code at its location in the pinned tree.

- The dismissal reason is the claim under test, not a conclusion. "I could not construct a path" is how a real bug (SeedSigner #1102, flow state left behind after the user backed out of a scanner) was dropped.
- Try to reach the code: every caller; every way a flow is entered and left (back, cancel, the Home or main menu, timeouts, errors and exceptions, power loss, reboot); inputs out of order or repeated; state left behind by an earlier, abandoned flow; settings that are off by default.
- Write one verdict per lead: **REAL** with the trace (input or user action, then the defect, then the impact, citing file:line); **NOT REAL** with the evidence that blocks every path; or **UNSURE** with what would settle it.
- Leads several phases saw independently are listed first within each stake. Leads at code a reported finding already cites are in the appendix: check only that the finding covers them."""


def site_key(path: str, a: int, b: int) -> str:
    """A code site's key in near-miss-verdicts.json: its span, not its NM
    number, so a verdict stays with its code if the numbering changes."""
    return f"{path}:{a}-{b}"


def sites(notes: Path) -> tuple[list, list, int]:
    """(open, covered, lead count). open: [(NM id, group)] in report order;
    covered: [(group, finding ids)]."""
    rows = load(notes)
    findings = reported_findings(notes)
    open_, covered = [], []
    for g in group(rows):
        span = _span(g)
        ids = [fid for fid, locs in findings
               if any(_near(span, l, COVER_SLACK) for l in locs)]
        (covered if ids else open_).append((g, ids))
    open_.sort(key=lambda t: (STAKES.index(_stake(t[0])) if _stake(t[0]) in STAKES
                              else len(STAKES), -len(_phases(t[0])), t[0][0]["n"]))
    return [(f"NM-{i:02d}", g) for i, (g, _) in enumerate(open_, 1)], covered, len(rows)


def load_verdicts(notes: Path) -> dict:
    """near-miss-verdicts.json: {"model": ..., "verdicts": {site key: {...}}}."""
    p = Path(notes) / VERDICTS
    if not p.exists():
        return {}
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return d if isinstance(d, dict) and isinstance(d.get("verdicts"), dict) else {}


def verdict_counts(vd: dict) -> dict:
    out = {v: 0 for v in VERDICT_NAMES}
    for x in (vd.get("verdicts") or {}).values():
        if x.get("verdict") in out:
            out[x["verdict"]] += 1
    return out


def _verdict_lines(x: dict | None, model: str) -> list[str]:
    if not x or x.get("verdict") not in VERDICT_NAMES:
        return ["- **Verdict:** _REAL / NOT REAL / UNSURE, with the evidence_"]
    sev = f" ({x['severity']})" if x.get("verdict") == "REAL" and x.get("severity") else ""
    gate = "" if x.get("gate_ok", True) else " _(its answer failed the harness check)_"
    out = [f"- **Verifier ({model}):** **{x['verdict']}**{sev}{gate} — "
           f"{' '.join(str(x.get('summary') or '').split())}"]
    if x.get("evidence"):
        out.append("  - **Cites:** " + ", ".join(f"`{e}`" for e in x["evidence"][:8]))
    out.append(f"  - Full answer: `{VERDICTS_MD}` under {x.get('nm', '')}. A verifier's "
               f"verdict is a second opinion, not a confirmed finding.")
    return out


def build(notes: Path, pin: str = "") -> tuple[str, dict]:
    """The near-misses.md text and its counts."""
    open_sites, covered, n_leads = sites(notes)
    vd = load_verdicts(notes)
    verdicts = vd.get("verdicts") or {}
    model = vd.get("model") or "verifier"
    counts = {"leads": n_leads, "sites": len(open_sites) + len(covered),
              "open": len(open_sites), "covered": len(covered)}
    out = ["# Near misses: code the audit saw was wrong but did not report", "",
           "_Written by the harness from `dismissed-leads.jsonl`. These are not findings._", ""]
    if pin:
        out += [f"Target: {pin}", ""]
    out += [f"{counts['leads']} lead(s) at {counts['sites']} code site(s): "
            f"{counts['open']} to settle, {counts['covered']} at code a reported "
            f"finding already cites (appendix).", ""]
    if verdicts:
        c = verdict_counts(vd)
        out += [f"**Verifier ({model}):** " + ", ".join(f"{c[v]} {v}" for v in VERDICT_NAMES)
                + f" of {len(open_sites)}; its answers, with the code they cite, are in "
                  f"`{VERDICTS_MD}`.", ""]
    out += ["## For the reviewer", "", BRIEF, "", "## Leads", ""]
    if not open_sites:
        out += ["None.", ""]
    for nm, g in open_sites:
        path, a, b = _span(g)
        ph = _phases(g)
        out += [f"### {nm} [{_stake(g)}] `{_loc_text(path, a, b)}` — "
                f"{_first_sentence(g[0]['defect'])}", "",
                f"- **Seen by:** {', '.join(ph)}"
                + (f" ({len(ph)} independent phases)" if len(ph) > 1 else "")]
        if len(g) == 1:
            x = g[0]
            out += [f"- **Defect:** {x['defect']}",
                    f"- **Dismissed because:** {x['why_dismissed']}",
                    f"- **Would matter if:** {x['would_matter_if']}"]
        else:
            for x in g:
                out += [f"- **{x['conversation']}** at "
                        f"`{_loc_text(x['path'], x['first'], x['last'])}`",
                        f"  - **Defect:** {x['defect']}",
                        f"  - **Dismissed because:** {x['why_dismissed']}",
                        f"  - **Would matter if:** {x['would_matter_if']}"]
        out += _verdict_lines(verdicts.get(site_key(path, a, b)), model) + [""]
    out += ["## Appendix: leads at code a reported finding already cites", ""]
    if not covered:
        out += ["None.", ""]
    else:
        out += ["| Location | Seen by | Finding(s) | Defect |", "|---|---|---|---|"]
        for g, ids in covered:
            out.append(f"| `{_loc_text(*_span(g))}` | {', '.join(_phases(g))} | "
                       f"{', '.join(ids)} | "
                       f"{_first_sentence(g[0]['defect']).replace('|', chr(92) + '|')} |")
        out.append("")
    return "\n".join(out), counts


def write(notes: Path, pin: str = "") -> dict | None:
    """Write near-misses.md and its pointer section in report.md. None when
    no lead was recorded (no file is written then)."""
    notes = Path(notes)
    if not (notes / JSONL).exists():
        return None
    text, counts = build(notes, pin)
    (notes / REPORT).write_text(text, encoding="utf-8")
    rep = notes / "report.md"
    if rep.exists():
        t = rep.read_text(encoding="utf-8", errors="replace")
        i = t.find("\n" + SECTION_HEADING)
        if i >= 0:
            j = t.find("\n## ", i + 1 + len(SECTION_HEADING))
            t = t[:i] + (t[j:] if j >= 0 else "")
        sec = (f"{SECTION_HEADING}\n\n"
               f"The audit recorded {counts['leads']} lead(s) it saw but did not report, "
               f"at {counts['sites']} code site(s): {counts['open']} still to settle, "
               f"{counts['covered']} at code a finding above already cites. They are "
               f"listed, with a brief for a reviewer, in `audit-notes/{REPORT}`. They "
               f"are not findings.\n")
        vd = load_verdicts(notes)
        if vd.get("verdicts"):
            c = verdict_counts(vd)
            real = sorted((x for x in vd["verdicts"].values() if x.get("verdict") == "REAL"),
                          key=lambda x: x.get("nm", ""))
            sec += (f"\nA verifier ({vd.get('model') or 'another model'}) settled them: "
                    + ", ".join(f"{c[v]} {v}" for v in VERDICT_NAMES)
                    + f" (`audit-notes/{VERDICTS_MD}`). REAL is its opinion, not a "
                      f"confirmed finding: each needs a human.\n")
            if real:
                sec += "\n| Near miss | Verifier severity | Location | Verifier's summary |\n|---|---|---|---|\n"
                for x in real:
                    summ = " ".join(str(x.get("summary") or "").split()).replace("|", "\\|")
                    sec += (f"| {x.get('nm', '')} | {x.get('severity') or '-'} | "
                            f"`{x.get('location', '')}` | {summ[:200]} |\n")
        rep.write_text(t.rstrip("\n") + "\n\n" + sec, encoding="utf-8")
    return counts


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        raise SystemExit(__doc__.strip().splitlines()[-1])
    c = write(Path(sys.argv[1]))
    print(c if c is not None else f"no {JSONL} in {sys.argv[1]}")
