"""Rules a finding must satisfy before its severity can be believed.

Built from a hand review of all 149 findings in the 2026-10-09 batch
(triage/review-2026-10-11.md): 50 held as reported, 67 were real but
over-rated, 30 were wrong. Of 34 Critical/High claims, 5 survived as High.
The model is a dense ~27B: it follows instructions well and reasons well when
told what to reason about, but it does not carry much domain knowledge and it
does not volunteer the second hop. So every rule here asks it to WRITE DOWN a
specific fact in a named field, and the harness — not the model — draws the
conclusion that fact implies.

  REP-THREAT-MISSING / -VOCAB   **Attacker:** and **Impact:** fields
  REP-SEVERITY-CEILING          severity above what that attacker and impact
                                can support (item 1: 33 over-rated findings
                                had no rubric to stop them)
  REP-SIDECHANNEL-UNSTATED      a timing/constant-time claim must name the
                                secret operand and the attacker's operand
                                (item 2: 14 findings compared two values the
                                user had just typed)
  REP-FOLLOWTHROUGH-MISSING     a Medium+ "no check" claim must cite the
                                callers and the next consumer, and for a build
                                claim the release build (item 3: 13 missed a
                                check one hop away)
  REP-SELF-REFUTED              a finding whose own Layer below / Consequence
                                trace says the attack fails cannot stay above
                                Low without saying why it still lands (item 4)

The vocabularies are small on purpose: a fixed word is something a small model
can pick reliably, and something this module can map without judgement.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import mdfence
from .records import Failure

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
RANK_NAME = {v: k.capitalize() for k, v in SEVERITY_RANK.items()}

#: `### [F-001]`, `## [F-U-F02]`, and the umbrella ids reports also use —
#: `[U-C-4]`, `[U-C-F1]`, `[U-001]`. The tx module's FINDING_ID does not match
#: the U- forms, which is how nine umbrella findings in one batch (five of them
#: High) escaped every report check.
FINDING_HEAD_RE = re.compile(
    r"^#{2,4}\s*\[((?:F|U)-[A-Z0-9]+(?:-[A-Z0-9]+)*)\]\s*(.+)$", re.M)

FIELD_RE_T = r"^\s*[-*]?\s*\*\*{name}\s*:?\*\*\s*:?\s*(.*?)(?=\n\s*[-*]?\s*\*\*[A-Z][^*\n]{{0,40}}\*\*|\n\s*\n|\n---|\Z)"

#: file:line, including the build files that have no extension — Kern cited
#: its release build as `Justfile`, which the extension-only form could never
#: match, so REP-FOLLOWTHROUGH-MISSING was unsatisfiable and phase 3 failed.
CITE_RE = re.compile(
    r"(?:[\w./+-]+\.[A-Za-z0-9_+-]{1,12}"
    r"|(?:[\w./+-]*/)?(?:Makefile|Justfile|justfile|Dockerfile|Kconfig|"
    r"Containerfile|Rakefile|SConstruct|SConscript|Vagrantfile|BUILD|"
    r"WORKSPACE|Earthfile|GNUmakefile))(?::|\s+line\s+)\d+")

# ------------------------------------------------------------- vocabulary --

#: Who the attacker is. One word, the first that fits, read in this order.
ATTACKERS = {
    "remote": "malicious coordinator, host software or companion app talking "
              "to the device over its normal interface",
    "input": "a malicious QR code, SD-card file, NFC tag or other data the "
             "user loads into the device",
    "supply-chain": "a compromised dependency, toolchain or upstream "
                    "repository used to BUILD the firmware",
    "physical": "holds the device, with ordinary tools (USB, SD slot, "
                "opening the case, a debug probe on exposed pins)",
    "lab": "fault injection, power/EM side-channel or chip-level probing "
           "equipment",
    "user-error": "no attacker — the user's own choice or mistake",
    "code-exec": "ALREADY runs arbitrary code on the device",
    "build-change": "only if the project's own build configuration is "
                    "changed in the future",
}

#: What the attacker gets.
IMPACTS = {
    "theft": "funds end up where the attacker controls them, or are burned "
             "as fee",
    "key-exposure": "the seed, a private key or a PIN-equivalent secret is "
                    "learned",
    "forgery": "the device accepts a forged signature or runs unsigned "
               "firmware",
    "misdirect": "funds go somewhere the user did not intend but the "
                 "attacker does not control — locked, delayed, or at a path "
                 "the wallet never scans",
    "dos": "the device crashes, hangs or refuses to work",
    "info-leak": "non-secret metadata is revealed",
    "hardening": "no attack is demonstrated — a missing defence in depth",
}

_SEVERE = {"theft", "key-exposure", "forgery"}

#: Highest severity each (attacker, impact) can reach without an override.
#: Read: "what is the worst this could honestly be".
def severity_ceiling(attacker: str, impact: str) -> int:
    if attacker in ("code-exec", "build-change"):
        return 0                                  # precondition is the impact
    if attacker == "lab":
        # Was Medium for key-exposure. The second run put six lab-only
        # findings exactly there (TRNG health flags, wally_bzero, SE output
        # unchecked), and the hand review had rated every one of that kind
        # Low: a model picks the cap. A lab attack that really reaches keys
        # says why in a Severity override, which buys Medium.
        return 1
    if impact in _SEVERE:
        return {"remote": 4, "input": 4, "supply-chain": 3, "physical": 3,
                "user-error": 1}.get(attacker, 4)
    if impact == "misdirect":
        return 2 if attacker in ("remote", "input", "supply-chain") else 1
    return 1                                      # dos, info-leak, hardening


# ---------------------------------------------------------------- parsing --

@dataclass
class Finding:
    fid: str
    title: str
    line: int
    body: str
    severity: str = ""
    fields: dict = field(default_factory=dict)

    @property
    def rank(self) -> int:
        return SEVERITY_RANK.get(self.severity.lower(), -1)


def _field(body: str, *names: str) -> str | None:
    for name in names:
        m = re.search(FIELD_RE_T.format(name=re.escape(name)), body,
                      re.M | re.S | re.I)
        if m:
            return m.group(1).strip()
    return None


def parse_findings(text: str) -> list[Finding]:
    # Headings are found on the fence mask: a `## ` line inside a quoted
    # evidence block is code, and it used to end the finding there and drop
    # every field after it.
    mask = mdfence.mask_fences(text)
    marks = list(FINDING_HEAD_RE.finditer(mask))
    out = []
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        body = text[m.start():end]
        # A finding ends at the next `## ` section that is not a finding.
        nxt = re.search(r"^##\s+(?!\[)", mask[m.start() + 1:end], re.M)
        if nxt:
            body = body[:nxt.start() + 1]
        sev = _field(body, "Severity") or ""
        sev = re.match(r"[A-Za-z]*", sev.strip("`* ")).group(0)
        out.append(Finding(m.group(1), m.group(2).strip(),
                           text.count("\n", 0, m.start()) + 1, body, sev))
    return out


def _token(value: str | None) -> str:
    if not value:
        return ""
    m = re.match(r"[`*\s]*([A-Za-z-]+)", value)
    return m.group(1).lower() if m else ""


# ------------------------------------------------------------ item 1: rubric --

OVERRIDE_MIN_WORDS = 12


def _override_ok(body: str) -> bool:
    v = _field(body, "Severity override")
    return bool(v and CITE_RE.search(v)
                and len(re.findall(r"\w+", v)) >= OVERRIDE_MIN_WORDS)


def _check_threat(f: Finding, artifact: str) -> tuple[list[Failure], int]:
    """-> (failures, ceiling rank or 4 when it cannot be computed)."""
    fails: list[Failure] = []
    if f.rank <= 0:                       # Info / unparsed: nothing to cap
        return fails, 4
    att = _token(_field(f.body, "Attacker"))
    imp = _token(_field(f.body, "Impact"))
    missing = [n for n, v in (("Attacker", att), ("Impact", imp)) if not v]
    if missing:
        fails.append(Failure(
            "REP-THREAT-MISSING", "error", "structure", artifact=artifact,
            artifact_line=f.line, subject=f.fid,
            message=f"{f.fid} ({f.severity}) has no "
                    + " / ".join(f"**{n}:**" for n in missing) + " field",
            remedy=("add `- **Attacker:** <one of: "
                    + ", ".join(ATTACKERS) + ">` and `- **Impact:** <one of: "
                    + ", ".join(IMPACTS) + ">` under the Severity line. "
                    "The harness derives the highest severity those two "
                    "allow; see FINDING_TEMPLATE 'Severity ceiling'."),
            spec_ref="FINDING_TEMPLATE, severity ceiling"))
        return fails, 4
    bad = [(n, v, vocab) for n, v, vocab in (("Attacker", att, ATTACKERS),
                                             ("Impact", imp, IMPACTS))
           if v not in vocab]
    if bad:
        for n, v, vocab in bad:
            fails.append(Failure(
                "REP-THREAT-VOCAB", "error", "structure", artifact=artifact,
                artifact_line=f.line, subject=f.fid, column=n,
                message=f"{f.fid}: **{n}:** '{v}' is not one of "
                        f"{', '.join(vocab)}",
                remedy=f"use exactly one word from: {', '.join(vocab)}",
                spec_ref="FINDING_TEMPLATE, severity ceiling"))
        return fails, 4
    return fails, severity_ceiling(att, imp)


def _ceiling_failure(f: Finding, cap: int, why: str, artifact: str,
                     remedy_extra: str = "") -> Failure:
    return Failure(
        "REP-SEVERITY-CEILING", "error", "coherence", artifact=artifact,
        artifact_line=f.line, subject=f.fid, column="severity",
        message=f"{f.fid} is {f.severity} but {why} allows at most "
                f"{RANK_NAME[cap]}",
        remedy=(f"lower the severity to {RANK_NAME[cap]} or below"
                + remedy_extra
                + ", or — if the rubric genuinely under-rates this case — add "
                  "`- **Severity override:** <why, with file:line>` "
                  f"(≥{OVERRIDE_MIN_WORDS} words); an override buys one "
                  "level, no more."),
        spec_ref="FINDING_TEMPLATE, severity ceiling")


# ------------------------------------------------- item 2: side channels --

#: A timing / constant-time claim about a comparison. Both halves required:
#: "compare" alone is everywhere, and "timing" alone covers nonce-blinding
#: and power-analysis findings that are not about comparing two values.
_CMP_RE = re.compile(r"(?i)\b(?:memcmp|strn?cmp|strcmp|compare\w*|comparison|"
                     r"==|!=|equality|short-circuit\w*|early[- ]exit\w*)")
_TIMING_RE = re.compile(r"(?i)(?:constant[- ]time|timing|side[- ]channel|"
                        r"non-constant)")
_NONE_RE = re.compile(r"(?i)^\W*(?:none|n/?a|nothing|no\b|not\b)")


def _is_sidechannel(f: Finding) -> bool:
    claim = f.title + "\n" + (_field(f.body, "Root cause") or "")
    return bool(_CMP_RE.search(claim) and _TIMING_RE.search(claim))


def _check_sidechannel(f: Finding, artifact: str
                       ) -> tuple[list[Failure], int | None]:
    """-> (failures, cap) where cap is 0 when the leak cannot help an
    attacker, None when the fields are missing or argue a real leak."""
    if not _is_sidechannel(f):
        return [], None
    names = ("Secret operand", "Attacker operand", "Adaptive")
    vals = {n: _field(f.body, n) for n in names}
    missing = [n for n in names if not vals[n]]
    if missing and f.rank >= 1:
        return [Failure(
            "REP-SIDECHANNEL-UNSTATED", "error", "coherence",
            artifact=artifact, artifact_line=f.line, subject=f.fid,
            message=f"{f.fid} claims a timing leak in a comparison but does "
                    f"not state " + ", ".join(f"**{n}:**" for n in missing),
            remedy=("add three lines: `- **Secret operand:** <the value the "
                    "attacker does NOT know, or none>`, `- **Attacker "
                    "operand:** <the value the attacker chooses and can "
                    "resubmit, or none>`, `- **Adaptive:** yes|no` — yes only "
                    "if each attempt reveals more of the secret itself (raw "
                    "secret compared byte by byte). Two values the user just "
                    "typed have no secret operand; a keyed hash of the "
                    "attacker's own guess is not adaptive."),
            spec_ref="FINDING_TEMPLATE, side channels")], None
    if missing:
        return [], None
    harmless = (_NONE_RE.match(vals["Secret operand"])
                or _NONE_RE.match(vals["Attacker operand"])
                or _token(vals["Adaptive"]) == "no")
    return [], (0 if harmless else None)


# --------------------------------------------- item 3: follow-through --

#: The absence rule's pattern, plus passive "X is not enforced / never set" —
#: the shape of build and hardware claims ("RDP not enforced in default
#: production build", "IO protection configured but not activated"), which
#: the shared pattern does not read as absence. Kept local: widening the
#: shared one would change what REP-FINDING-ABSENCE-UNANSWERED fires on.
_PASSIVE_ABSENCE_RE = re.compile(
    r"(?i)\b(?:not|never)\s+(?:\w+\s+)?(?:enforced|verified|validated|"
    r"checked|enabled|activated|configured|set|read|burned|locked|called|"
    r"used|wired)\b")


class _AbsenceRe:
    def search(self, text):
        from .txsemantics import ABSENCE_IN_FINDING_RE
        return (ABSENCE_IN_FINDING_RE.search(text)
                or _PASSIVE_ABSENCE_RE.search(text))


def _absence_re():
    return _AbsenceRe()


_CONFIG_CLAIM_RE = re.compile(
    r"(?i)(?:sdkconfig|defconfig|Makefile|CMake|\.mk\b|Kconfig|#\s*if(?:n?def)?\b|"
    r"\bbuild (?:flag|config\w*|option)|compile[- ]time|read[- ]?(?:out )?"
    r"protection|\bRDP\b|secure ?boot|eFuse|fuse bit|debug (?:port|access)|"
    r"JTAG|SWD|production (?:build|config))")

_FT_LABELS = {"callers": r"callers?", "consumer": r"consumers?|next consumer",
              "release build": r"release build|release config|build script"}


def _label_value(text: str, label_re: str) -> str | None:
    m = re.search(rf"(?i)(?:^|[\s;|(])(?:{label_re})\s*[:=]\s*(.+?)"
                  rf"(?=(?:^|[\s;|(])(?:callers?|consumers?|next consumer|"
                  rf"release build|release config|build script)\s*[:=]|\Z)",
                  text, re.S)
    return m.group(1).strip() if m else None


NONE_REASON_MIN_WORDS = 8


def _answered(value: str | None) -> bool:
    """A citation, or an honest 'none' — backed by the search that found
    none, or explained. A build-time setting has no runtime consumer to cite
    (Jade's 'consumer: none — the bootloader reads compiled-in CONFIG_*
    values and cannot tell builds apart'), and a value consumed by code
    outside the pinned tree has none in it; both are real answers."""
    if not value:
        return False
    if CITE_RE.search(value):
        return True
    if not re.match(r"(?i)\W*none\b", value):
        return False
    return bool(re.search(r"(?i)\b(?:grep|rg|searched|0 hits|no hits)\b",
                          value)
                or len(re.findall(r"[A-Za-z]\w+", value))
                > NONE_REASON_MIN_WORDS)


def _check_followthrough(f: Finding, artifact: str) -> list[Failure]:
    if f.rank < 2:
        return []
    claim = f.title + "\n" + "\n".join(
        v for v in (_field(f.body, "Root cause"),
                    _field(f.body, "Trace / execution path", "Trace"))
        if v)
    if not _absence_re().search(claim):
        return []
    need = ["callers", "consumer"]
    if _CONFIG_CLAIM_RE.search(claim):
        need.append("release build")
    ft = _field(f.body, "Follow-through") or ""
    unanswered = [n for n in need
                  if not _answered(_label_value(ft, _FT_LABELS[n]))]
    if not unanswered:
        return []
    return [Failure(
        "REP-FOLLOWTHROUGH-MISSING", "error", "coherence", artifact=artifact,
        artifact_line=f.line, subject=f.fid,
        message=(f"{f.fid} is {f.severity} and claims a check is absent, but "
                 f"its **Follow-through:** does not answer: "
                 + ", ".join(unanswered)),
        remedy=("add `- **Follow-through:** callers: <file:line of each "
                "caller, from grep> ; consumer: <file:line of the code that "
                "uses the value next>"
                + (" ; release build: <file:line in the script or config "
                   "the RELEASE is built with>" if "release build" in need
                   else "")
                + "`. A check you did not find is often one call away — the "
                  "caller gates it, or the next function aborts on it. "
                  "Each answer is a file:line (build files without an "
                  "extension too: `Justfile:12`), or `none (grep <pattern> — "
                  "0 hits)`, or `none — <one sentence why>` when the value is "
                  "used at build time or by code outside the pinned tree."),
        spec_ref="FINDING_TEMPLATE, follow-through")]


# --------------------------------------------- item 4: self-refutation --

#: Words with which a finding's own analysis says the attack does not work.
_REFUTE_RE = re.compile(
    r"(?i)\b(?:rejects?|rejected|aborts?|aborted|refuses?|refused|"
    r"invalid signature|signatures? (?:is|are|would be) invalid|"
    r"never confirms?|would (?:still )?fail|fails? closed|"
    r"not reachable|unreachable|cannot be reached|not exploitable|"
    r"(?:currently |already )?mitigated by|prevents?|catches|"
    r"still protects?|defeats?)\b")
_NEGATION_RE = re.compile(
    r"(?i)\b(?:no|not|never|nothing|none|neither|nor|doesn'?t|does not|"
    r"don'?t|do not|didn'?t|without|fails? to|cannot|can'?t|isn'?t|"
    r"aren'?t|unless|if)\b[^.;:]{0,30}$")


#: A defence the text itself scopes down — "prevents X but not Y", "catches
#: stuck output but cannot detect bias", "…until the locktime passes",
#: followed by "However, …". Partial mitigations are what most real findings
#: describe; only an unqualified defence refutes.
_CONTRAST_RE = re.compile(
    r"(?i)\b(?:but|however|except|although|though|yet|until|only (?:if|when|"
    r"for|against)|does not|doesn'?t|cannot|can'?t|not against|whereas|"
    r"residual|remains?)\b")


def refuting_phrase(text: str) -> str:
    """The first unqualified refuting phrase in `text`, or ""."""
    for m in _REFUTE_RE.finditer(text or ""):
        before = text[max(0, m.start() - 40):m.start()]
        before = re.split(r"[.;:\n]", before)[-1]
        if _NEGATION_RE.search(before + " "):
            continue
        # the rest of this sentence, and the opening of the next one
        rest = text[m.end():m.end() + 400]
        end = re.search(r"[.;\n]", rest)
        same = rest[:end.start()] if end else rest
        nxt = " ".join(rest[end.end():].split()[:4]) if end else ""
        if _CONTRAST_RE.search(same) or _CONTRAST_RE.search(nxt):
            continue
        return text[max(0, m.start() - 30):m.end() + 30].strip()
    return ""


def _check_self_refuted(f: Finding, artifact: str) -> list[Failure]:
    if f.rank < 2:
        return []
    for name in ("Layer below", "Consequence trace"):
        v = _field(f.body, name)
        phrase = refuting_phrase(v or "")
        if not phrase:
            continue
        why = _field(f.body, "Why it still lands")
        if why and CITE_RE.search(why):
            return []
        return [Failure(
            "REP-SELF-REFUTED", "error", "coherence", artifact=artifact,
            artifact_line=f.line, subject=f.fid, column="severity",
            message=f"{f.fid} is {f.severity}, but its own **{name}:** says "
                    f"the attack is stopped (\"…{phrase}…\")",
            remedy=("either lower it to Low or Info — the layer you found "
                    "does the job — or add `- **Why it still lands:** "
                    "<the path around that layer, with file:line>`. A "
                    "finding cannot both report a defence and ignore it."),
            spec_ref="FINDING_TEMPLATE, layer below")]
    return []


# ------------------------------------------- impact fixed by the catalogue --

#: Entries whose consequence is settled, so the Impact word is not a choice.
#: The segwit fee attack (TX-03; TX-25/26 for the prev-tx it needs) makes the
#: user pay a fee they were not shown: value leaves the wallet. Five of nine
#: findings on it in the second run called that `misdirect`, which capped
#: them at Medium — keepkey's, a confirmed High, landed at Low.
TX_IMPACT = {"TX-03": "theft", "TX-25": "theft", "TX-26": "theft"}
_SEGWIT_AMOUNT_RE = re.compile(
    r"(?i)(?=.*\b(?:segwit|witness_utxo|non_witness_utxo|prev(?:ious)?[- ]?tx|"
    r"bip-?143)\b)(?=.*\b(?:amounts?|values?|fees?|hash[- ]bind\w*)\b)")


def _check_fixed_impact(f: Finding, artifact: str) -> list[Failure]:
    if f.rank <= 0:
        return []
    imp = _token(_field(f.body, "Impact"))
    if not imp or imp not in IMPACTS:
        return []
    claim = f.title + "\n" + (_field(f.body, "Root cause") or "")
    tids = set(re.findall(r"\bTX-\d+\b", claim))
    want = {TX_IMPACT[t] for t in tids if t in TX_IMPACT}
    if not want and _SEGWIT_AMOUNT_RE.search(f.title):
        want = {"theft"}
    if not want or imp in want:
        return []
    need = sorted(want)[0]
    return [Failure(
        "REP-IMPACT-MISMATCH", "error", "coherence", artifact=artifact,
        artifact_line=f.line, subject=f.fid, column="impact",
        message=f"{f.fid} is the segwit input-amount / fee attack, whose "
                f"impact is '{need}', but it says '{imp}'",
        remedy=(f"set `- **Impact:** {need}`. A fee the user was not shown "
                f"is value leaving the wallet (PLATFORM_FACTS, 'Bitcoin "
                f"signatures'); a warning the user can dismiss bounds the "
                f"severity, not the impact — say so in Layer below."),
        spec_ref="FINDING_TEMPLATE, severity ceiling")]


# ------------------------------------------------------------ duplicates --

_LOC_RE = re.compile(r"([\w./+-]+\.[A-Za-z0-9_+-]{1,12}):(\d+)(?:\s*[-–]\s*(\d+))?")
DUP_LINE_SLACK = 5


def _primary_location(f: Finding):
    loc = _field(f.body, "Location") or ""
    m = _LOC_RE.search(loc)
    if not m:
        return None
    a = int(m.group(2))
    return m.group(1).strip("`"), a, int(m.group(3) or a)


def _check_duplicates(findings: list[Finding], artifact: str) -> list[Failure]:
    """Two findings whose primary Location is the same code.

    specter-diy reported one root cause three times — High, Medium, Medium —
    all at src/apps/wallets/manager.py:894-895. Each repeat inflates the count
    a reader sees and splits the fix across entries. A later finding sharing
    the site must merge or say why it is distinct.
    """
    out: list[Failure] = []
    seen: list[tuple[Finding, tuple]] = []
    for f in findings:
        if f.rank <= 0:
            continue
        loc = _primary_location(f)
        if not loc:
            continue
        for g, gl in seen:
            if (gl[0] == loc[0] and loc[1] <= gl[2] + DUP_LINE_SLACK
                    and gl[1] <= loc[2] + DUP_LINE_SLACK):
                distinct = _field(f.body, "Distinct from")
                if distinct and g.fid in distinct and len(
                        re.findall(r"\w+", distinct)) >= 6:
                    break
                out.append(Failure(
                    "REP-DUPLICATE-ROOT", "error", "coherence",
                    artifact=artifact, artifact_line=f.line, subject=f.fid,
                    message=f"{f.fid} and {g.fid} both locate at "
                            f"{loc[0]}:{loc[1]} — one root cause reported "
                            f"twice",
                    remedy=(f"merge {f.fid} into {g.fid} (keep the higher "
                            f"severity, list both symptoms, note independent "
                            f"rediscovery), or add `- **Distinct from:** "
                            f"{g.fid} — <what differs: a different defect at "
                            f"the same code>`"),
                    spec_ref="RUNBOOK Phase 4, dedupe by root cause"))
                break
        seen.append((f, loc))
    return out


# ------------------------------------------------------------------ entry --

def check_findings(text: str, artifact: str = "report.md") -> list[Failure]:
    out: list[Failure] = []
    findings = parse_findings(text)
    out += _check_duplicates(findings, artifact)
    for f in findings:
        fails, cap = _check_threat(f, artifact)
        out += fails
        out += _check_fixed_impact(f, artifact)
        status = _field(f.body, "Status") or ""
        if re.search(r"(?i)\bUNVERIFIED\b", status) and f.rank > 1:
            out.append(_ceiling_failure(
                f, 1, "Status UNVERIFIED", artifact,
                " — or finish the trace and change the Status; an unchecked "
                "claim belongs in scope gaps, not above Low"))
            continue
        sc_fails, sc_cap = _check_sidechannel(f, artifact)
        out += sc_fails
        out += _check_followthrough(f, artifact)
        out += _check_self_refuted(f, artifact)
        allowed = cap + (1 if _override_ok(f.body) else 0)
        if sc_cap is not None and f.rank > sc_cap:
            out.append(_ceiling_failure(
                f, sc_cap, "a comparison with no secret operand, no "
                "attacker-chosen operand, or no adaptive leak", artifact,
                " — the stated operands mean nothing is learned"))
        elif f.rank > min(allowed, 4) and f.rank >= 0:
            att = _token(_field(f.body, "Attacker"))
            imp = _token(_field(f.body, "Impact"))
            out.append(_ceiling_failure(
                f, min(allowed, 4), f"Attacker '{att}' with Impact '{imp}'",
                artifact))
    return out


def ceiling_for(body: str) -> int | None:
    """The rubric ceiling a finding block declares, or None. Used by the tx
    cross-check to accept a downgrade below a catalogue floor."""
    att = _token(_field(body, "Attacker"))
    imp = _token(_field(body, "Impact"))
    if att in ATTACKERS and imp in IMPACTS:
        return severity_ceiling(att, imp)
    return None
