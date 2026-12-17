#!/usr/bin/env python3
"""overview_review.py: the plain-language overview of a finished audit.

The model writes prose; the harness fixes the ratings, the banner and the
closing section, and checks the draft for missing weaknesses and code talk.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import overview_review as O                              # noqa: E402

REPORT = """# Security Audit Report: Demo Wallet

- **Target:** demo/wallet
- **Commit:** 0123456789abcdef0123456789abcdef01234567  **Date:** 2026-12-01

## Summary

| ID | Severity | Confidence | Principle | Title |
|----|----------|------------|-----------|-------|
| F-001 | High | High | P-18 | Change output not bound to the wallet |
| F-002 | Medium (UNVERIFIED) | Low | P-19/P-07 | PIN counter may reset on power loss |
| F-003 | Medium | High | P-07/P-19 | Seed copy left in RAM after backup |
| F-004 | Low | High | P-15 | Build fetches not hash-pinned |

## Critical 10 (mandatory)

| # | Question | Answer |
|---|---|---|
| 1 | Entropy | TRNG |

## Entropy source analysis (M/O/A/T)

Hardware RNG only.

## Transaction semantics

| TX id | Verdict |
|---|---|
| TX-01 | DEFECT |

**Coverage gaps:** locktime not shown.

## Findings

## [F-001] Change output not bound to the wallet
- **Severity:** High
- **Attacker:** remote
- **Impact:** theft

### [F-002] PIN counter may reset on power loss
- **Attacker:** physical
- **Impact:** key-exposure

### [F-003] Seed copy left in RAM after backup
- **Attacker:** lab
- **Impact:** key-exposure

## Strengths

Fail-closed RNG.

## Coverage statement

| Principle | Status | Evidence |
|---|---|---|
| P-24 | N/A | no Android |
| P-25 | N/A | no companion |
| P-26 | N/A | no wallet file |

### Untraced code

1. Secure element firmware.

## Appendix

- notes
"""


def notes_dir(tmp: str, status: dict | None = None) -> Path:
    d = Path(tmp) / "audit-notes"
    d.mkdir()
    (d / "report.md").write_text(REPORT, encoding="utf-8")
    if status is not None:
        (d / O.STATUS_FILE).write_text(json.dumps(status), encoding="utf-8")
    return d


def rating(a: dict, key: str) -> str:
    return next(r["rating"] for r in a["scorecard"] if r["key"] == key)


GOOD = """## The short version
A demo.

## At a glance
- **What it is:** demo

## Scorecard
| Area | Rating | In plain words |
|---|---|---|
| Key generation and randomness | Serious issue found | Fine. |
| Checking what you sign | No major issues found | One gap. |

## What it does well
- Good RNG.

## What to watch out for
### Change can be redirected (F-001)
Text.
### Seed left in memory (F-003)
Text.
### PIN counter (F-002)
Text.

## Randomness and key generation
Hardware.

## Checking what you sign
Screen.

## What this review could not check
- The chip.

## Tips for owners
- Use a PIN.
"""


class Parse(unittest.TestCase):
    def test_findings_from_summary_and_bodies(self):
        with tempfile.TemporaryDirectory() as t:
            a = O.analyse(notes_dir(t))
        f = {x["id"]: x for x in a["findings"]}
        self.assertEqual(a["product"], "Demo Wallet")
        self.assertEqual(a["commit"][:7], "0123456")
        self.assertEqual(f["F-001"]["severity"], "High")
        self.assertEqual((f["F-001"]["attacker"], f["F-001"]["impact"]), ("remote", "theft"))
        self.assertTrue(f["F-002"]["unverified"])
        self.assertEqual(f["F-003"]["principles"], ["P-07", "P-19"])
        self.assertEqual(f["F-003"]["attacker"], "lab")

    def test_findings_written_as_level_two_headings_stay_in_findings(self):
        sec = O.sections(REPORT)
        self.assertIn("[F-001]", sec["Findings"])
        self.assertIn("Fail-closed RNG", sec["Strengths"])


class Scorecard(unittest.TestCase):
    def test_ratings_follow_fixed_rules(self):
        with tempfile.TemporaryDirectory() as t:
            a = O.analyse(notes_dir(t))
        self.assertEqual(rating(a, "signing"), O.R_SERIOUS)
        # F-003 is rated under its primary principle (P-07, physical) only.
        self.assertEqual(rating(a, "physical"), O.R_CONCERN)
        # P-19's only primary finding is UNVERIFIED and low confidence.
        self.assertEqual(rating(a, "access"), O.R_CLEAR + O.UNCONF)
        self.assertEqual(rating(a, "updates"), O.R_CLEAR)
        self.assertEqual(rating(a, "companion"), O.R_NA)
        access = next(r for r in a["scorecard"] if r["key"] == "access")
        self.assertEqual(set(access["ids"]), {"F-002", "F-003"})

    def test_person_can_reject_a_finding(self):
        with tempfile.TemporaryDirectory() as t:
            a = O.analyse(notes_dir(t, {"F-001": "rejected", "F-003": "reported"}))
        self.assertNotIn("F-001", [f["id"] for f in a["findings"]])
        self.assertEqual(a["rejected"], ["F-001"])
        self.assertEqual(rating(a, "signing"), O.R_CLEAR)
        self.assertIn("1 of 3", O.banner(a))

    def test_unchecked_banner_says_draft(self):
        with tempfile.TemporaryDirectory() as t:
            a = O.analyse(notes_dir(t))
        self.assertIn("Draft", O.banner(a))


class Checks(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.a = O.analyse(notes_dir(self.t.name))

    def tearDown(self):
        self.t.cleanup()

    def test_good_draft_passes(self):
        self.assertEqual(O.check(self.a, GOOD), [])

    def test_missing_weakness_and_code_talk_are_caught(self):
        bad = GOOD.replace("(F-003)", "").replace("Hardware.", "See src/rng.c:42.")
        probs = O.check(self.a, bad)
        self.assertTrue(any("F-003" in p for p in probs))
        self.assertTrue(any("src/rng.c:42" in p for p in probs))

    def test_unverified_medium_must_still_be_named(self):
        probs = O.check(self.a, GOOD.replace("(F-002)", ""))
        self.assertTrue(any("F-002" in p for p in probs))

    def test_missing_section_is_caught(self):
        probs = O.check(self.a, GOOD.replace("## Tips for owners", "## Advice"))
        self.assertIn("missing section '## Tips for owners'", probs)

    def test_scorecard_ratings_are_put_back(self):
        md, notes = O.fix_scorecard(self.a, GOOD)
        self.assertIn("| Checking what you sign | Serious issue found | One gap. |", md)
        self.assertIn("| Key generation and randomness | No major issues found | Fine. |", md)
        self.assertIn("| Companion apps and connections | Not applicable |  |", md)
        self.assertTrue(any("model wrote 'Serious issue found'" in n for n in notes))
        self.assertTrue(any("rows missing" in n for n in notes))
        self.assertIn("## What it does well", md)


class Prompt(unittest.TestCase):
    def test_prompt_carries_plain_wording_and_drops_tx_rows(self):
        with tempfile.TemporaryDirectory() as t:
            a = O.analyse(notes_dir(t))
        user = O.build_messages(a, "## Platform\nA demo.")[1]["content"]
        self.assertIn("funds could be stolen", user)
        self.assertIn("not yet checked by a person", user)
        self.assertIn("| Checking what you sign | Serious issue found |  |", user)
        self.assertNotIn("| TX-01 |", user)
        self.assertIn("locktime not shown", user)


class WholeNotes(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.d = notes_dir(self.t.name)
        (self.d / "findings.md").write_text("FINDINGS-BODY", encoding="utf-8")
        (self.d / "umbrella-U-B.md").write_text("UMBRELLA-B", encoding="utf-8")
        (self.d / "near-misses.md").write_text("NEAR" * 3000, encoding="utf-8")
        (self.d / "odd-note.md").write_text("ODD", encoding="utf-8")
        (self.d / "overview-review.md").write_text("OLD-OVERVIEW", encoding="utf-8")
        self.a = O.analyse(self.d)

    def tearDown(self):
        self.t.cleanup()

    def text(self, msgs):
        return msgs[1]["content"]

    def test_full_reads_every_note_but_its_own_output(self):
        msgs, used = O.choose_messages(self.a, self.d, "", "full", None, log=lambda *_: None)
        u = self.text(msgs)
        self.assertEqual(used, "full")
        for s in ("FINDINGS-BODY", "UMBRELLA-B", "ODD", "NOT findings", "the report wins"):
            self.assertIn(s, u)
        self.assertNotIn("OLD-OVERVIEW", u)
        self.assertLess(u.index("FINDINGS-BODY"), u.index("UMBRELLA-B"))
        self.assertLess(u.index("UMBRELLA-B"), u.index("NEARNEAR"))

    def test_near_misses_go_first_when_tight(self):
        full, _ = O.choose_messages(self.a, self.d, "", "full", None, log=lambda *_: None)
        budget = O.est_tokens(full) - 1000
        msgs, used = O.choose_messages(self.a, self.d, "", "full", budget, log=lambda *_: None)
        self.assertIn("dropped near-misses.md", used)
        self.assertIn("FINDINGS-BODY", self.text(msgs))

    def test_auto_falls_back_to_trimmed(self):
        msgs, used = O.choose_messages(self.a, self.d, "", "auto", 10, log=lambda *_: None)
        self.assertEqual(used, "trimmed")
        self.assertNotIn("FINDINGS-BODY", self.text(msgs))
        with self.assertRaises(SystemExit):
            O.choose_messages(self.a, self.d, "", "full", 10, log=lambda *_: None)


if __name__ == "__main__":
    unittest.main()
