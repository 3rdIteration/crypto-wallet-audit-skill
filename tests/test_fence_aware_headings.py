#!/usr/bin/env python3
"""A `## ` line inside a fenced evidence block is code, not a heading.

seedsigner-shieldsigner (LiteLLM medium run, 2026-11-04): F-007 quoted
seedsigner-os/opt/luckfox/secure-boot/dev-keys/README.md, whose second section
is `## Why it exists`. _FINDINGS_SECTION_RE ended the Findings section on that
line, so F-008..F-018 -- all written up in full -- read as missing:

    REP-FINDINGS-PARTIAL  the summary table lists 19 findings but the
                          Findings section writes up only 9

The model concluded the gate read a character prefix of report.md and spent
its repair compressing the report; it passed only because a later trim cut
that evidence block. findingrules.parse_findings had the same flaw: its
"a finding ends at the next `## `" rule cut a finding's body at a quoted
heading and dropped every field after it.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator import findingrules as FR                 # noqa: E402
from entropy_validator import mdfence                            # noqa: E402
from entropy_validator import txsemantics as T                   # noqa: E402

#: The quoted README, as the report carried it.
README_QUOTE = (
    "```markdown seedsigner-os/opt/luckfox/secure-boot/dev-keys/README.md:1-8\n"
    "# PUBLIC dev key - NOT a secret\n"
    "\n"
    "`dev.key` / `dev.pubkey` / `dev.crt` here are an **intentionally published**\n"
    "RSA-2048 keypair.\n"
    "\n"
    "## Why it exists\n"
    "```\n")


def finding(fid, evidence=""):
    return (f"## [{fid}] Title of {fid}\n"
            "- **Severity:** Low\n"
            "- **Location:** src/a.py:1\n"
            "- **Evidence:**\n\n" + evidence + "\n"
            "- **Remediation:** fix it.\n\n")


def report(*fids, quote_in=None, tail=""):
    rows = "".join(f"| {f} | Low | Confirmed | P-20 | t |\n" for f in fids)
    body = "".join(finding(f, README_QUOTE if f == quote_in else "")
                   for f in fids)
    return ("# Report\n\n## Summary\n"
            "| ID | Severity | Confidence | Principle | Title |\n"
            "|----|----------|------------|-----------|-------|\n" + rows +
            "\n## Findings\n\n" + body + tail +
            "## Strengths\n\n### Design\n\n## Coverage statement\n\ntext\n")


def ids(fs):
    return [f.id for f in fs]


class TestMaskFences(unittest.TestCase):
    def test_offsets_and_line_breaks_are_kept(self):
        text = "a\n```\n## inside\n```\n## outside\n"
        m = mdfence.mask_fences(text)
        self.assertEqual(len(m), len(text))
        self.assertEqual(m.count("\n"), text.count("\n"))
        self.assertNotIn("## inside", m)
        self.assertIn("## outside", m)
        self.assertIn("```", m)                       # markers stay

    def test_crlf_survives(self):
        text = "x\r\n```\r\n## in\r\n```\r\n"
        m = mdfence.mask_fences(text)
        self.assertEqual(len(m), len(text))
        self.assertEqual(m.count("\r\n"), 4)

    def test_an_unclosed_fence_is_left_alone(self):
        """Blanking it would hide the rest of the note."""
        text = "## [F-001] a\n```\n## [F-002] b\n"
        self.assertEqual(mdfence.mask_fences(text), text)

    def test_no_fence_returns_the_text(self):
        self.assertEqual(mdfence.mask_fences("## a\nb\n"), "## a\nb\n")


class TestReportSubstance(unittest.TestCase):
    def test_a_quoted_heading_does_not_end_the_findings_section(self):
        fids = [f"F-{i:03d}" for i in range(1, 12)]
        fs = T.check_report_substance(report(*fids, quote_in="F-007"))
        self.assertEqual(ids(fs), [])

    def test_a_real_heading_still_ends_it(self):
        """A write-up placed after a real `## ` section is still outside."""
        text = report("F-001", "F-002").replace(
            "## [F-002]", "## Umbrella dispositions\n\ntext\n\n## [F-002]", 1)
        fs = T.check_report_substance(text)
        self.assertIn("REP-FINDINGS-PARTIAL", ids(fs))

    def test_a_fenced_finding_heading_is_not_a_write_up(self):
        text = report("F-001", "F-002").replace(
            finding("F-002"), "```\n## [F-002] quoted, not written\n```\n")
        fs = T.check_report_substance(text)
        self.assertIn("REP-FINDINGS-PARTIAL", ids(fs))

    def test_an_unbalanced_fence_names_itself(self):
        """The LiteLLM run's final report: a stray ``` after a closed block
        opened a new fence that swallowed the next finding's heading. It
        renders as code, so it is missing -- and the message says why."""
        stray = "```python a.py:1-2\nx = 1\n```\n    orphan code line\n```\n\n"
        text = report("F-001", "F-002").replace(
            "- **Remediation:** fix it.\n\n## [F-002]",
            "- **Remediation:** fix it.\n\n" + stray + "## [F-002]", 1)
        text = text.replace("- **Remediation:** fix it.\n\n## Strengths",
                            "```\n- **Remediation:** fix it.\n\n## Strengths", 1)
        fs = T.check_report_substance(text)
        msg = next(f.message for f in fs if f.id == "REP-FINDINGS-PARTIAL")
        self.assertIn("missing: F-002", msg)
        self.assertIn("inside a code fence opened at line", msg)

    def test_lettered_ids_do_not_crash_the_missing_list(self):
        """ERA-firmware-p's phase 5 summarised F-U1..F-U5; sorting the missing
        ids with int() on the part after the dash took the whole run down."""
        text = report("F-001", "F-U1", "F-UF-3", "F-010")
        for f in ("F-U1", "F-UF-3", "F-010"):
            text = text.replace(finding(f), "")
        msg = next(f.message for f in T.check_report_substance(text)
                   if f.id == "REP-FINDINGS-PARTIAL")
        self.assertIn("F-010, F-U1, F-UF-3", msg)

    def test_a_write_up_below_the_section_says_where_it_ended(self):
        text = report("F-001", "F-002").replace(
            "## [F-002]", "## Umbrella dispositions\n\ntext\n\n## [F-002]", 1)
        msg = next(f.message for f in T.check_report_substance(text)
                   if f.id == "REP-FINDINGS-PARTIAL")
        self.assertIn("'## Umbrella dispositions', where the Findings section "
                      "ends", msg)

    def test_a_fenced_placeholder_line_is_code(self):
        quote = "```xml a.xml:1-3\n<element attribute=\"value\" other=\"x\">\n```\n"
        fs = T.check_report_substance(report("F-001", quote_in=None).replace(
            "- **Evidence:**\n\n", "- **Evidence:**\n\n" + quote, 1))
        self.assertNotIn("REP-PLACEHOLDER-UNFILLED", ids(fs))

    def test_finding_blocks_keep_their_full_bodies(self):
        """The per-finding checks split on _finding_marks: the block after
        the quote is still F-007's, and F-008 starts where it should."""
        text = report("F-007", "F-008", quote_in="F-007")
        marks = T._finding_marks(text)
        self.assertEqual([m.group(1) for m in marks], ["F-007", "F-008"])
        body = text[marks[0].start():marks[1].start()]
        self.assertIn("## Why it exists", body)
        self.assertIn("**Remediation:** fix it.", body)


class TestStrengths(unittest.TestCase):
    def test_a_quoted_heading_does_not_end_strengths(self):
        text = ("## Strengths\n\n### Design\n\n```\n## not a heading\n```\n"
                "| Strength | Evidence |\n|---|---|\n| a | src/a.py:1 |\n"
                "## Coverage statement\n")
        body = T._strengths_body(text)
        self.assertIn("| a | src/a.py:1 |", body)
        self.assertNotIn("Coverage statement", body)
        rows = T._strengths_rows(text)
        self.assertEqual([c[0] for _, c in rows["Design"]], ["a"])


class TestFindingsMdParser(unittest.TestCase):
    def test_fields_after_a_quoted_heading_are_kept(self):
        text = "# Findings\n\n" + finding("F-007", README_QUOTE) + finding("F-008")
        fs = FR.parse_findings(text)
        self.assertEqual([f.fid for f in fs], ["F-007", "F-008"])
        self.assertIn("**Remediation:** fix it.", fs[0].body)
        self.assertEqual(fs[0].severity, "Low")

    def test_a_real_section_still_ends_a_finding(self):
        text = finding("F-001") + "## Appendix\n\nnot part of F-001\n"
        fs = FR.parse_findings(text)
        self.assertNotIn("not part of F-001", fs[0].body)


if __name__ == "__main__":
    unittest.main()
