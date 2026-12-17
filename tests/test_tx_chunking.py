#!/usr/bin/env python3
"""One transaction-semantics pass carried 55% of a run's tokens and failed.

seedsigner-shieldsigner, phase2c_tx_bind:

    286 req   215k avg prompt   223k maxctx   90 trims   61.5M tok   1h59m   FAIL

It sat against the context ceiling (223k, the 0.85 safety margin on 262144),
trimmed ninety times, made real progress -- 46 -> 27 -> 12 -> 1 errors -- then
stalled on the last one and the no-progress breaker stopped it after two hours.
The other eighteen phases together spent 50M; this one spent 61.5M alone.

The pass judged every binding-model entry, nineteen of them, so its §10 slice
was 85,884 of the catalogue's 103,286 chars. phase2c_tx_cover judged ELEVEN and
finished in 17 requests at 79k average with no trims -- so eleven was workable
and nineteen was not. The default is five, under both, because the dominant
cost was never the slice: a large gate opens with many errors and a repair loop
clearing 46 of them at 215k tokens a round does not converge.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import audit_runner as A                                  # noqa: E402

#: The real binding and coverage sets at the catalogue this was written against.
BIND = ("TX-01 TX-03 TX-05 TX-06 TX-08 TX-09 TX-12 TX-13 TX-14 TX-16 TX-18 "
        "TX-21 TX-22 TX-23 TX-24 TX-25 TX-26 TX-28 TX-30").split()
COVER = "TX-02 TX-04 TX-07 TX-10 TX-11 TX-15 TX-17 TX-19 TX-20 TX-27 TX-29".split()


class TestChunkingInvariants(unittest.TestCase):
    def test_nothing_is_lost_or_duplicated(self):
        for ids in (BIND, COVER):
            with self.subTest(n=len(ids)):
                flat = [i for c in A.chunk_tx_ids(ids) for i in c]
                self.assertEqual(flat, list(ids))

    def test_no_chunk_exceeds_the_limit(self):
        for n in range(0, 40):
            ids = [f"TX-{i:02}" for i in range(n)]
            for limit in (1, 3, 5, 10):
                with self.subTest(n=n, limit=limit):
                    for c in A.chunk_tx_ids(ids, limit):
                        self.assertLessEqual(len(c), limit)

    def test_order_is_preserved(self):
        """Entries are judged in catalogue order so a reader can follow the
        artifact against the spec."""
        flat = [i for c in A.chunk_tx_ids(BIND) for i in c]
        self.assertEqual(flat, sorted(BIND, key=flat.index))

    def test_empty_is_no_phases_not_one_empty_phase(self):
        self.assertEqual(A.chunk_tx_ids([]), [])

    def test_a_small_set_stays_one_chunk(self):
        """Which is what keeps the original phase name on a small catalogue."""
        self.assertEqual(len(A.chunk_tx_ids(["TX-01", "TX-02"])), 1)
        self.assertEqual(len(A.chunk_tx_ids(["TX-0%d" % i for i in range(5)])), 1)

    def test_the_remainder_is_spread_not_dumped(self):
        """21 at a limit of 5 must not become 5,5,5,5,1: a one-entry pass pays
        a whole spec injection and conversation setup for almost no work."""
        sizes = [len(c) for c in A.chunk_tx_ids([f"T{i}" for i in range(21)], 5)]
        self.assertEqual(sizes, [5, 4, 4, 4, 4])
        self.assertGreaterEqual(min(sizes), 2)

    def test_no_chunk_is_a_singleton_once_there_are_several(self):
        for n in range(6, 40):
            sizes = [len(c) for c in A.chunk_tx_ids([f"T{i}" for i in range(n)])]
            with self.subTest(n=n):
                self.assertGreater(min(sizes), 1, f"{n} -> {sizes}")

    def test_a_degenerate_limit_does_not_explode(self):
        self.assertEqual([len(c) for c in A.chunk_tx_ids(["a", "b"], 0)], [1, 1])
        self.assertEqual([len(c) for c in A.chunk_tx_ids(["a", "b"], None)], [1, 1])


class TestTheRealSetsSplitSensibly(unittest.TestCase):
    def test_nineteen_binding_entries_become_four_passes(self):
        self.assertEqual([len(c) for c in A.chunk_tx_ids(BIND)], [5, 5, 5, 4])

    def test_eleven_coverage_entries_become_three(self):
        self.assertEqual([len(c) for c in A.chunk_tx_ids(COVER)], [4, 4, 3])

    def test_the_largest_pass_is_well_under_what_failed(self):
        """Nineteen entries failed; eleven worked. Every pass must be under
        eleven, not merely under nineteen."""
        for ids in (BIND, COVER):
            self.assertLess(max(len(c) for c in A.chunk_tx_ids(ids)), 11)


class TestTheKnobIsWired(unittest.TestCase):
    def test_the_default_is_small(self):
        self.assertEqual(A.TX_CHUNK_MAX_ENTRIES, 5)
        self.assertEqual(A.DEFAULTS["tx_chunk_max_entries"],
                         A.TX_CHUNK_MAX_ENTRIES)

    def test_it_can_be_tuned_without_touching_code(self):
        """The point of the knob: size against real runs."""
        self.assertEqual(len(A.chunk_tx_ids(BIND, 3)), 7)
        self.assertEqual(len(A.chunk_tx_ids(BIND, 19)), 1)

    def test_raising_it_past_the_set_restores_one_pass(self):
        """Which restores the original phase name, so a resume still works."""
        self.assertEqual(len(A.chunk_tx_ids(BIND, 100)), 1)


class TestSliceShrinks(unittest.TestCase):
    """The mechanical reason this helps: the §10 slice a pass carries is
    re-sent on every request in its conversation."""

    SPEC = (ROOT / "reference" / "TX_SEMANTICS.md").read_text(encoding="utf-8")

    def _slice(self, ids):
        return len(A.extract_sections(self.SPEC, list(ids)))

    def test_a_chunk_carries_far_less_entry_detail(self):
        whole = self._slice(BIND)
        worst = max(self._slice(c) for c in A.chunk_tx_ids(BIND))
        self.assertLess(worst, whole / 2.5)

    def test_every_entry_still_reaches_exactly_one_pass(self):
        """Shrinking must not drop an entry: each has to be judged somewhere."""
        seen = []
        for c in A.chunk_tx_ids(BIND):
            detail = A.extract_sections(self.SPEC, list(c))
            for i in c:
                self.assertIn(i, detail)
                seen.append(i)
        self.assertEqual(sorted(seen), sorted(BIND))


if __name__ == "__main__":
    unittest.main(verbosity=1)
