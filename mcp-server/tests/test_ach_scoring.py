"""ACH scoring kernel — competing-hypotheses matrix for Rule 13b verify step."""

from __future__ import annotations

import unittest

from praetor.tools.testing._ach import ach_rank, ach_gate


def _xss_record(dom_inconsistent_for_h4: bool = True) -> dict:
    return {
        "candidate": "cand-xss",
        "hypotheses": [
            {"id": "H1", "claim": "stored XSS executes"},
            {"id": "H2", "claim": "benign reflection"},
            {"id": "H3", "claim": "WAF encoding"},
            {"id": "H4", "claim": "JS template-literal context"},
        ],
        "evidence": [
            {"id": "E1", "obs": "raw < and > in body", "diag": "high",
             "src": "auto_probe#17",
             "rate": {"H1": "C", "H2": "I", "H3": "I", "H4": "C"}},
            {"id": "E2", "obs": "marker executed in DOM", "diag": "high",
             "src": "browser_iast#3",
             "rate": {"H1": "C", "H2": "I", "H3": "I",
                      "H4": "I" if dom_inconsistent_for_h4 else "N"}},
        ],
    }


class AchRankTest(unittest.TestCase):

    def test_best_hypothesis_is_zero_inconsistent(self):
        best, ranking = ach_rank(_xss_record())
        self.assertEqual(best, "H1")
        self.assertEqual(ranking[0], ("H1", 0))

    def test_rivals_accumulate_inconsistency(self):
        _, ranking = ach_rank(_xss_record())
        scores = dict(ranking)
        self.assertEqual(scores["H2"], 8)
        self.assertEqual(scores["H3"], 8)
        self.assertEqual(scores["H4"], 4)

    def test_same_source_counts_once(self):
        # Two evidence items from the SAME source+id must not double-count.
        rec = {
            "hypotheses": [{"id": "H1"}, {"id": "H2"}],
            "evidence": [
                {"id": "E1", "src": "probe#1", "diag": "high",
                 "rate": {"H1": "C", "H2": "I"}},
                {"id": "E1", "src": "probe#1", "diag": "high",
                 "rate": {"H1": "C", "H2": "I"}},
            ],
        }
        _, ranking = ach_rank(rec)
        self.assertEqual(dict(ranking)["H2"], 4)

    def test_empty_record(self):
        self.assertEqual(ach_rank({}), (None, []))

    def test_tie_at_top_returns_no_best(self):
        rec = {
            "hypotheses": [{"id": "H1"}, {"id": "H2"}],
            "evidence": [],
        }
        best, ranking = ach_rank(rec)
        self.assertIsNone(best)
        self.assertEqual([s for _, s in ranking], [0, 0])


class AchGateTest(unittest.TestCase):

    def test_confirmed_when_top_zero_and_margin_met(self):
        verdict = ach_gate(_xss_record())
        self.assertEqual(verdict["verdict"], "CONFIRMED")
        self.assertEqual(verdict["best"], "H1")
        self.assertEqual(verdict["blockers"], [])

    def test_inconclusive_when_rival_lacks_discriminating_probe(self):
        # H4 flipped to Neutral on the DOM probe -> no high-diag "I" against H4.
        verdict = ach_gate(_xss_record(dom_inconsistent_for_h4=False))
        self.assertEqual(verdict["verdict"], "INCONCLUSIVE")
        self.assertIn("H4", verdict["blockers"])


if __name__ == "__main__":
    unittest.main()
