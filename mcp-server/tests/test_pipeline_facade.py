"""Smoke test for evidence.pipeline facade — every short-code resolves."""

from __future__ import annotations

import unittest

from praetor.tools.evidence import pipeline


EXPECTED = {
    "q1_scope", "q2_repro", "q3_impact", "q4_dedup",
    "q5_evidence", "q6_never_submit", "q7_triager", "scanner_proof",
}


class PipelineFacadeTest(unittest.TestCase):

    def test_every_short_code_present(self):
        self.assertEqual(set(pipeline.GATES), EXPECTED)

    def test_every_gate_has_check(self):
        for code in pipeline.GATES:
            fn = pipeline.gate_fn(code)
            self.assertTrue(callable(fn), f"{code}.check must be callable")

    def test_short_codes_match_question_chain(self):
        self.assertEqual(set(pipeline.all_short_codes()), EXPECTED)

    def test_unknown_short_code_raises(self):
        with self.assertRaises(KeyError):
            pipeline.gate_fn("q99_bogus")

    def test_recon_gate_resolves(self):
        self.assertIsInstance(pipeline.recon_gate(), str)
        self.assertIn("freshness", pipeline.recon_gate())


if __name__ == "__main__":
    unittest.main()
