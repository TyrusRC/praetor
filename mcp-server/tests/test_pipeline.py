"""Tests for the engagement pipeline enum, phase validation, next_stage
wraparound, tech-gap mapping, and checkpoint backward compatibility."""

from __future__ import annotations

import os
import tempfile
import unittest
import warnings
from pathlib import Path

from praetor.tools.intel._pipeline import (
    PIPELINE_STAGES,
    next_stage,
    tech_coverage_gaps,
    validate_phase,
)


class TestPipelineEnum(unittest.TestCase):
    def test_valid_phases_pass(self):
        for stage in PIPELINE_STAGES:
            self.assertEqual(validate_phase(stage), stage)
            self.assertEqual(validate_phase(stage.upper()), stage)
        # Empty passes through (checkpoint uses "" for "no change").
        self.assertEqual(validate_phase(""), "")

    def test_invalid_phase_raises(self):
        with self.assertRaises(ValueError):
            validate_phase("unknown-phase")
        with self.assertRaises(ValueError):
            validate_phase("chain")  # legacy value is not in the new enum

    def test_next_stage_walks_and_clamps_at_end(self):
        self.assertEqual(next_stage("recon"), "scan")
        self.assertEqual(next_stage("scan"), "fuzz")
        self.assertEqual(next_stage("report"), "done")
        self.assertEqual(next_stage("done"), "done")  # clamp at end
        self.assertEqual(next_stage("unknown"), PIPELINE_STAGES[0])
        self.assertEqual(next_stage(""), PIPELINE_STAGES[0])

    def test_tech_coverage_gaps_maps_detected_tech(self):
        fp = {"tech": ["React", "WordPress", "ExoticFramework"]}
        gaps = tech_coverage_gaps(fp)
        techs = {g["tech"] for g in gaps}
        self.assertIn("react", techs)
        self.assertIn("wordpress", techs)
        # No entry for an unmapped tech.
        self.assertNotIn("exoticframework", techs)
        # Already-probed tool is suppressed.
        gaps2 = tech_coverage_gaps(fp, probed_tools={"run_wpscan"})
        techs2 = {g["tech"] for g in gaps2}
        self.assertNotIn("wordpress", techs2)
        self.assertIn("react", techs2)


class TestCheckpointBackwardCompat(unittest.TestCase):
    """merge_checkpoint must accept a legacy free-form phase string with a warn,
    not a raise — older checkpoints used phases like 'chain' that are not in
    the new PIPELINE_STAGES enum."""

    def setUp(self):
        self._cwd = os.getcwd()
        self._tmp = tempfile.TemporaryDirectory()
        os.chdir(self._tmp.name)

    def tearDown(self):
        os.chdir(self._cwd)
        self._tmp.cleanup()

    def test_invalid_phase_warns_and_persists(self):
        from praetor.tools.intel._checkpoint_logic import merge_checkpoint

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            data = merge_checkpoint("example.test", phase="chain",
                                    next_action="pivot")
            self.assertTrue(any("invalid phase" in str(w.message).lower()
                                for w in caught))
        self.assertEqual(data.get("phase"), "chain")
        self.assertEqual(data.get("next_action"), "pivot")

    def test_valid_phase_normalises_without_warn(self):
        from praetor.tools.intel._checkpoint_logic import merge_checkpoint

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            data = merge_checkpoint("example.test", phase="RECON")
            self.assertFalse(any("invalid phase" in str(w.message).lower()
                                 for w in caught))
        self.assertEqual(data.get("phase"), "recon")


if __name__ == "__main__":
    unittest.main()
