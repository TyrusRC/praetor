"""Control-probe gate: Escape/Cascade differential check for logic flaws.

A logic-flaw class is reportable only when the attacker request produces a
result a benign control request does not. These tests cover the three
control-probe states (missing / no_differential / ok) plus the skip path for
a vuln_type outside the gated class list.
"""

import unittest

from praetor.tools.notes.save import _gates


class TestControlProbeGate(unittest.TestCase):
    def test_missing_control_probe_is_not_hard_rejected(self):
        evidence = {"proxy_history_index": 10}
        err = _gates.control_probe_gate("business_logic", evidence, set())
        self.assertIsNone(err)

    def test_missing_control_probe_emits_warn_notice(self):
        evidence = {"proxy_history_index": 10}
        notice = _gates.control_probe_notice("business_logic", evidence, set())
        self.assertIsNotNone(notice)
        self.assertIn("control_probe:missing", notice)

    def test_no_differential_hard_rejects(self):
        evidence = {
            "control_probe": {
                "proxy_history_index": 11,
                "status": 200,
                "body_hash": "deadbeef",
                "note": "positive-quantity control",
            },
            "reproductions": [
                {
                    "proxy_history_index": 10,
                    "status": 200,
                    "body_hash": "deadbeef",
                }
            ],
        }
        err = _gates.control_probe_gate("race_condition", evidence, set())
        self.assertIsNotNone(err)
        self.assertIn("control_probe:no_differential", err)

    def test_differential_control_probe_passes(self):
        evidence = {
            "control_probe": {
                "proxy_history_index": 11,
                "status": 200,
                "body_hash": "cafebabe",
                "note": "positive-quantity control",
            },
            "reproductions": [
                {
                    "proxy_history_index": 10,
                    "status": 500,
                    "body_hash": "deadbeef",
                }
            ],
        }
        err = _gates.control_probe_gate("mass_assignment", evidence, set())
        self.assertIsNone(err)
        notice = _gates.control_probe_notice("mass_assignment", evidence, set())
        self.assertIn("control_probe:ok", notice)

    def test_non_logic_class_skips_the_gate_entirely(self):
        evidence = {"proxy_history_index": 10}
        err = _gates.control_probe_gate("missing_headers", evidence, set())
        notice = _gates.control_probe_notice("missing_headers", evidence, set())
        self.assertIsNone(err)
        self.assertIsNone(notice)

    def test_override_silences_both_gate_and_notice(self):
        evidence = {
            "control_probe": {"status": 200, "body_hash": "x"},
            "reproductions": [{"status": 200, "body_hash": "x"}],
        }
        override_set = {"control_probe"}
        err = _gates.control_probe_gate("idor", evidence, override_set)
        notice = _gates.control_probe_notice("idor", evidence, override_set)
        self.assertIsNone(err)
        self.assertIsNone(notice)


if __name__ == "__main__":
    unittest.main()
