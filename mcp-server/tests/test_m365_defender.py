"""M365 Defender XDR license + feature inventory tests."""

import unittest

from praetor import server
from praetor.tools.redteam._m365_defender import (
    ASR_RULES_CATALOG,
    asr_rule_coverage,
    classify_license_sku,
    defender_feature_matrix,
)


def _tool(name):
    return server.mcp._tool_manager._tools[name].fn


class TestRegistration(unittest.TestCase):
    def test_tool_registered(self):
        self.assertIn("inventory_m365_defender", server.mcp._tool_manager._tools)


class TestClassifyLicense(unittest.TestCase):
    def test_e3_has_identity_gap(self):
        out = classify_license_sku("M365 E3")
        self.assertEqual(out["tier"], "E3")
        self.assertTrue(any("Defender for Identity" in g for g in out["gaps"]))

    def test_e5_covers_identity(self):
        out = classify_license_sku("M365 E5")
        self.assertEqual(out["tier"], "E5")
        self.assertTrue(any("Defender for Identity" in f for f in out["features"]))

    def test_unknown_sku(self):
        out = classify_license_sku("Totally Fake SKU")
        self.assertEqual(out["tier"], "unknown")

    def test_alias_e5(self):
        self.assertEqual(classify_license_sku("E5")["tier"], "E5")


class TestAsrCoverage(unittest.TestCase):
    def test_no_rules_full_missing(self):
        out = asr_rule_coverage([])
        self.assertEqual(out["coverage_pct"], 0)
        self.assertEqual(len(out["missing"]), len(ASR_RULES_CATALOG))

    def test_match_by_guid(self):
        guid = ASR_RULES_CATALOG[0][0]
        out = asr_rule_coverage([guid])
        self.assertEqual(len(out["enforced"]), 1)

    def test_match_by_name_fragment(self):
        out = asr_rule_coverage(["credential stealing"])
        self.assertTrue(any("LSASS" in e["name"] for e in out["enforced"]))

    def test_full_coverage(self):
        out = asr_rule_coverage([g for g, _ in ASR_RULES_CATALOG])
        self.assertEqual(out["coverage_pct"], 100)
        self.assertEqual(out["missing"], [])


class TestFeatureMatrix(unittest.TestCase):
    def test_e3_zero_asr_zero_ca_low_score(self):
        out = defender_feature_matrix("M365 E3", [], [])
        self.assertLess(out["detection_strength"], 50)
        self.assertTrue(out["blind_spots"])

    def test_e5_full_asr_many_ca_high_score(self):
        rules = [g for g, _ in ASR_RULES_CATALOG]
        policies = ["block legacy auth", "require MFA all users", "device compliance"]
        out = defender_feature_matrix("M365 E5", rules, policies)
        self.assertGreaterEqual(out["detection_strength"], 90)

    def test_no_license_marks_unknown(self):
        out = defender_feature_matrix("", [], [])
        self.assertEqual(out["license"]["tier"], "unknown")
        self.assertEqual(out["detection_strength"], 0)


class TestMcpTool(unittest.IsolatedAsyncioTestCase):
    async def test_tool_runs(self):
        out = await _tool("inventory_m365_defender")(
            license_sku="M365 E3",
            asr_rules=[],
            ca_policies=[],
        )
        self.assertIn("detection_strength", out)
        self.assertEqual(out["license"]["tier"], "E3")


if __name__ == "__main__":
    unittest.main()
