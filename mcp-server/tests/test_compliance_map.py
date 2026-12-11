"""refs_for_class + canonical-alias collapse + build_compliance_matrix."""

from __future__ import annotations

import unittest

from praetor.tools._compliance import classes_covered, refs_for_class
from praetor.tools.report._report_sections import build_compliance_matrix


class TestRefsForClass(unittest.TestCase):

    def test_sqli_has_owasp_wstg_cwe(self) -> None:
        refs = refs_for_class("sqli")
        self.assertIn("A03:2025", refs["owasp_top10"])
        self.assertIn("WSTG-INPV-05", refs["wstg"])
        self.assertIn("CWE-89", refs["cwe"])

    def test_alias_canonicalises(self) -> None:
        """blind_sqli should share the sqli_blind entry via _vuln_class.canonical."""
        a = refs_for_class("blind_sqli")
        b = refs_for_class("sqli_blind")
        self.assertTrue(a)
        self.assertEqual(a, b)

    def test_unknown_class_returns_empty(self) -> None:
        self.assertEqual(refs_for_class("not_a_real_class_xyz"), {})

    def test_expanded_set_present(self) -> None:
        """The 15 classes added in the expansion commit must all resolve."""
        for c in ("xxe", "ssti", "deserialization", "prototype_pollution", "oauth",
                  "jwt", "saml", "websocket", "cache_poisoning", "host_header",
                  "access_control", "graphql", "ai_prompt_injection",
                  "business_logic", "csrf"):
            with self.subTest(cls=c):
                self.assertTrue(refs_for_class(c), f"{c} has no refs")

    def test_access_control_carries_nist_pci(self) -> None:
        refs = refs_for_class("access_control")
        self.assertIn("AC-3", refs["nist_800_53"])
        self.assertTrue(any(r.startswith("7.") for r in refs["pci_dss"]))

    def test_classes_covered_is_non_empty_set(self) -> None:
        cs = classes_covered()
        self.assertIsInstance(cs, set)
        self.assertGreater(len(cs), 40)


class TestComplianceMatrix(unittest.TestCase):

    def _finding(self, fid: str, vuln: str, sev: str) -> dict:
        return {
            "finding_id": fid,
            "vuln_type": vuln,
            "severity": sev,
            "evidence": {"refs": refs_for_class(vuln)},
        }

    def test_groups_findings_under_standard_items(self) -> None:
        f = [self._finding("f1", "sqli", "critical"),
             self._finding("f2", "xss_reflected", "high")]
        md = build_compliance_matrix(f)
        # Hits the per-standard rollup tables. finding_id is upper-cased.
        self.assertIn("WSTG", md)
        self.assertIn("CWE", md)
        self.assertIn("F001", md)
        self.assertIn("F002", md)
        self.assertIn("CWE-89", md)

    def test_empty_list_renders_placeholder(self) -> None:
        md = build_compliance_matrix([])
        self.assertIsInstance(md, str)

    def test_falls_back_to_vuln_type_when_no_refs(self) -> None:
        # a finding with no refs still shows up — framework_map fallback or
        # the _no refs_ bucket, never a silent drop.
        md = build_compliance_matrix([{"finding_id": "f9", "vuln_type": "sqli",
                                       "severity": "high", "evidence": {}}])
        # The matrix must still surface the finding under SQLi standards even
        # when evidence.refs is absent — fallback via framework_map on vuln_type.
        self.assertIn("CWE-89", md)
        self.assertIn("HIGH", md)


if __name__ == "__main__":
    unittest.main()
