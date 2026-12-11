"""Unit tests for build_coverage_attestation (compliance report coverage section)."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from praetor.tools.report._report_sections import build_coverage_attestation


class TestCoverageAttestation(unittest.TestCase):
    def _domain_dir(self, tmp: str) -> Path:
        dom = Path(tmp) / "burp-intel" / "test.example"
        dom.mkdir(parents=True)
        return dom

    def test_empty_workspace_reports_no_endpoints(self) -> None:
        """No endpoints.json at all -> explicit message, no crash."""
        with tempfile.TemporaryDirectory() as tmp:
            dom = self._domain_dir(tmp)
            with patch("praetor.tools.report._report_sections._intel_path", return_value=dom):
                out = build_coverage_attestation("test.example")
            self.assertIn("## Coverage Attestation", out)
            self.assertIn("No endpoints recorded", out)

    def test_fully_tested_endpoint_gets_tested_verdict(self) -> None:
        """Every default class tested against the one endpoint -> TESTED."""
        with tempfile.TemporaryDirectory() as tmp:
            dom = self._domain_dir(tmp)
            (dom / "endpoints.json").write_text(json.dumps(
                {"endpoints": [{"url": "https://test.example/api/users", "parameters": ["id"]}]}
            ))
            all_classes = [
                "sqli", "xss", "ssrf", "idor", "ssti",
                "command_injection", "path_traversal", "xxe",
                "open_redirect", "auth_bypass",
            ]
            (dom / "coverage.json").write_text(json.dumps(
                {"entries": [{"endpoint": "https://test.example/api/users",
                              "parameter": "id",
                              "categories_tested": all_classes}]}
            ))
            with patch("praetor.tools.report._report_sections._intel_path", return_value=dom):
                out = build_coverage_attestation("test.example")
            self.assertIn("| https://test.example/api/users |", out)
            self.assertIn("TESTED |", out)
            self.assertNotIn("PARTIAL", out)
            self.assertIn("1 endpoints discovered, 1 fully tested, 0 partial, 0 untested.", out)

    def test_partial_coverage_gets_partial_verdict(self) -> None:
        """Only some classes tested -> PARTIAL, with the gap named."""
        with tempfile.TemporaryDirectory() as tmp:
            dom = self._domain_dir(tmp)
            (dom / "endpoints.json").write_text(json.dumps(
                {"endpoints": [{"url": "https://test.example/api/login", "parameters": ["user"]}]}
            ))
            (dom / "coverage.json").write_text(json.dumps(
                {"entries": [{"endpoint": "https://test.example/api/login",
                              "parameter": "user",
                              "categories_tested": ["sqli", "xss"]}]}
            ))
            with patch("praetor.tools.report._report_sections._intel_path", return_value=dom):
                out = build_coverage_attestation("test.example")
            self.assertIn("PARTIAL |", out)
            self.assertIn("sqli, xss", out)
            self.assertIn("1 endpoints discovered, 0 fully tested, 1 partial, 0 untested.", out)

    def test_missing_coverage_file_marks_endpoint_untested(self) -> None:
        """endpoints.json exists but coverage.json is missing -> UNTESTED, no crash."""
        with tempfile.TemporaryDirectory() as tmp:
            dom = self._domain_dir(tmp)
            (dom / "endpoints.json").write_text(json.dumps(
                {"endpoints": [{"url": "https://test.example/api/orders"}]}
            ))
            with patch("praetor.tools.report._report_sections._intel_path", return_value=dom):
                out = build_coverage_attestation("test.example")
            self.assertIn("UNTESTED |", out)
            self.assertIn("1 endpoints discovered, 0 fully tested, 0 partial, 1 untested.", out)


if __name__ == "__main__":
    unittest.main()
