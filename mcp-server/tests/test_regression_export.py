"""export_regression_tests — finding.reproductions[] -> replayable YAML test."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

import yaml

from praetor.tools.notes._regression_test import export_regression_tests


class RegressionExportTest(unittest.TestCase):
    DOMAIN = "example.com"

    def setUp(self):
        self._cwd = os.getcwd()
        self.tmp = tempfile.mkdtemp(prefix="praetor-regression-")
        os.chdir(self.tmp)
        self.domain_dir = Path(self.tmp) / ".burp-intel" / self.DOMAIN
        self.domain_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        os.chdir(self._cwd)

    def _write_findings(self, findings: list[dict]) -> None:
        (self.domain_dir / "findings.json").write_text(
            json.dumps({"findings": findings})
        )

    def _confirmed_finding(self, **overrides) -> dict:
        base = {
            "id": "f001",
            "title": "Reflected XSS in search",
            "vuln_type": "xss_reflected",
            "severity": "MEDIUM",
            "status": "confirmed",
            "endpoint": "https://example.com/search",
            "parameter": "q",
            "evidence_text": "payload reflected unescaped in response body",
            "impact": "attacker-controlled script executes in victim session",
            "last_updated": "2026-12-01T00:00:00+00:00",
            "poc_request": (
                "curl -sk -i -X GET "
                "'https://example.com/search?q=%3Cscript%3Ealert(1)%3C/script%3E'"
            ),
            "reproductions": [
                {"proxy_history_index": 10, "elapsed_ms": 50, "status_code": 200},
                {"proxy_history_index": 11, "elapsed_ms": 48, "status_code": 200},
                {"proxy_history_index": 12, "elapsed_ms": 51, "status_code": 200},
            ],
        }
        base.update(overrides)
        return base

    # -- empty / no findings -----------------------------------------

    def test_no_findings_writes_nothing(self):
        self._write_findings([])
        result = export_regression_tests(self.DOMAIN)
        self.assertEqual(result["written"], 0)
        self.assertEqual(result["skipped"], 0)
        self.assertTrue(Path(result["out_dir"]).is_dir())

    # -- one confirmed finding -> one file ----------------------------

    def test_confirmed_finding_writes_one_file(self):
        self._write_findings([self._confirmed_finding()])
        result = export_regression_tests(self.DOMAIN)
        self.assertEqual(result["written"], 1)
        self.assertEqual(result["skipped"], 0)

        out_file = Path(result["out_dir"]) / "f001.yaml"
        self.assertTrue(out_file.exists())

        doc = yaml.safe_load(out_file.read_text())
        self.assertEqual(doc["vuln_class"], "xss_reflected")
        self.assertEqual(doc["severity"], "MEDIUM")
        self.assertEqual(len(doc["steps"]), 2)
        self.assertEqual(doc["steps"][0]["name"], "baseline")
        self.assertEqual(doc["steps"][1]["name"], "exploit")
        self.assertEqual(doc["steps"][1]["request"]["method"], "GET")
        self.assertIn("search", doc["steps"][1]["request"]["url"])
        self.assertEqual(doc["steps"][1]["expect"]["status"], 200)
        self.assertEqual(doc["finding_ref"]["id"], "f001")

    # -- non-confirmed findings are skipped ----------------------------

    def test_non_confirmed_finding_skipped(self):
        self._write_findings([
            self._confirmed_finding(id="f001", status="suspected"),
            self._confirmed_finding(id="f002", status="likely_false_positive"),
        ])
        result = export_regression_tests(self.DOMAIN)
        self.assertEqual(result["written"], 0)
        self.assertEqual(result["skipped"], 2)

    # -- stable output across repeated runs -----------------------------

    def test_output_stable_across_runs(self):
        self._write_findings([self._confirmed_finding()])
        result1 = export_regression_tests(self.DOMAIN)
        out_file = Path(result1["out_dir"]) / "f001.yaml"
        first_bytes = out_file.read_bytes()

        result2 = export_regression_tests(self.DOMAIN)
        second_bytes = out_file.read_bytes()

        self.assertEqual(result2["written"], 1)
        self.assertEqual(first_bytes, second_bytes)

    # -- finding with no poc_request is skipped with a reason -----------

    def test_finding_without_poc_request_skipped(self):
        finding = self._confirmed_finding()
        finding["poc_request"] = ""
        self._write_findings([finding])
        result = export_regression_tests(self.DOMAIN)
        self.assertEqual(result["written"], 0)
        self.assertEqual(result["skipped"], 1)
        # No file written for the skipped finding.
        out_dir = Path(result["out_dir"])
        self.assertEqual(list(out_dir.glob("*.yaml")), [])


if __name__ == "__main__":
    unittest.main()
