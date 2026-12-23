"""export_report_html's tamper-evidence manifest + verify_report_bundle.

Scoped implementation of the "signed/hashed regression-test+report bundles
for tamper-evidence" item: a SHA-256 manifest over the exported report and
its source findings.json, checked later by verify_report_bundle. This is
tamper-EVIDENCE (detects a post-export change), not cryptographic signing —
the manifest is a plain file on the same host, documented as such in both
tools' docstrings.
"""

import asyncio
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from praetor.tools import report as report_mod


class _Stub:
    def __init__(self):
        self.tools = {}

    def tool(self):
        def _wrap(fn):
            self.tools[fn.__name__] = fn
            return fn
        return _wrap


class ReportTamperManifestTest(unittest.TestCase):
    def setUp(self):
        self._cwd = os.getcwd()
        self._tmp = tempfile.mkdtemp()
        os.chdir(self._tmp)
        self.addCleanup(os.chdir, self._cwd)
        self.addCleanup(shutil.rmtree, self._tmp, ignore_errors=True)

        self.domain = "dust.tt"
        findings_dir = os.path.join(self._tmp, ".burp-intel", self.domain)
        os.makedirs(findings_dir, exist_ok=True)
        with open(os.path.join(findings_dir, "findings.json"), "w") as f:
            json.dump({"findings": [{
                "id": "F1", "vuln_type": "xss", "title": "Reflected XSS",
                "severity": "HIGH", "endpoint": f"https://{self.domain}/api/x",
                "parameter": "q", "status": "confirmed", "created": "2026-12-01",
                "description": "d", "evidence": {},
            }]}, f)

        stub = _Stub()
        report_mod.register(stub)
        self.export_report_html = stub.tools["export_report_html"]
        self.verify_report_bundle = stub.tools["verify_report_bundle"]

    def _export(self):
        async def _fake_get(path):
            return {"findings": []}
        with mock.patch.object(report_mod, "client") as fake_client:
            fake_client.get = _fake_get
            return asyncio.run(self.export_report_html(self.domain))

    def _verify(self):
        return asyncio.run(self.verify_report_bundle(self.domain))

    def test_export_writes_manifest_with_both_hashes(self):
        out = self._export()
        self.assertIn(".manifest.json", out)
        manifest_path = os.path.join(
            self._tmp, ".burp-intel", self.domain, "reports",
            f"{self.domain}-report.html.manifest.json",
        )
        self.assertTrue(os.path.exists(manifest_path))
        with open(manifest_path) as f:
            manifest = json.load(f)
        self.assertEqual(manifest["domain"], self.domain)
        self.assertTrue(manifest["report_sha256"])
        self.assertTrue(manifest["source_findings_sha256"])

    def test_verify_reports_intact_right_after_export(self):
        self._export()
        out = self._verify()
        self.assertIn("VERDICT: bundle intact", out)
        self.assertIn("[OK] report file hash matches", out)
        self.assertIn("[OK] source findings.json hash matches", out)

    def test_verify_detects_tampered_report_html(self):
        self._export()
        report_path = os.path.join(
            self._tmp, ".burp-intel", self.domain, "reports",
            f"{self.domain}-report.html",
        )
        with open(report_path, "a") as f:
            f.write("<script>alert('tampered')</script>")
        out = self._verify()
        self.assertIn("[TAMPERED] report file hash differs", out)
        self.assertIn("VERDICT: TAMPERED", out)

    def test_verify_detects_tampered_findings_json(self):
        self._export()
        findings_path = os.path.join(self._tmp, ".burp-intel", self.domain, "findings.json")
        with open(findings_path) as f:
            data = json.load(f)
        data["findings"][0]["severity"] = "LOW"  # a post-export downgrade
        with open(findings_path, "w") as f:
            json.dump(data, f)
        out = self._verify()
        self.assertIn("[TAMPERED] source findings.json hash differs", out)
        self.assertIn("VERDICT: TAMPERED", out)

    def test_verify_with_no_manifest_says_so(self):
        out = self._verify()
        self.assertIn("No manifest at", out)


if __name__ == "__main__":
    unittest.main()
