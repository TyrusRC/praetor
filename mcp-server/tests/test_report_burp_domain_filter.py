"""generate_report must not let Burp's in-memory findings from a DIFFERENT
domain/engagement leak into a client report for THIS domain — same bug class
as notes/save/_systemic.py's duplicate gate, fixed the same way here.
"""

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


class ReportBurpDomainFilterTest(unittest.TestCase):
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
                "id": "ONDISK-1",
                "vuln_type": "xss",
                "title": "On-disk confirmed finding",
                "severity": "HIGH",
                "endpoint": f"https://{self.domain}/api/ondisk",
                "parameter": "q",
                "status": "confirmed",
                "created": "2026-12-01",
                "description": "d",
                "evidence": {},
            }]}, f)

        stub = _Stub()
        report_mod.register(stub)
        self.generate_report = stub.tools["generate_report"]

    def _run(self, burp_findings):
        async def _fake_get(path):
            return {"findings": burp_findings}
        with mock.patch.object(report_mod, "client") as fake_client:
            fake_client.get = _fake_get
            import asyncio
            return asyncio.run(self.generate_report(self.domain, format="findings"))

    def test_other_domain_burp_finding_is_excluded(self):
        out = self._run([{
            "id": "BURP-OTHER", "vuln_type": "ssrf",
            "title": "Other engagement's confirmed finding",
            "severity": "CRITICAL",
            "endpoint": "https://other-engagement.example/api/leak",
            "parameter": "url", "status": "confirmed",
        }])
        self.assertIn("On-disk confirmed finding", out)
        self.assertNotIn("Other engagement's confirmed finding", out)

    def test_same_domain_burp_finding_is_included(self):
        out = self._run([{
            "id": "BURP-SAME", "vuln_type": "ssrf",
            "title": "Same-domain Burp finding",
            "severity": "CRITICAL",
            "endpoint": f"https://{self.domain}/api/other",
            "parameter": "url", "status": "confirmed",
        }])
        self.assertIn("On-disk confirmed finding", out)
        self.assertIn("Same-domain Burp finding", out)


if __name__ == "__main__":
    unittest.main()
