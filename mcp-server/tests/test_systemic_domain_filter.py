"""_find_systemic_sibling must not let Burp's in-memory findings from a
DIFFERENT domain/engagement leak into this domain's duplicate check — Burp's
store is per-instance, not per-engagement, and the operator may have a prior
engagement's findings still loaded when starting a new one.
"""

import asyncio
import unittest
from unittest import mock

from praetor.tools.notes.save import _systemic


class SystemicDomainFilterTest(unittest.TestCase):
    def _run(self, domain, vuln_type, endpoint, parameter, burp_findings):
        async def _fake_get(path):
            return {"findings": burp_findings}

        with mock.patch("praetor.client.get", new=_fake_get), \
             mock.patch.object(_systemic, "_safe_findings_path",
                               side_effect=ValueError("no on-disk file")):
            return asyncio.run(_systemic._find_systemic_sibling(
                domain, vuln_type, endpoint, parameter, "title"
            ))

    def test_other_domain_finding_is_ignored(self):
        burp_findings = [{
            "id": "F1", "vuln_type": "xss", "status": "confirmed",
            "endpoint": "https://other-engagement.example/path", "parameter": "q",
        }]
        sibling = self._run(
            "dust.tt", "xss", "https://dust.tt/api/thing", "id", burp_findings,
        )
        self.assertIsNone(sibling)

    def test_same_domain_finding_is_flagged(self):
        burp_findings = [{
            "id": "F1", "vuln_type": "xss", "status": "confirmed",
            "endpoint": "https://dust.tt/api/other", "parameter": "q",
        }]
        sibling = self._run(
            "dust.tt", "xss", "https://dust.tt/api/thing", "id", burp_findings,
        )
        self.assertIsNotNone(sibling)
        self.assertEqual(sibling["id"], "F1")

    def test_mixed_domains_only_matching_one_counted(self):
        burp_findings = [
            {
                "id": "F1", "vuln_type": "xss", "status": "confirmed",
                "endpoint": "https://other-engagement.example/path", "parameter": "q",
            },
            {
                "id": "F2", "vuln_type": "xss", "status": "confirmed",
                "endpoint": "https://dust.tt/api/other", "parameter": "q",
            },
        ]
        sibling = self._run(
            "dust.tt", "xss", "https://dust.tt/api/thing", "id", burp_findings,
        )
        self.assertIsNotNone(sibling)
        self.assertEqual(sibling["id"], "F2")
        self.assertEqual(len(sibling["_endpoints"]), 1)


if __name__ == "__main__":
    unittest.main()
