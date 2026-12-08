"""Output-economy ceiling test — self-check that touched tools stay under budget.

A rough token proxy (len(json) / 4) is good enough to catch a regression:
re-introduce a dead prose dump, stop compacting an envelope, or forget
`max_body_bytes` on `_slice_request_detail` and one of these ceilings
trips. Numbers were captured on the fixtures below after the WS1
refactor and are the published budget — tighten them when a real
reduction lands, loosen only with a justification.

Ceilings are generous (≈1.5x observed) so flaky counters do not trip them.
"""

import json
import unittest

from praetor.tools._envelope import compact
from praetor.tools.read._helpers import _slice_request_detail


def _tokens(obj) -> int:
    return len(json.dumps(obj, default=str)) // 4


# Economy ceilings, in rough-tokens. Lower-is-better; see module docstring.
CEILINGS = {
    "request_detail_triage_slice": 50,
    "request_detail_capped_body": 1200,
    "finding_summary_entry": 40,
    "finding_empty_envelope": 30,
}


class EconomyCeilingTest(unittest.TestCase):

    def test_request_detail_triage_slice_under_ceiling(self):
        sample = {
            "method": "GET",
            "url": "https://example.com/users?id=42",
            "status_code": 200,
            "mime_type": "text/html",
            "response_headers": [
                {"name": "Content-Type", "value": "text/html"},
                {"name": "Location", "value": ""},
            ],
            "request_headers": [{"name": "Host", "value": "example.com"}],
            "response_body": "<html><body>ok</body></html>",
            "request_body": "",
        }
        out = _slice_request_detail(
            sample,
            ["status_code", "content_type", "has_form", "has_redirect"],
            body_first=0,
            body_last=0,
            max_body_bytes=4096,
        )
        self.assertLessEqual(
            _tokens(out), CEILINGS["request_detail_triage_slice"],
            msg=f"triage slice over ceiling: {out}",
        )

    def test_request_detail_capped_body_under_ceiling(self):
        big = "x" * 20_000
        sample = {
            "method": "GET",
            "url": "https://example.com/x",
            "status_code": 200,
            "response_headers": [],
            "request_headers": [],
            "response_body": big,
            "request_body": "",
        }
        out = _slice_request_detail(
            sample, ["status_code", "response_body"],
            body_first=0, body_last=0, max_body_bytes=4096,
        )
        self.assertTrue(out.get("truncated"))
        self.assertLessEqual(
            _tokens(out), CEILINGS["request_detail_capped_body"],
            msg=f"capped-body response over ceiling: len={len(out['response_body'])}",
        )

    def test_finding_summary_entry_under_ceiling(self):
        # One summary_only entry — the new projection must strip every
        # optional field that bloats the default board dump.
        entry = compact({
            "id": "f42",
            "severity": "HIGH",
            "endpoint": "https://example.com/api/v1/users/42",
            "title": "IDOR on /users/{id}",
            "status": "confirmed",
            "description": None,
            "evidence": {},
            "cvss4_vector": "",
            "reproductions": [],
        })
        self.assertLessEqual(
            _tokens(entry), CEILINGS["finding_summary_entry"],
            msg=f"summary entry over ceiling: {entry}",
        )

    def test_empty_findings_envelope_under_ceiling(self):
        env = compact({
            "total": 0,
            "returned": 0,
            "offset": 0,
            "next_offset": None,
            "findings": [],
            "human_summary": "No findings match.",
        })
        self.assertLessEqual(
            _tokens(env), CEILINGS["finding_empty_envelope"],
            msg=f"empty envelope over ceiling: {env}",
        )


if __name__ == "__main__":
    unittest.main()
