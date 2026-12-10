"""Tests for the goldfish fresh-eyes reviewer (`_goldfish.py`).

The gate is a pure function. These tests cover:

1. Happy path — a finding that matches the evidence bytes and the class
   bar returns CONFIRMED.
2. Endpoint mismatch — the finding host differs from the evidence host,
   so the gate returns REJECT.
3. Missing proxy_history_index — evidence cites no index, so the gate
   returns REJECT.
4. Unstated-assumption flag — the finding claims "unauthenticated" but
   the request carries an Authorization header; verdict stays
   CONFIRMED but the assumption is listed.
5. Class-bar not met — a required marker is absent from the response
   body, so the gate returns NEEDS_MORE.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "src"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from praetor.tools.testing._goldfish import (  # noqa: E402
    default_class_bar,
    goldfish_review_payload,
)


def _finding(**overrides):
    base = {
        "id": "f001",
        "endpoint": "https://api.example.test/v1/orders/42",
        "vuln_type": "idor",
        "severity": "HIGH",
        "impact": "Any user reads another user's order history.",
        "parameter": "order_id",
        "evidence": {"proxy_history_index": 1234},
        "reproductions": [{"proxy_history_index": 1234}],
    }
    base.update(overrides)
    return base


def _bytes(**overrides):
    base = {
        "url": "https://api.example.test/v1/orders/42",
        "host": "api.example.test",
        "path": "/v1/orders/42",
        "status_code": 200,
        "request_headers": [
            {"name": "Host", "value": "api.example.test"},
            {"name": "Cookie", "value": "sid=victim-session"},
        ],
        "response_headers": [{"name": "Content-Type", "value": "application/json"}],
        "request_body": "",
        "response_body": '{"order_id":42,"owner":"victim","total":99}',
    }
    base.update(overrides)
    return base


class GoldfishReviewTests(unittest.TestCase):
    def test_happy_path_confirmed(self):
        bar = default_class_bar("idor")
        result = goldfish_review_payload(_finding(), _bytes(), bar)
        self.assertEqual(result["verdict"], "CONFIRMED")
        self.assertEqual(result["missing_evidence"], [])
        self.assertEqual(result["unstated_assumptions"], [])

    def test_endpoint_host_mismatch_rejects(self):
        bar = default_class_bar("idor")
        bytes_elsewhere = _bytes(
            url="https://cdn.example.test/v1/orders/42",
            host="cdn.example.test",
        )
        result = goldfish_review_payload(_finding(), bytes_elsewhere, bar)
        self.assertEqual(result["verdict"], "REJECT")
        self.assertTrue(
            any("endpoint host" in msg for msg in result["unstated_assumptions"])
        )

    def test_missing_proxy_history_index_rejects(self):
        bar = default_class_bar("idor")
        no_index = _finding(evidence={})
        result = goldfish_review_payload(no_index, _bytes(), bar)
        self.assertEqual(result["verdict"], "REJECT")
        self.assertIn("evidence.proxy_history_index", result["missing_evidence"])

    def test_unauth_claim_with_auth_header_flags_assumption(self):
        finding = _finding(
            vuln_type="sqli",
            impact="Unauthenticated SQL injection exposes the users table.",
        )
        bar = {
            "required_markers": [],
            "must_have_sink": False,
            "unauth_requires_no_auth_header": True,
        }
        result = goldfish_review_payload(finding, _bytes(), bar)
        self.assertEqual(result["verdict"], "CONFIRMED")
        self.assertTrue(
            any(
                "unauthenticated" in msg.lower()
                for msg in result["unstated_assumptions"]
            ),
            result["unstated_assumptions"],
        )

    def test_required_marker_missing_needs_more(self):
        bar = {
            "required_markers": ["SQL syntax error"],
            "must_have_sink": False,
        }
        result = goldfish_review_payload(_finding(), _bytes(), bar)
        self.assertEqual(result["verdict"], "NEEDS_MORE")
        self.assertTrue(
            any(
                "SQL syntax error" in msg
                for msg in result["missing_evidence"]
            ),
            result["missing_evidence"],
        )

    def test_blind_class_needs_three_reproductions(self):
        finding = _finding(
            vuln_type="sqli_time",
            severity="CRITICAL",
            reproductions=[{"proxy_history_index": 1234}],
        )
        bar = {"required_markers": [], "must_have_sink": False}
        result = goldfish_review_payload(finding, _bytes(), bar)
        self.assertEqual(result["verdict"], "NEEDS_MORE")
        self.assertTrue(
            any(
                "reproductions" in msg for msg in result["missing_evidence"]
            ),
            result["missing_evidence"],
        )


if __name__ == "__main__":
    unittest.main()
