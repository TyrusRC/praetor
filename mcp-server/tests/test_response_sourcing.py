"""Tests for response-to-param sourcing (Escape-Cascade style)."""

from __future__ import annotations

import asyncio
import os
import tempfile
import unittest
from pathlib import Path

from praetor.tools.intel._response_sourcing import (
    build_sourcing_graph,
    extract_response_fields,
    scan_request_for_value,
)


class ExtractResponseFieldsTest(unittest.TestCase):
    def test_extracts_id_and_uuid_from_json_body(self):
        body = '{"user_id": "42", "uuid": "11111111-2222-3333-4444-555555555555"}'
        fields = extract_response_fields(body, {})
        self.assertEqual(fields["id"], ["42"])
        self.assertEqual(
            fields["uuid"], ["11111111-2222-3333-4444-555555555555"]
        )

    def test_extracts_email_from_json_body(self):
        body = '{"contact_email": "user@example.com", "note": "hello"}'
        fields = extract_response_fields(body, {})
        self.assertEqual(fields["email"], ["user@example.com"])

    def test_extracts_bearer_token_from_authorization_header(self):
        headers = {"Authorization": "Bearer abc123secret"}
        fields = extract_response_fields("{}", headers)
        self.assertEqual(fields["bearer_token"], ["abc123secret"])

    def test_no_false_positives_on_unrelated_body(self):
        body = '{"status": "ok", "message": "all good"}'
        fields = extract_response_fields(body, {"Content-Type": "application/json"})
        self.assertEqual(fields, {})


class ScanRequestForValueTest(unittest.TestCase):
    def test_finds_value_in_path(self):
        request = {"url": "https://api.example.com/users/42/profile", "headers": {}, "body": ""}
        hits = scan_request_for_value(request, "42")
        self.assertTrue(any(hit["location"] == "path" for hit in hits))

    def test_finds_value_in_query(self):
        request = {"url": "https://api.example.com/search?account_id=42", "headers": {}, "body": ""}
        hits = scan_request_for_value(request, "42")
        self.assertTrue(any(hit["location"] == "query" and hit["key"] == "account_id" for hit in hits))

    def test_finds_value_in_header_and_body(self):
        request = {
            "url": "https://api.example.com/orders",
            "headers": {"X-User-Id": "42"},
            "body": '{"order_id": "42"}',
        }
        hits = scan_request_for_value(request, "42")
        locations = {hit["location"] for hit in hits}
        self.assertIn("header", locations)
        self.assertIn("body", locations)

    def test_empty_value_returns_no_hits(self):
        request = {"url": "https://api.example.com/orders/42", "headers": {}, "body": ""}
        self.assertEqual(scan_request_for_value(request, ""), [])


class BuildSourcingGraphTest(unittest.TestCase):
    def test_empty_workspace_returns_no_pairs(self):
        cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                pairs = asyncio.run(build_sourcing_graph("no-such-target.example.com"))
                self.assertEqual(pairs, [])
            finally:
                os.chdir(cwd)


if __name__ == "__main__":
    unittest.main()
