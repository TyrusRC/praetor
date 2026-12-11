"""Tests for `replay_reproduction` (`advisor/_reproduction.py`).

The goldfish-reviewer agent must replay a candidate finding's stored
reproduction step against the live target before issuing any verdict
(Rule 10a/13b). These tests mock the Burp HTTP bridge (`praetor.client`)
and cover:

1. Matched replay — fresh status/hash/marker all match the stored
   fingerprint, so `reproduced` is True with no drift.
2. Status drift — the fresh status code differs from the stored one.
3. Body-hash drift — the fresh response body hashes differently.
4. Missing step — no reproduction step at all (purged / never recorded).
5. Marker-missing drift — the stored `body_contains` marker is absent
   from the fresh body.
"""

import asyncio
import hashlib
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1] / "src"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from praetor.tools.advisor import _reproduction as repro  # noqa: E402


def _sha(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


class ReplayReproductionTests(unittest.TestCase):
    def test_matched_replay_is_reproduced(self):
        body = '{"order_id":42,"owner":"victim"}'
        step = {
            "proxy_history_index": 1234,
            "status": 200,
            "response_hash": _sha(body),
            "body_contains": "owner",
        }
        with patch.object(
            repro.client, "post",
            new=AsyncMock(return_value={"status_code": 200, "body": body}),
        ) as p:
            result = asyncio.run(repro.replay_reproduction(step, "example.test"))
            p.assert_awaited_once_with("/api/http/resend", json={"index": 1234})

        self.assertTrue(result["reproduced"])
        self.assertEqual(result["drift"], [])
        self.assertEqual(result["tool_used"], repro.TOOL_RESEND)
        self.assertEqual(result["status_code"], 200)

    def test_status_drift_downgrades(self):
        body = '{"order_id":42,"owner":"victim"}'
        step = {
            "proxy_history_index": 1234,
            "status": 200,
            "response_hash": _sha(body),
        }
        with patch.object(
            repro.client, "post",
            new=AsyncMock(return_value={"status_code": 403, "body": body}),
        ):
            result = asyncio.run(repro.replay_reproduction(step, "example.test"))

        self.assertFalse(result["reproduced"])
        self.assertIn(repro.DRIFT_STATUS_CHANGED, result["drift"])

    def test_body_hash_drift_downgrades(self):
        step = {
            "proxy_history_index": 1234,
            "status": 200,
            "response_hash": _sha("stored-body"),
        }
        with patch.object(
            repro.client, "post",
            new=AsyncMock(return_value={"status_code": 200, "body": "a-new-body"}),
        ):
            result = asyncio.run(repro.replay_reproduction(step, "example.test"))

        self.assertFalse(result["reproduced"])
        self.assertIn(repro.DRIFT_BODY_HASH_CHANGED, result["drift"])

    def test_missing_step_reports_index_purged(self):
        with patch.object(repro.client, "post", new=AsyncMock()) as p:
            result = asyncio.run(repro.replay_reproduction(None, "example.test"))
            p.assert_not_awaited()

        self.assertFalse(result["reproduced"])
        self.assertEqual(result["drift"], [repro.DRIFT_INDEX_PURGED])
        self.assertEqual(result["tool_used"], "none")

    def test_marker_missing_downgrades(self):
        body = '{"order_id":42,"owner":"someone-else"}'
        step = {
            "proxy_history_index": 1234,
            "status": 200,
            "response_hash": _sha(body),
            "body_contains": "victim",
        }
        with patch.object(
            repro.client, "post",
            new=AsyncMock(return_value={"status_code": 200, "body": body}),
        ):
            result = asyncio.run(repro.replay_reproduction(step, "example.test"))

        self.assertFalse(result["reproduced"])
        self.assertIn(repro.DRIFT_MARKER_MISSING, result["drift"])

    def test_request_dict_replays_via_curl(self):
        body = "ok"
        step = {
            "request": {"url": "https://api.example.test/v1/x", "method": "GET"},
            "status": 200,
            "response_hash": _sha(body),
        }
        with patch.object(
            repro.client, "post",
            new=AsyncMock(return_value={"status_code": 200, "body": body}),
        ) as p:
            result = asyncio.run(repro.replay_reproduction(step, "example.test"))
            args, kwargs = p.call_args
            self.assertEqual(args[0], "/api/http/curl")
            self.assertEqual(kwargs["json"]["url"], "https://api.example.test/v1/x")

        self.assertTrue(result["reproduced"])
        self.assertEqual(result["tool_used"], repro.TOOL_CURL)

    def test_purged_index_reports_drift(self):
        step = {"proxy_history_index": 9999, "status": 200}
        with patch.object(
            repro.client, "post",
            new=AsyncMock(return_value={"error": "index not found"}),
        ):
            result = asyncio.run(repro.replay_reproduction(step, "example.test"))

        self.assertFalse(result["reproduced"])
        self.assertIn(repro.DRIFT_INDEX_PURGED, result["drift"])


if __name__ == "__main__":
    unittest.main()
