"""probe_repair — LLM repair of 400 validation-error probes.

Covers the gates that must hold without a live LLM: non-400 skip, no-LLM
skip, signature-cache hit/stability, and a mocked successful repair.
"""

import asyncio
import json
import os
import shutil
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from praetor.tools import _llm
from praetor.tools._decision import DecisionConfig
from praetor.tools.scan import _probe_repair as PR


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


class ProbeRepairTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp()
        self._cwd = os.getcwd()
        os.chdir(self._tmp)
        self._saved_complete = _llm.complete

    def tearDown(self):
        os.chdir(self._cwd)
        shutil.rmtree(self._tmp, ignore_errors=True)
        _llm.complete = self._saved_complete

    def test_non_400_status_skips_without_llm_call(self):
        with patch.object(PR, "resolve_decision") as mock_cfg:
            result = _run(PR.repair_probe_payload(
                {"method": "POST", "url": "https://example.com/api/1"},
                200,
                json.dumps({"error": "missing_field"}),
            ))
        self.assertIsNone(result)
        mock_cfg.assert_not_called()

    def test_no_llm_backend_skips(self):
        with patch.object(PR, "resolve_decision", return_value=DecisionConfig("off", "", "", "", "no backend")):
            result = _run(PR.repair_probe_payload(
                {"method": "POST", "url": "https://example.com/api/1"},
                400,
                json.dumps({"error": "missing required field 'name'"}),
            ))
        self.assertIsNone(result)

    def test_signature_stability_same_shape_same_key(self):
        key1 = PR.signature_key("POST", "https://example.com/api/42", json.dumps({"error": "missing_field"}))
        key2 = PR.signature_key("POST", "https://example.com/api/99", json.dumps({"error": "missing_field"}))
        key3 = PR.signature_key("POST", "https://example.com/api/42", json.dumps({"message": "bad format"}))
        self.assertEqual(key1, key2)  # same method/template/error-shape -> same key
        self.assertNotEqual(key1, key3)  # different error field -> different key

    def test_successful_repair_mocked_llm(self):
        repaired_body = json.dumps({
            "method": "POST",
            "url": "https://example.com/api/1",
            "headers": {"Content-Type": "application/json"},
            "body": '{"name": "x", "id": "1 OR 1=1"}',
        })
        _llm.complete = AsyncMock(return_value=repaired_body)
        with patch.object(PR, "resolve_decision", return_value=DecisionConfig("llm", "m", "", "")):
            result = _run(PR.repair_probe_payload(
                {"method": "POST", "url": "https://example.com/api/1", "body": '{"id": "1 OR 1=1"}'},
                400,
                json.dumps({"error": "missing required field 'name'"}),
                domain="example.com",
            ))
        self.assertIsNotNone(result)
        self.assertEqual(result["url"], "https://example.com/api/1")
        self.assertIn("1 OR 1=1", result["body"])

    def test_cache_hit_skips_second_llm_call(self):
        repaired_body = json.dumps({
            "method": "POST", "url": "https://example.com/api/1",
            "headers": {}, "body": '{"name": "x"}',
        })
        mock_complete = AsyncMock(return_value=repaired_body)
        _llm.complete = mock_complete
        req = {"method": "POST", "url": "https://example.com/api/1"}
        body = json.dumps({"error": "missing required field 'name'"})
        with patch.object(PR, "resolve_decision", return_value=DecisionConfig("llm", "m", "", "")):
            first = _run(PR.repair_probe_payload(req, 400, body, domain="cache-test.com"))
            second = _run(PR.repair_probe_payload(req, 400, body, domain="cache-test.com"))
        self.assertIsNotNone(first)
        self.assertEqual(first, second)
        self.assertEqual(mock_complete.call_count, 1)  # second call hit the cache


if __name__ == "__main__":
    unittest.main()
