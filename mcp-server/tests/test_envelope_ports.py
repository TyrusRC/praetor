"""Envelope ports for WS1b backlog tools.

Each tool should accept `summary_only`, `fields`, `limit`, `offset` and, under
`summary_only=True`, return a dict with no body — only counts/metadata. These
tests exercise the behaviour, mocking out the Burp/network calls the tool
would otherwise make.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mcp.server.fastmcp import FastMCP


# ─── helpers ───────────────────────────────────────────────────────────────

class _ToolCapture:
    """Minimal MCP-stand-in that records the decorated tool fn."""
    def __init__(self):
        self.tools: dict = {}

    def tool(self, *a, **k):
        def deco(fn):
            self.tools[fn.__name__] = fn
            return fn
        return deco


async def _call(fn, *args, **kwargs):
    return await fn(*args, **kwargs)


# ─── get_sitemap ───────────────────────────────────────────────────────────

class GetSitemapEnvelopeTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        from praetor.tools.read import _scope
        cap = _ToolCapture()
        _scope.register(cap)
        self.fn = cap.tools["get_sitemap"]
        self.payload = {
            "total_returned": 3,
            "items": [
                {"method": "GET", "status_code": 200, "response_length": 10, "url": "https://t/a"},
                {"method": "GET", "status_code": 200, "response_length": 10, "url": "https://t/b"},
                {"method": "POST", "status_code": 201, "response_length": 10, "url": "https://t/c"},
            ],
        }

    async def test_summary_only_no_body(self):
        async def fake_get(path, params=None): return self.payload
        with patch("praetor.tools.read._scope.client.get", fake_get):
            out = await self.fn(summary_only=True)
        self.assertIsInstance(out, dict)
        self.assertEqual(out["total"], 3)
        self.assertNotIn("items", out)

    async def test_fields_filters(self):
        async def fake_get(path, params=None): return self.payload
        with patch("praetor.tools.read._scope.client.get", fake_get):
            out = await self.fn(fields=["method", "url"])
        self.assertIsInstance(out, dict)
        self.assertIn("items", out)
        for it in out["items"]:
            self.assertEqual(set(it.keys()), {"method", "url"})

    async def test_pagination_next_offset(self):
        async def fake_get(path, params=None): return self.payload
        with patch("praetor.tools.read._scope.client.get", fake_get):
            out = await self.fn(limit=2, offset=0, summary_only=True)
        self.assertEqual(out["next_offset"], 2)


# ─── get_scanner_findings ─────────────────────────────────────────────────

class GetScannerFindingsEnvelopeTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        from praetor.tools.read import _history
        cap = _ToolCapture()
        _history.register(cap)
        self.fn = cap.tools["get_scanner_findings"]
        self.payload = {
            "findings": [
                {"name": "x", "severity": "HIGH", "url": "https://t/1"},
                {"name": "y", "severity": "MEDIUM", "url": "https://t/2"},
                {"name": "z", "severity": "LOW", "url": "https://t/3"},
            ],
        }

    async def test_summary_only(self):
        async def fake_get(path, params=None): return self.payload
        with patch("praetor.tools.read._history.client.get", fake_get):
            out = await self.fn(summary_only=True)
        self.assertIsInstance(out, dict)
        self.assertEqual(out["total"], 3)
        self.assertNotIn("findings", out)
        self.assertIn("counts", out)

    async def test_pagination(self):
        async def fake_get(path, params=None): return self.payload
        with patch("praetor.tools.read._history.client.get", fake_get):
            out = await self.fn(limit=2, offset=0, fields=["name"])
        self.assertEqual(len(out["findings"]), 2)
        self.assertEqual(out["next_offset"], 2)


# ─── get_live_requests ────────────────────────────────────────────────────

class GetLiveRequestsEnvelopeTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        from praetor.tools.proxy_control import _stats
        cap = _ToolCapture()
        _stats.register(cap)
        self.fn = cap.tools["get_live_requests"]
        self.payload = {"items": [
            {"index": 10 + i, "method": "GET", "status_code": 200, "url": f"https://t/{i}"}
            for i in range(10)
        ]}

    async def test_summary_only(self):
        async def fake_get(path, params=None): return self.payload
        with patch("praetor.tools.proxy_control._stats.client.get", fake_get):
            out = await self.fn(since_index=0, summary_only=True)
        self.assertIsInstance(out, dict)
        self.assertEqual(out["total"], 10)
        self.assertNotIn("items", out)

    async def test_fields_and_limit(self):
        async def fake_get(path, params=None): return self.payload
        with patch("praetor.tools.proxy_control._stats.client.get", fake_get):
            out = await self.fn(since_index=0, limit=5, offset=0, fields=["index", "url"])
        self.assertEqual(len(out["items"]), 5)
        self.assertEqual(out["next_offset"], 5)
        self.assertTrue(all(set(x.keys()) == {"index", "url"} for x in out["items"]))


# ─── get_operator_log ─────────────────────────────────────────────────────

class GetOperatorLogEnvelopeTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        from praetor.tools.redteam import oplog_tools
        cap = _ToolCapture()
        oplog_tools.register(cap)
        self.fn = cap.tools["get_operator_log"]
        self.entries = [
            {"id": f"op{i:04d}", "tool": "nmap", "target": f"h{i}", "start": "2026-01-01T00:00:00"}
            for i in range(8)
        ]

    async def test_summary_only(self):
        with patch("praetor.tools.redteam.oplog_tools.read_oplog", return_value=self.entries):
            out = await self.fn("d", summary_only=True)
        self.assertIsInstance(out, dict)
        self.assertEqual(out["total"], 8)
        self.assertNotIn("entries", out)

    async def test_fields_projection(self):
        with patch("praetor.tools.redteam.oplog_tools.read_oplog", return_value=self.entries):
            out = await self.fn("d", limit=3, offset=0, fields=["id", "tool"])
        self.assertIsInstance(out, dict)
        self.assertEqual(len(out["entries"]), 3)
        self.assertTrue(all(set(e.keys()) == {"id", "tool"} for e in out["entries"]))
        self.assertEqual(out["next_offset"], 3)


# ─── coverage_summary ─────────────────────────────────────────────────────

class CoverageSummaryEnvelopeTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cov-"))
        self.cwd = Path.cwd()
        os.chdir(self.tmp)
        # Write endpoints.json
        intel_dir = self.tmp / ".burp-intel" / "t"
        intel_dir.mkdir(parents=True)
        (intel_dir / "endpoints.json").write_text(json.dumps({
            "endpoints": [
                {"url": "https://t/a", "parameters": ["id", "q"]},
                {"url": "https://t/b", "parameters": ["ref"]},
            ]
        }))
        (intel_dir / "coverage.json").write_text(json.dumps({
            "entries": [
                {"endpoint": "https://t/a", "parameter": "id", "vuln_class": "sqli", "outcome": "vulnerable"}
            ]
        }))
        from praetor.tools.intel import _intel_coverage
        cap = _ToolCapture()
        _intel_coverage.register(cap)
        self.fn = cap.tools["coverage_summary"]

    def tearDown(self):
        os.chdir(self.cwd)
        shutil.rmtree(self.tmp, ignore_errors=True)

    async def test_summary_only_dict(self):
        out = await self.fn("t", summary_only=True)
        self.assertIsInstance(out, dict)
        self.assertIn("total_tuples", out)
        self.assertNotIn("per_class", out)

    async def test_fields_projection(self):
        out = await self.fn("t", fields=["class", "untested"], limit=3)
        self.assertIsInstance(out, dict)
        self.assertIn("per_class", out)
        for e in out["per_class"]:
            self.assertTrue(set(e.keys()).issubset({"class", "untested"}))


# ─── save_target_intel ────────────────────────────────────────────────────

class SaveTargetIntelEnvelopeTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sti-"))
        self.cwd = Path.cwd()
        os.chdir(self.tmp)
        from praetor.tools.intel import _intel_save
        cap = _ToolCapture()
        _intel_save.register(cap)
        self.fn = cap.tools["save_target_intel"]

    def tearDown(self):
        os.chdir(self.cwd)
        shutil.rmtree(self.tmp, ignore_errors=True)

    async def test_summary_only_ack(self):
        out = await self.fn("t", "profile", {"tech_stack": ["nginx"]}, summary_only=True)
        self.assertEqual(out, "saved profile for t")

    async def test_default_verbose_message(self):
        out = await self.fn("t", "profile", {"tech_stack": ["nginx"]})
        # Legacy shape preserved: "Saved profile for t"
        self.assertIn("profile", out)
        self.assertIn("t", out)


# ─── vigil circuit breaker ────────────────────────────────────────────────

class VigilCircuitBreakerTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        from praetor.tools.recon.scanning.vuln_scan._g1 import register
        cap = _ToolCapture()
        register(cap)
        self.run_vigil = cap.tools["run_vigil"]

    async def test_failure_returns_fallback_with_sha_marker_on_truncate(self):
        long_stdout = "X" * 10000  # larger than default max_body_bytes=4096
        with patch("praetor.tools.recon.scanning.vuln_scan._g1._check_tool", return_value=True), \
             patch("praetor.tools.recon.scanning.vuln_scan._g1._run_cmd",
                   return_value=(long_stdout, "boom", 1)):
            out = await self.run_vigil("https://t")
        self.assertIsInstance(out, dict)
        self.assertEqual(out["fallback"], "auto_probe")
        self.assertIn("auto_probe", out["hint"])
        self.assertTrue(out["stdout_truncated"])
        self.assertEqual(len(out["stdout_sha256"]), 64)
        self.assertEqual(len(out["stdout"]), 4096)

    async def test_vigil_not_installed_returns_fallback(self):
        with patch("praetor.tools.recon.scanning.vuln_scan._g1._check_tool", return_value=False):
            out = await self.run_vigil("https://t")
        self.assertIsInstance(out, dict)
        self.assertEqual(out["fallback"], "auto_probe")
        self.assertIn("not installed", out["error"])

    async def test_envelope_counts_and_pagination(self):
        findings = [
            {"severity": "high", "title": f"f{i}", "url": f"https://t/{i}"} for i in range(40)
        ]
        report = json.dumps({"scan_result": {"findings": findings}})
        with patch("praetor.tools.recon.scanning.vuln_scan._g1._check_tool", return_value=True), \
             patch("praetor.tools.recon.scanning.vuln_scan._g1._run_cmd",
                   return_value=(report, "", 0)):
            out = await self.run_vigil("https://t", limit=10, offset=0)
        self.assertIsInstance(out, dict)
        self.assertEqual(out["counts"]["total"], 40)
        self.assertEqual(out["counts"]["high"], 40)
        self.assertEqual(len(out["findings"]), 10)
        self.assertEqual(out["next_offset"], 10)

    async def test_summary_only_no_findings_body(self):
        findings = [
            {"severity": "medium", "title": "x", "url": "https://t/x"} for _ in range(3)
        ]
        report = json.dumps({"scan_result": {"findings": findings}})
        with patch("praetor.tools.recon.scanning.vuln_scan._g1._check_tool", return_value=True), \
             patch("praetor.tools.recon.scanning.vuln_scan._g1._run_cmd",
                   return_value=(report, "", 0)):
            out = await self.run_vigil("https://t", summary_only=True)
        self.assertNotIn("findings", out)
        self.assertEqual(out["counts"]["medium"], 3)


if __name__ == "__main__":
    unittest.main()
