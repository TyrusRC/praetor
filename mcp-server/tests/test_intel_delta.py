"""Delta-sync + summary-first tests for load_target_intel."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path

from praetor.tools.intel._intel_state import (
    SUMMARY_FINDING_FIELDS,
    compute_findings_etag,
    filter_since,
    latest_updated_ts,
    project_summary,
    read_intel_state,
    write_intel_state,
)


class IntelStateHelpersTest(unittest.TestCase):
    def test_etag_stable_for_same_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "findings.json"
            p.write_text(json.dumps({"findings": [{"id": "f1"}]}))
            e1 = compute_findings_etag(p)
            e2 = compute_findings_etag(p)
            self.assertEqual(e1, e2)
            self.assertTrue(e1)

    def test_etag_changes_when_content_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "findings.json"
            p.write_text(json.dumps({"findings": [{"id": "f1"}]}))
            e1 = compute_findings_etag(p)
            os.utime(p, (p.stat().st_atime + 1, p.stat().st_mtime + 2))
            e2 = compute_findings_etag(p)
            self.assertNotEqual(e1, e2)

    def test_etag_missing_file(self):
        self.assertEqual(compute_findings_etag(Path("/no/such/file")), "")

    def test_filter_since(self):
        items = [
            {"id": "a", "updated_at": "2026-01-01T00:00:00Z"},
            {"id": "b", "updated_at": "2026-06-01T00:00:00Z"},
            {"id": "c"},
        ]
        got = filter_since(items, "2026-03-01T00:00:00Z")
        ids = {it["id"] for it in got}
        self.assertEqual(ids, {"b", "c"})

    def test_filter_since_empty_marker_returns_all(self):
        items = [{"id": "a", "updated_at": "2026-01-01T00:00:00Z"}]
        self.assertEqual(filter_since(items, ""), items)

    def test_latest_updated_ts(self):
        items = [
            {"updated_at": "2026-01-01T00:00:00Z"},
            {"last_updated": "2026-07-01T00:00:00Z"},
            {"created": "2026-03-01T00:00:00Z"},
        ]
        self.assertEqual(latest_updated_ts(items), "2026-07-01T00:00:00Z")

    def test_latest_updated_ts_empty(self):
        self.assertEqual(latest_updated_ts([]), "")

    def test_project_summary_drops_heavy_fields(self):
        items = [{
            "id": "f1",
            "title": "x",
            "severity": "HIGH",
            "status": "confirmed",
            "updated_at": "2026-06-01",
            "evidence": {"proxy_history_index": 999, "body": "x" * 5000},
            "reproductions": [{"proxy_history_index": 1}] * 10,
            "poc_request": "x" * 2000,
        }]
        out = project_summary(items)
        self.assertNotIn("evidence", out[0])
        self.assertNotIn("reproductions", out[0])
        self.assertNotIn("poc_request", out[0])
        self.assertEqual(out[0]["id"], "f1")
        self.assertEqual(out[0]["severity"], "HIGH")

    def test_project_summary_size_delta(self):
        heavy = {
            "id": "f1",
            "title": "x",
            "severity": "HIGH",
            "status": "confirmed",
            "updated_at": "2026-06-01",
            "evidence": {"body": "x" * 5000},
        }
        full_size = len(json.dumps(heavy))
        summary_size = len(json.dumps(project_summary([heavy])[0]))
        self.assertLess(summary_size, full_size // 10)

    def test_state_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            self.assertEqual(read_intel_state(d), {})
            write_intel_state(d, {"findings_etag": "abc", "last_load": "2026-06-01"})
            state = read_intel_state(d)
            self.assertEqual(state["findings_etag"], "abc")

    def test_summary_field_set_is_minimal(self):
        # Guard regression: do not add heavy fields to the summary set by accident.
        heavy = {"evidence", "reproductions", "poc_request", "description",
                 "cvss_vector", "cvss4_vector", "remediation"}
        self.assertFalse(heavy & set(SUMMARY_FINDING_FIELDS))


class LoadTargetIntelDeltaTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._prev_env = os.environ.get("BURP_INTEL_DIR")
        os.environ["BURP_INTEL_DIR"] = self._tmp.name
        from mcp.server.fastmcp import FastMCP

        from praetor.tools.intel import _intel_load
        self._mcp = FastMCP("test-intel-delta")
        _intel_load.register(self._mcp)
        self._load = self._mcp._tool_manager.get_tool("load_target_intel").fn

        self.domain = "delta.test"
        from praetor.tools.intel._internals import _intel_path
        d = _intel_path(self.domain)
        d.mkdir(parents=True, exist_ok=True)
        findings = {
            "findings": [
                {"id": "f1", "title": "A", "severity": "HIGH",
                 "status": "confirmed", "vuln_type": "xss",
                 "endpoint": "/a", "updated_at": "2026-05-01T00:00:00Z",
                 "evidence": {"body": "x" * 3000}},
                {"id": "f2", "title": "B", "severity": "LOW",
                 "status": "confirmed", "vuln_type": "info",
                 "endpoint": "/b", "updated_at": "2026-07-01T00:00:00Z",
                 "evidence": {"body": "x" * 3000}},
            ]
        }
        (d / "findings.json").write_text(json.dumps(findings))

    def tearDown(self) -> None:
        if self._prev_env is None:
            os.environ.pop("BURP_INTEL_DIR", None)
        else:
            os.environ["BURP_INTEL_DIR"] = self._prev_env
        self._tmp.cleanup()

    def _run(self, **kwargs) -> dict:
        raw = asyncio.run(self._load(self.domain, category="findings", **kwargs))
        return json.loads(raw)

    def test_default_returns_full_findings(self):
        data = self._run()
        self.assertEqual(len(data["findings"]), 2)
        self.assertIn("evidence", data["findings"][0])

    def test_summary_only_drops_evidence(self):
        data = self._run(summary_only=True)
        self.assertEqual(len(data["findings"]), 2)
        for f in data["findings"]:
            self.assertNotIn("evidence", f)
            self.assertIn("id", f)
            self.assertIn("severity", f)
        self.assertTrue(data["_meta"].get("summary_only"))

    def test_since_ts_filters_old(self):
        data = self._run(since_ts="2026-06-01T00:00:00Z")
        ids = {f["id"] for f in data["findings"]}
        self.assertEqual(ids, {"f2"})

    def test_meta_etag_and_next_since_ts(self):
        data = self._run(summary_only=True)
        meta = data["_meta"]
        self.assertTrue(meta.get("intel_etag"))
        self.assertEqual(meta.get("next_since_ts"), "2026-07-01T00:00:00Z")

    def test_state_sidecar_written(self):
        self._run(summary_only=True)
        from praetor.tools.intel._internals import _intel_path
        state = read_intel_state(_intel_path(self.domain))
        self.assertTrue(state.get("findings_etag"))


if __name__ == "__main__":
    unittest.main()
