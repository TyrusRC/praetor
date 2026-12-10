"""Tests for the per-host SBOM + CVE differential tracker.

Covers the pure diff helpers (`_vuln_diff`) and the MCP tool wrapper
(`vuln_diff_tool`). The MCP tests sandbox `.burp-intel/` under a tempdir so
snapshot writes do not touch a real engagement.

Run:
    cd mcp-server && uv run python -m unittest tests.test_vuln_diff -v
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from praetor import server
from praetor.tools.network._vuln_diff import (
    diff_inventory,
    host_slug,
    snapshot_inventory,
)


# A minimal syft-shaped SBOM document — two packages, zero CVEs.
_SYFT_FIXTURE = {
    "artifacts": [
        {"name": "openssl", "version": "1.1.1k", "type": "deb"},
        {"name": "curl", "version": "7.74.0", "type": "deb"},
    ],
}


# A minimal grype-shaped document — one match carrying a KEV flag.
_GRYPE_FIXTURE = {
    "matches": [
        {
            "artifact": {"name": "openssl", "version": "1.1.1k", "type": "deb"},
            "vulnerability": {
                "id": "CVE-2022-0778",
                "severity": "High",
                "kev": True,
            },
        },
        {
            "artifact": {"name": "curl", "version": "7.74.0", "type": "deb"},
            "vulnerability": {
                "id": "CVE-2021-22946",
                "severity": "Medium",
            },
        },
    ],
}


class PureDiffHelpers(unittest.TestCase):
    """Snapshot shape, diff detection, KEV counter, slug sanitisation."""

    def test_snapshot_shape_and_kev_count(self):
        snap = snapshot_inventory(
            packages=[{"name": "a", "version": "1", "type": "deb"}],
            cves=[
                {"id": "CVE-2020-0001", "severity": "High", "pkg": "a@1", "kev": True},
                {"id": "CVE-2021-0002", "severity": "Low", "pkg": "a@1"},
            ],
        )
        self.assertIn("ts", snap)
        self.assertEqual(len(snap["packages"]), 1)
        self.assertEqual(len(snap["cves"]), 2)
        self.assertEqual(snap["kev_count"], 1)
        # Normalised: CVE IDs upper-cased.
        self.assertEqual(snap["cves"][0]["id"], "CVE-2020-0001")

    def test_snapshot_dedupes_and_sorts(self):
        snap = snapshot_inventory(
            packages=[
                {"name": "b", "version": "2", "type": "deb"},
                {"name": "a", "version": "1", "type": "deb"},
                {"name": "a", "version": "1", "type": "deb"},  # dupe
            ],
            cves=[],
        )
        names = [p["name"] for p in snap["packages"]]
        self.assertEqual(names, ["a", "b"])  # sorted + deduped

    def test_diff_detects_added_and_removed(self):
        prev = snapshot_inventory(
            packages=[{"name": "a", "version": "1", "type": "deb"}],
            cves=[{"id": "CVE-1", "pkg": "a@1", "severity": "Low"}],
        )
        curr = snapshot_inventory(
            packages=[
                {"name": "a", "version": "1", "type": "deb"},
                {"name": "b", "version": "2", "type": "deb"},
            ],
            cves=[{"id": "CVE-2", "pkg": "b@2", "severity": "High", "kev": True}],
        )
        diff = diff_inventory(prev, curr)
        self.assertEqual(len(diff["added_packages"]), 1)
        self.assertEqual(diff["added_packages"][0]["name"], "b")
        self.assertEqual(len(diff["removed_packages"]), 0)
        self.assertEqual(len(diff["added_cves"]), 1)
        self.assertEqual(diff["added_cves"][0]["id"], "CVE-2")
        self.assertEqual(len(diff["removed_cves"]), 1)
        self.assertEqual(diff["removed_cves"][0]["id"], "CVE-1")
        self.assertEqual(len(diff["new_kev"]), 1)

    def test_diff_empty_prev_is_full_add(self):
        curr = snapshot_inventory(
            packages=[{"name": "a", "version": "1", "type": "deb"}],
            cves=[{"id": "CVE-1", "pkg": "a@1"}],
        )
        diff = diff_inventory({}, curr)
        self.assertEqual(len(diff["added_packages"]), 1)
        self.assertEqual(len(diff["added_cves"]), 1)
        self.assertEqual(len(diff["removed_packages"]), 0)

    def test_host_slug_sanitises_and_rejects_traversal(self):
        self.assertEqual(host_slug("10.0.0.5"), "10.0.0.5")
        self.assertEqual(host_slug("host/with/slashes"), "host_with_slashes")
        with self.assertRaises(ValueError):
            host_slug("..")
        with self.assertRaises(ValueError):
            host_slug("")


class MCPVulnDiffTools(unittest.IsolatedAsyncioTestCase):
    """Sandbox `.burp-intel/` under a tempdir and drive the MCP tools."""

    @classmethod
    def setUpClass(cls):
        tools = server.mcp._tool_manager._tools
        cls.snapshot = staticmethod(tools["snapshot_host_inventory"].fn)
        cls.diff = staticmethod(tools["diff_host_inventory"].fn)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="vuln-diff-test-"))
        self.prev_cwd = Path.cwd()
        os.chdir(self.tmp)
        # Drop a syft fixture file the snapshot tool will read.
        self.syft_json = self.tmp / "syft.json"
        self.syft_json.write_text(json.dumps(_SYFT_FIXTURE), encoding="utf-8")
        self.grype_json = self.tmp / "grype.json"
        self.grype_json.write_text(json.dumps(_GRYPE_FIXTURE), encoding="utf-8")

    def tearDown(self):
        os.chdir(self.prev_cwd)
        shutil.rmtree(self.tmp, ignore_errors=True)

    async def test_snapshot_writes_atomic_json(self):
        out = await self.snapshot(
            host="10.0.0.5",
            domain="example.com",
            sbom_source="syft",
            sbom_json_path=str(self.syft_json),
        )
        self.assertIn("Snapshot written", out)
        host_dir = self.tmp / ".burp-intel" / "example.com" / "hosts" / "10.0.0.5"
        snaps = list(host_dir.glob("sbom-*.json"))
        self.assertEqual(len(snaps), 1)
        # No lingering temp artifacts next to it.
        tmps = list(host_dir.glob(".sbom-*"))
        self.assertEqual(tmps, [])
        data = json.loads(snaps[0].read_text(encoding="utf-8"))
        self.assertEqual(data["host"], "10.0.0.5")
        self.assertEqual(len(data["packages"]), 2)

    async def test_diff_with_no_prior_snapshot(self):
        out = await self.diff(host="10.0.0.6", domain="example.com")
        self.assertIn("No snapshots", out)

    async def test_diff_detects_new_kev_candidate(self):
        # First snapshot: syft only, no CVEs.
        await self.snapshot(
            host="10.0.0.5",
            domain="example.com",
            sbom_source="syft",
            sbom_json_path=str(self.syft_json),
        )
        # Second snapshot: grype shape with a KEV match.
        await self.snapshot(
            host="10.0.0.5",
            domain="example.com",
            sbom_source="grype",
            sbom_json_path=str(self.grype_json),
        )
        out = await self.diff(host="10.0.0.5", domain="example.com")
        self.assertIn("new_kev=1", out)
        diff_doc = self.tmp / ".burp-intel" / "example.com" / "hosts" / "10.0.0.5" / "diff-latest.json"
        self.assertTrue(diff_doc.exists())
        parsed = json.loads(diff_doc.read_text(encoding="utf-8"))
        cands = parsed["candidate_findings"]
        tiers = {c["candidate_tier"] for c in cands}
        self.assertIn("MEDIUM", tiers)
        self.assertEqual(len(cands), 2)


if __name__ == "__main__":
    unittest.main()
