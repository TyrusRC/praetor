"""Self-improving KB proposal loop — unit tests.

Covers `analyze_kb_gaps` (pure function) and `propose_kb_patterns` (MCP tool
wrapper that writes proposals under `.burp-intel/_kb_proposals/`).
"""

import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from praetor.tools.intel import kb_tune_tool
from praetor.tools.intel._kb_tune import analyze_kb_gaps


def _finding(fid: str, vuln_type: str, body: str, parameter: str = "id") -> dict:
    """Build a confirmed finding with a short response body for token mining."""
    return {
        "id": fid,
        "vuln_type": vuln_type,
        "status": "confirmed",
        "endpoint": "https://x.test/api",
        "parameter": parameter,
        "evidence": {
            "proxy_history_index": 1,
            "response_body": body,
        },
    }


class AnalyzeKbGapsTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp()
        self.kb_dir = Path(self._tmp) / "knowledge"
        self.kb_dir.mkdir()

    def _write_kb(self, vuln_type: str, words: list[str]) -> None:
        payload = {
            "category": vuln_type,
            "contexts": {
                "default": {
                    "probes": [
                        {
                            "payload": "x",
                            "matchers": [
                                {"type": "word", "words": words, "condition": "or"}
                            ],
                        }
                    ]
                }
            },
        }
        (self.kb_dir / f"{vuln_type}.json").write_text(json.dumps(payload))

    def test_below_threshold_does_not_propose(self):
        """Fewer than 3 confirmed findings in a class produces no proposal."""
        findings = [
            _finding("f1", "sqli", "ORA_INJECT_MARKER_XYZ error one"),
            _finding("f2", "sqli", "ORA_INJECT_MARKER_XYZ error two"),
        ]
        proposals = analyze_kb_gaps(findings, self.kb_dir)
        self.assertEqual(proposals, [])

    def test_three_confirmed_shared_token_proposes(self):
        """Three confirmed findings sharing a novel token yield one proposal."""
        token = "ora_inject_marker_xyz"
        findings = [
            _finding(f"f{i}", "sqli", f"garbage {token} line {i}") for i in range(3)
        ]
        self._write_kb("sqli", ["XPATH syntax", "conversion failed"])
        proposals = analyze_kb_gaps(findings, self.kb_dir)
        self.assertEqual(len(proposals), 1)
        p = proposals[0]
        self.assertEqual(p["vuln_type"], "sqli")
        self.assertEqual(p["matcher_spec"]["type"], "word")
        self.assertEqual(p["matcher_spec"]["pattern"], token)
        self.assertEqual(sorted(p["source_findings"]), ["f0", "f1", "f2"])
        self.assertIn("proposal_id", p)

    def test_kb_already_covers_token_skipped(self):
        """When an existing matcher word covers every shared token, skip the class."""
        token = "database_error_marker"
        # Each body carries only unique noise plus the shared token — so the
        # token is the ONLY intersection candidate.
        findings = [
            _finding("f0", "sqli", f"alpha_zzzz {token}"),
            _finding("f1", "sqli", f"beta_yyyy {token}"),
            _finding("f2", "sqli", f"gamma_xxxx {token}"),
        ]
        # KB already carries a matcher that contains the token.
        self._write_kb("sqli", [token])
        proposals = analyze_kb_gaps(findings, self.kb_dir)
        self.assertEqual(proposals, [])

    def test_canonicalisation_merges_aliases(self):
        """`information_disclosure` and `info_leak` collapse to one group."""
        token = "stacktrace_debug_marker"
        findings = [
            _finding("f1", "information_disclosure", f"line one {token}"),
            _finding("f2", "info_leak", f"line two {token}"),
            _finding("f3", "verbose_error", f"line three {token}"),
        ]
        proposals = analyze_kb_gaps(findings, self.kb_dir)
        self.assertEqual(len(proposals), 1)
        self.assertEqual(proposals[0]["vuln_type"], "info_disclosure")

    def test_suspected_findings_ignored(self):
        """Only confirmed findings count toward the 3-finding threshold."""
        token = "ssti_render_marker"
        findings = [
            _finding("f1", "ssti", f"body one {token}"),
            _finding("f2", "ssti", f"body two {token}"),
            {**_finding("f3", "ssti", f"body three {token}"), "status": "suspected"},
        ]
        self.assertEqual(analyze_kb_gaps(findings, self.kb_dir), [])


class ProposeKbPatternsToolTest(unittest.TestCase):
    """End-to-end — `propose_kb_patterns` writes proposals atomically."""

    def setUp(self):
        self._cwd = os.getcwd()
        self._tmp = tempfile.mkdtemp()
        os.chdir(self._tmp)
        # Fake KB dir — patch the module constant to point at our temp one.
        self._kb_dir_backup = kb_tune_tool.KNOWLEDGE_DIR
        self._fake_kb = Path(self._tmp) / "kb_shim"
        self._fake_kb.mkdir()
        kb_tune_tool.KNOWLEDGE_DIR = self._fake_kb

        self.domain = "x.test"
        ddir = Path(self._tmp) / ".burp-intel" / self.domain
        ddir.mkdir(parents=True)
        token = "custom_error_marker_abc"
        findings = [
            _finding(f"f{i}", "sqli", f"garbage {token} line {i}") for i in range(3)
        ]
        (ddir / "findings.json").write_text(json.dumps({"findings": findings}))

        self.mcp = FastMCP("t")
        kb_tune_tool.register(self.mcp)

    def tearDown(self):
        kb_tune_tool.KNOWLEDGE_DIR = self._kb_dir_backup
        os.chdir(self._cwd)

    async def _call(self):
        tool = self.mcp._tool_manager.get_tool("propose_kb_patterns")
        return await tool.fn(domain=self.domain)

    def test_writes_atomic_proposal_file(self):
        result = asyncio.new_event_loop().run_until_complete(self._call())
        payload = json.loads(result)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["proposal_count"], 1)
        prop_path = Path(payload["proposals"][0])
        self.assertTrue(prop_path.is_file())
        prop = json.loads(prop_path.read_text())
        self.assertEqual(prop["vuln_type"], "sqli")
        self.assertEqual(prop["domain"], self.domain)
        # Directory is under the .burp-intel root, not scattered.
        self.assertIn("_kb_proposals", str(prop_path))
        # No temp files left over.
        leftovers = list(prop_path.parent.glob("*.tmp"))
        self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()
