"""Regression — coverage.json must dedup on canonical (endpoint, parameter, class).

The dedup key used raw strings. Three legitimate sources would produce three
entries for the same tuple:

- `record_exploit_coverage(... parameter='ID' ...)` after a probe that keyed on
  `parameter='id'`. HTTP params are case-sensitive on the wire but apps
  almost always compare case-insensitively.
- `record_exploit_coverage(... vuln_class='sql_injection' ...)` after a probe
  that logged `vuln_class='sqli'`. Both canonicalize to `sqli`.
- Endpoint `/users` vs `/users/` — same resource.

A duplicate tuple means `skip_already_covered=True` can't reach it and the
coverage heatmap double-counts. Dedup on normalized keys.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path


class CoverageDedupCanonicalTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._cwd = os.getcwd()
        os.chdir(self.tmp.name)

    def tearDown(self):
        os.chdir(self._cwd)
        self.tmp.cleanup()

    def _entries(self) -> list[dict]:
        p = Path(self.tmp.name) / ".burp-intel" / "example.com" / "coverage.json"
        if not p.exists():
            return []
        return json.loads(p.read_text(encoding="utf-8")).get("entries", [])

    def test_param_case_variants_collapse(self):
        from praetor.tools._coverage import record_exploit_coverage
        record_exploit_coverage(
            "example.com", "/api/user", "id", "sqli",
            verdict="failed", outcome="clean", evidence_ref="x",
        )
        record_exploit_coverage(
            "example.com", "/api/user", "ID", "sqli",
            verdict="failed", outcome="clean", evidence_ref="x",
        )
        self.assertEqual(len(self._entries()), 1,
                         "param case variants must collapse to one entry")

    def test_vuln_class_alias_collapses(self):
        from praetor.tools._coverage import record_exploit_coverage
        # sql_injection -> sqli via _vuln_class.canonical()
        record_exploit_coverage(
            "example.com", "/api/user", "id", "sql_injection",
            verdict="failed", outcome="clean", evidence_ref="x",
        )
        record_exploit_coverage(
            "example.com", "/api/user", "id", "sqli",
            verdict="failed", outcome="clean", evidence_ref="x",
        )
        self.assertEqual(len(self._entries()), 1,
                         "alias and canonical must collapse to one entry")

    def test_endpoint_trailing_slash_collapses(self):
        from praetor.tools._coverage import record_exploit_coverage
        record_exploit_coverage(
            "example.com", "/api/user", "id", "sqli",
            verdict="failed", outcome="clean", evidence_ref="x",
        )
        record_exploit_coverage(
            "example.com", "/api/user/", "id", "sqli",
            verdict="failed", outcome="clean", evidence_ref="x",
        )
        self.assertEqual(len(self._entries()), 1,
                         "trailing-slash variants must collapse to one entry")

    def test_strongest_outcome_wins_on_merge(self):
        """A merge must NEVER downgrade an existing stronger verdict."""
        from praetor.tools._coverage import record_exploit_coverage
        record_exploit_coverage(
            "example.com", "/api/user", "id", "sqli",
            verdict="vulnerable", outcome="vulnerable", evidence_ref="idx=7",
        )
        # A later clean probe on the alias must NOT demote vulnerable.
        record_exploit_coverage(
            "example.com", "/api/user", "ID", "sql_injection",
            verdict="failed", outcome="clean", evidence_ref="idx=8",
        )
        entries = self._entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["outcome"], "vulnerable",
                         "clean must not downgrade a vulnerable entry")


if __name__ == "__main__":
    unittest.main()
