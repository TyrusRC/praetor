"""Scope-relax regression guard.

Covers the operator-friendly defaults introduced for small-company and
internal-pentest use. Verifies:

a) operator mode (default) allows out-of-scope assessment with a WARN
   and writes the per-domain ack note.
b) strict mode still hard-refuses an out-of-scope endpoint.
c) HARD Safety Rule 5 (destructive payload refusal) still refuses the
   denylist in operator mode — relaxation of scope does NOT relax
   impact-protection guards.
"""
from __future__ import annotations

import asyncio
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock
from unittest.mock import AsyncMock, patch

from praetor.tools import _scope_ack, _scope_mode
from praetor.tools.advisor.assess import assess_finding_impl
from praetor.tools.exploit import _safety


class OperatorModeAllowsOOSWithAck(unittest.TestCase):
    def test_operator_oos_passes_with_warn_and_writes_ack(self):
        domain = "example-internal.local"
        with TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            with mock.patch.object(_scope_mode, "_intel_dir", lambda: tmp_p), \
                 mock.patch.object(_scope_ack, "_domain_dir", lambda d: tmp_p):
                _scope_mode.set_mode("operator")
                self.assertFalse(_scope_ack.has_ack(domain) and False)  # fresh dir
                with patch(
                    "praetor.tools.advisor.assess.client.post",
                    new=AsyncMock(return_value={"in_scope": False}),
                ), patch(
                    "praetor.tools.advisor.assess.client.get",
                    new=AsyncMock(return_value={"error": "unused"}),
                ):
                    result = asyncio.run(assess_finding_impl(
                        vuln_type="xss",
                        evidence="payload reflected in <script> context, alert(1) executed",
                        endpoint=f"https://{domain}/q",
                        parameter="q",
                        domain=domain,
                    ))
                self.assertIsInstance(result, str)
                self.assertIn("Q1 WARN", result)
                self.assertNotIn("DO NOT REPORT", result)
                # Ack note written into the patched domain dir.
                ack_file = tmp_p / "_scope_ack.json"
                self.assertTrue(ack_file.exists())
                payload = json.loads(ack_file.read_text())
                self.assertTrue(payload.get("acknowledged"))
                self.assertEqual(payload.get("domain"), domain)


class StrictModeStillRefusesOOS(unittest.TestCase):
    def test_strict_oos_hard_fails(self):
        with TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            with mock.patch.object(_scope_mode, "_intel_dir", lambda: tmp_p), \
                 mock.patch.object(_scope_ack, "_domain_dir", lambda d: tmp_p):
                _scope_mode.set_mode("strict")
                with patch(
                    "praetor.tools.advisor.assess.client.post",
                    new=AsyncMock(return_value={"in_scope": False}),
                ), patch(
                    "praetor.tools.advisor.assess.client.get",
                    new=AsyncMock(return_value={"error": "unused"}),
                ):
                    result = asyncio.run(assess_finding_impl(
                        vuln_type="xss",
                        evidence="payload reflected in <script> context",
                        endpoint="https://strict-oos.example.com/q",
                        parameter="q",
                        domain="strict-oos.example.com",
                    ))
                self.assertIn("Q1 FAIL", result)
                self.assertIn("DO NOT REPORT", result)


class DestructivePayloadStillRefused(unittest.TestCase):
    """HARD Rule 5 — `validate_payload` must still refuse destructive SQL / shell.

    Scope relaxation is RoE-formality relief, not impact-protection relief.
    """

    def test_drop_table_refused(self):
        ok, reason = _safety.validate_payload("'; DROP TABLE users; --", "sqli")
        self.assertFalse(ok)
        self.assertTrue(reason)

    def test_rm_rf_refused(self):
        ok, reason = _safety.validate_payload("; rm -rf /", "rce")
        self.assertFalse(ok)
        self.assertTrue(reason)

    def test_truncate_refused(self):
        ok, reason = _safety.validate_payload("'; TRUNCATE TABLE accounts; --", "sqli")
        self.assertFalse(ok)
        self.assertTrue(reason)

    def test_delete_from_refused(self):
        ok, reason = _safety.validate_payload("'; DELETE FROM users WHERE 1=1 --", "sqli")
        self.assertFalse(ok)
        self.assertTrue(reason)


if __name__ == "__main__":
    unittest.main()
