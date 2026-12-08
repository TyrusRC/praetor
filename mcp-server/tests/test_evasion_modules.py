"""Unit tests for the ws3 evasion modules.

Hermetic: every network / AV / Frida side-effect is mocked or dry-run. No real
SIEM / EDR / AV / firewall is contacted. Run with:

    uv run python -m unittest tests.test_evasion_modules -v
"""

from __future__ import annotations

import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from praetor import server


def _tool(name: str):
    return server.mcp._tool_manager._tools[name].fn


class EvasionBase(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = Path(tempfile.mkdtemp(prefix="evasion-test-"))
        cls.original_cwd = Path.cwd()
        os.chdir(cls.tmpdir)
        # Patch scope so every test is in-scope by default.
        cls._scope_patch = patch(
            "praetor.client.check_scope",
            new=AsyncMock(return_value={"in_scope": True}),
        )
        cls._scope_patch.start()

    @classmethod
    def tearDownClass(cls):
        cls._scope_patch.stop()
        os.chdir(cls.original_cwd)


class SiemTests(EvasionBase):
    async def test_log_injection_dry_run(self):
        fn = _tool("siem_log_injection")
        r = await fn(
            domain="lab", sink="splunk_hec",
            endpoint="https://splunk.lab/collector",
            log_fields={"message": "", "_inject_field": "message"},
            dry_run=True,
        )
        self.assertTrue(r["dry_run"])
        self.assertEqual(r["plan"]["sink"], "splunk_hec")
        self.assertIn("newline", r["plan"]["vectors"])

    async def test_log_injection_unknown_vector_rejected(self):
        fn = _tool("siem_log_injection")
        r = await fn(
            domain="lab", sink="splunk_hec",
            endpoint="https://splunk.lab/collector",
            log_fields={"message": ""}, payloads=["not_a_vector"], dry_run=True,
        )
        self.assertIn("error", r)

    async def test_event_flood_requires_cap(self):
        fn = _tool("siem_event_flood")
        r = await fn(
            domain="lab", sink="syslog", endpoint="siem:514",
            template={}, rate=10, duration=1, cap=0, dry_run=True,
        )
        self.assertIn("error", r)
        self.assertIn("cap", r["error"])

    async def test_event_flood_caps_total(self):
        fn = _tool("siem_event_flood")
        r = await fn(
            domain="lab", sink="syslog", endpoint="siem:514",
            template={}, rate=10000, duration=10000, cap=42, dry_run=True,
        )
        self.assertEqual(r["plan"]["total_events"], 42)

    async def test_event_flood_hard_max(self):
        fn = _tool("siem_event_flood")
        r = await fn(
            domain="lab", sink="syslog", endpoint="siem:514",
            template={}, rate=100000, duration=1000, cap=999999, dry_run=True,
        )
        self.assertEqual(r["plan"]["total_events"], 5000)

    async def test_rule_coverage_gap(self):
        fn = _tool("siem_rule_coverage")
        r = await fn(telemetry_source="syslog", attack_class="T1003.001")
        self.assertTrue(r["gap"])
        self.assertIn("sysmon_10", r["missing_telemetry"])

    async def test_rule_coverage_no_gap(self):
        fn = _tool("siem_rule_coverage")
        r = await fn(
            telemetry_source="process_access,sysmon_10,edr_obfuscated_access",
            attack_class="T1003.001",
        )
        self.assertFalse(r["gap"])

    async def test_rule_coverage_unknown_technique(self):
        fn = _tool("siem_rule_coverage")
        r = await fn(telemetry_source="x", attack_class="T9999")
        self.assertIn("error", r)


class EdrTests(EvasionBase):
    async def test_marker_scan_detects_mde(self):
        fn = _tool("edr_process_marker_scan")
        r = await fn(
            domain="lab", host="win-ep01",
            process_list=["MsSense.exe", "explorer.exe"],
            service_list=["Sense"],
        )
        self.assertIn("mde", r["vendors_found"])

    async def test_marker_scan_dry_run(self):
        fn = _tool("edr_process_marker_scan")
        r = await fn(domain="lab", host="win-ep01", dry_run=True)
        self.assertTrue(r["dry_run"])
        self.assertIn("crowdstrike", r["plan"]["known_vendors"])

    async def test_amsi_dry_run_plan(self):
        fn = _tool("edr_amsi_probe")
        r = await fn(domain="lab", host="win-ep01", dry_run=True)
        self.assertEqual(r["plan"]["payload"], "AMSI_TEST_STRING_FROM_PRAETOR")

    async def test_amsi_requires_credentials_live(self):
        fn = _tool("edr_amsi_probe")
        r = await fn(domain="lab", host="win-ep01")
        self.assertIn("error", r)

    async def test_etw_patch_detect_dry_run(self):
        fn = _tool("edr_etw_patch_detect")
        r = await fn(domain="lab", host="win-ep01", pid=1234, dry_run=True)
        self.assertEqual(r["plan"]["pid"], 1234)


class AvLabTests(EvasionBase):
    async def test_rejects_without_operator_confirm(self):
        fn = _tool("av_hash_mutate")
        sample = self.tmpdir / "s.bin"
        sample.write_bytes(b"ABCD" * 32)
        r = await fn(domain="lab", file_path=str(sample))
        self.assertIn("error", r)

    async def test_rejects_when_host_not_in_lab_list(self):
        fn = _tool("av_hash_mutate")
        sample = self.tmpdir / "s.bin"
        sample.write_bytes(b"ABCD" * 32)
        lab_file = self.tmpdir / ".burp-intel" / "_lab_hosts.txt"
        lab_file.parent.mkdir(parents=True, exist_ok=True)
        lab_file.write_text("some-other-host\n")
        r = await fn(domain="lab", file_path=str(sample), operator_confirms_lab=True)
        self.assertIn("error", r)

    async def test_mutate_dry_run_when_lab_approved(self):
        import platform
        fn = _tool("av_hash_mutate")
        sample = self.tmpdir / "s.bin"
        sample.write_bytes(b"ABCD" * 64)
        lab_file = self.tmpdir / ".burp-intel" / "_lab_hosts.txt"
        lab_file.parent.mkdir(parents=True, exist_ok=True)
        lab_file.write_text(f"{platform.node() or 'unknown'}\n")
        r = await fn(
            domain="lab", file_path=str(sample),
            operator_confirms_lab=True, dry_run=True,
        )
        self.assertTrue(r["dry_run"])
        self.assertEqual(set(r["plan"]["mutations"]),
                         {"nop_sled", "section_pad", "timestamp", "resource_swap"})

    async def test_entropy_dry_run(self):
        import platform
        fn = _tool("av_entropy_profile")
        sample = self.tmpdir / "e.bin"
        sample.write_bytes(bytes(range(256)) * 16)
        lab_file = self.tmpdir / ".burp-intel" / "_lab_hosts.txt"
        lab_file.parent.mkdir(parents=True, exist_ok=True)
        lab_file.write_text(f"{platform.node() or 'unknown'}\n")
        r = await fn(
            domain="lab", file_path=str(sample),
            operator_confirms_lab=True, dry_run=True,
        )
        self.assertTrue(r["dry_run"])

    async def test_mutate_unknown_mutation(self):
        fn = _tool("av_hash_mutate")
        sample = self.tmpdir / "s.bin"
        sample.write_bytes(b"A")
        r = await fn(
            domain="lab", file_path=str(sample),
            mutations=["not_real"], operator_confirms_lab=True, dry_run=True,
        )
        self.assertIn("error", r)


class FwTests(EvasionBase):
    async def test_fragmentation_dry_run(self):
        fn = _tool("fw_fragmentation_probe")
        r = await fn(
            domain="lab", target="10.0.0.5",
            payload_class="http_get", mode="tiny_fragment", dry_run=True,
        )
        self.assertTrue(r["dry_run"])
        self.assertEqual(r["plan"]["mode"], "tiny_fragment")

    async def test_fragmentation_unknown_mode(self):
        fn = _tool("fw_fragmentation_probe")
        r = await fn(
            domain="lab", target="10.0.0.5",
            payload_class="http_get", mode="not_a_mode", dry_run=True,
        )
        self.assertIn("error", r)

    async def test_tunnel_dry_run(self):
        fn = _tool("fw_tunnel_probe")
        r = await fn(
            domain="lab", target="10.0.0.5",
            callback_host="x.oast.site",
            modes=["dns", "https_sni"], dry_run=True,
        )
        self.assertTrue(r["dry_run"])
        self.assertIn("marker", r["plan"])

    async def test_sni_host_mismatch_dry_run(self):
        fn = _tool("fw_sni_host_mismatch")
        r = await fn(
            domain="lab", target="10.0.0.5",
            allowed_domain="a.example", blocked_domain="b.example", dry_run=True,
        )
        self.assertEqual(r["plan"]["sni"], "a.example")
        self.assertEqual(r["plan"]["host"], "b.example")

    async def test_appid_dry_run(self):
        fn = _tool("fw_appid_probe")
        r = await fn(
            domain="lab", target="https://fw.lab",
            app_profile="git_smart_http", chunked=True, dry_run=True,
        )
        self.assertTrue(r["plan"]["mutations"]["chunked"])


class XdrTests(EvasionBase):
    async def test_chain_run_dry_run(self):
        fn = _tool("xdr_chain_run")
        r = await fn(
            domain="lab",
            stages=[
                {"kind": "recon", "host": "win-ep01", "attack": "T1046"},
                {"kind": "exfil_marker", "host": "win-ep01", "attack": "T1041"},
            ],
            dry_run=True,
        )
        self.assertTrue(r["dry_run"])
        self.assertEqual(len(r["plan"]["stages"]), 2)
        self.assertTrue(all("XDR_TEST_STAGE_" in s["marker"] for s in r["plan"]["stages"]))

    async def test_chain_run_rejects_unknown_kind(self):
        fn = _tool("xdr_chain_run")
        r = await fn(
            domain="lab",
            stages=[{"kind": "nope", "host": "win-ep01"}],
            dry_run=True,
        )
        self.assertIn("error", r)

    async def test_chain_run_empty_rejected(self):
        fn = _tool("xdr_chain_run")
        r = await fn(domain="lab", stages=[], dry_run=True)
        self.assertIn("error", r)

    async def test_chain_run_missing_host(self):
        fn = _tool("xdr_chain_run")
        r = await fn(
            domain="lab",
            stages=[{"kind": "recon"}],
            dry_run=True,
        )
        self.assertIn("error", r)


class RegistrationTests(unittest.TestCase):
    def test_all_evasion_tools_registered(self):
        names = set(server.mcp._tool_manager._tools.keys())
        for t in (
            "siem_log_injection", "siem_event_flood", "siem_rule_coverage",
            "edr_amsi_probe", "edr_etw_patch_detect",
            "edr_userland_hook_enum", "edr_process_marker_scan",
            "av_hash_mutate", "av_entropy_profile",
            "fw_fragmentation_probe", "fw_tunnel_probe",
            "fw_sni_host_mismatch", "fw_appid_probe",
            "xdr_chain_run",
        ):
            self.assertIn(t, names, f"{t} not registered")


if __name__ == "__main__":
    unittest.main()
