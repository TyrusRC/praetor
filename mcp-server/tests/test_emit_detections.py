"""Unit tests for the blue-team detection emitter.

Pure stdlib (unittest + asyncio) — no pytest required. Run with:
    uv run python -m unittest tests.test_emit_detections -v
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from praetor.tools.defense.emit_detections import (
    finding_to_falco,
    finding_to_sigma,
    finding_to_suricata,
    oplog_entry_to_sigma,
)
from praetor.tools.defense.emit_tool import (
    _dump_yaml,
    build_detection_pack,
    write_detection_pack,
)


def _f(vuln_type: str, **extra) -> dict:
    """Finding factory with sane defaults."""
    base = {
        "id": extra.pop("id", "f001"),
        "vulnerability_type": vuln_type,
        "endpoint": extra.pop("endpoint", "https://target.example/api/v1/item"),
        "severity": extra.pop("severity", "HIGH"),
        "status": "confirmed",
    }
    base.update(extra)
    return base


class EmitMappersTest(unittest.TestCase):

    # --- 1. Each supported vuln_type produces a valid Sigma dict + regex ---

    def test_sqli_sigma_rule_has_payload_regex(self):
        rule = finding_to_sigma(_f("sqli"))
        self.assertIsNotNone(rule)
        self.assertEqual(rule["logsource"]["category"], "webserver")
        self.assertIn("selection", rule["detection"])
        regex = rule["detection"]["selection"]["c-uri|re"]
        # Must flag UNION-SELECT style probes.
        self.assertRegex("GET /x?q=1 UNION SELECT 1", regex)

    def test_xss_sigma_rule_matches_script_tag(self):
        rule = finding_to_sigma(_f("xss"))
        regex = rule["detection"]["selection"]["c-uri|re"]
        self.assertRegex("<script>alert(1)</script>", regex)

    def test_ssrf_sigma_rule_matches_metadata_address(self):
        rule = finding_to_sigma(_f("ssrf"))
        regex = rule["detection"]["selection"]["c-uri|re"]
        self.assertRegex("http://169.254.169.254/latest/meta-data/", regex)
        self.assertRegex("http://127.0.0.1:8080/", regex)

    def test_path_traversal_sigma_rule_matches_dotdot(self):
        rule = finding_to_sigma(_f("path_traversal"))
        regex = rule["detection"]["selection"]["c-uri|re"]
        self.assertRegex("/download?file=../../etc/passwd", regex)

    def test_cmd_injection_sigma_rule_matches_shell_meta(self):
        rule = finding_to_sigma(_f("cmd_injection"))
        regex = rule["detection"]["selection"]["c-uri|re"]
        self.assertRegex("/ping?host=127.0.0.1;id", regex)

    # --- 2. Suricata output is a single-line rule with required tokens ---

    def test_suricata_rule_is_single_line_and_has_sid(self):
        rule = finding_to_suricata(_f("sqli"))
        self.assertIsNotNone(rule)
        self.assertNotIn("\n", rule)
        self.assertRegex(rule, r"\bsid:\d+;")
        self.assertRegex(rule, r"\bpcre:")
        self.assertRegex(rule, r"\balert http ")

    def test_suricata_rule_sid_is_stable(self):
        a = finding_to_suricata(_f("sqli", id="f007"))
        b = finding_to_suricata(_f("sqli", id="f007"))
        self.assertEqual(a, b)

    # --- 3. Falco maps only post-exploit shapes ---

    def test_falco_maps_cmd_injection_to_shell_spawn(self):
        rule = finding_to_falco(_f("cmd_injection"))
        self.assertIsNotNone(rule)
        self.assertIn("spawned_process", rule["condition"])
        self.assertIn("nginx", rule["condition"])

    def test_falco_skips_xss(self):
        # No post-exploit syscall shape for XSS — skip gracefully.
        self.assertIsNone(finding_to_falco(_f("xss")))

    def test_falco_maps_ssrf_to_outbound_metadata(self):
        rule = finding_to_falco(_f("ssrf"))
        self.assertIsNotNone(rule)
        self.assertIn("169.254.169.254", rule["condition"])

    # --- 4. Missing fields → skip gracefully, never raise ---

    def test_finding_without_vuln_type_skips(self):
        self.assertIsNone(finding_to_sigma({"id": "f002"}))
        self.assertIsNone(finding_to_suricata({"id": "f002"}))
        self.assertIsNone(finding_to_falco({"id": "f002"}))

    def test_finding_with_unknown_class_skips(self):
        self.assertIsNone(finding_to_sigma(_f("unknown_class")))
        self.assertIsNone(finding_to_suricata(_f("unknown_class")))
        self.assertIsNone(finding_to_falco(_f("unknown_class")))

    def test_finding_without_endpoint_still_emits(self):
        rule = finding_to_sigma(_f("sqli", endpoint=""))
        self.assertIsNotNone(rule)
        # No path selector when endpoint is empty.
        self.assertNotIn("cs-uri-stem|startswith", rule["detection"]["selection"])

    # --- 5. Oplog mapper ---

    def test_oplog_entry_without_tool_or_host_skips(self):
        self.assertIsNone(oplog_entry_to_sigma({"seq": 1}))

    def test_oplog_entry_produces_host_selector(self):
        rule = oplog_entry_to_sigma(
            {"seq": 42, "tool": "curl_request", "host": "target.example",
             "method": "POST"})
        self.assertIsNotNone(rule)
        self.assertEqual(rule["detection"]["selection"]["cs-host"], "target.example")
        self.assertEqual(rule["detection"]["selection"]["cs-method"], "POST")


class EmitPackWriteTest(unittest.TestCase):
    """build_detection_pack + write_detection_pack against a sandbox workspace."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="praetor-emit-test-"))
        self.orig = Path.cwd()
        os.chdir(self.tmp)
        # Seed .burp-intel/<domain>/findings.json
        from praetor.tools.intel._internals import _intel_path
        self.domain = "target.example"
        intel = _intel_path(self.domain)
        intel.mkdir(parents=True, exist_ok=True)
        data = {
            "findings": [
                _f("sqli", id="f001"),
                _f("xss", id="f002"),
                _f("ssrf", id="f003"),
                _f("cmd_injection", id="f004"),
                _f("path_traversal", id="f005"),
                # Partial: no vuln_type — exercise the skip path.
                {"id": "f006", "endpoint": "https://target.example/x"},
            ]
        }
        (intel / "findings.json").write_text(json.dumps(data), encoding="utf-8")

    def tearDown(self):
        os.chdir(self.orig)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_build_pack_has_counts_and_rules(self):
        pack = build_detection_pack(self.domain, format="all")
        self.assertEqual(pack["domain"], self.domain)
        self.assertEqual(pack["format"], "all")
        # 5 valid findings → 5 sigma rules (partial is skipped).
        self.assertGreaterEqual(pack["counts"]["sigma"], 5)
        self.assertGreaterEqual(pack["counts"]["suricata"], 5)
        # Falco only maps cmd_injection + path_traversal + ssrf = 3.
        self.assertEqual(pack["counts"]["falco"], 3)

    def test_build_pack_rejects_bad_format(self):
        pack = build_detection_pack(self.domain, format="yara")
        self.assertIn("error", pack)

    def test_write_pack_creates_expected_files(self):
        pack = build_detection_pack(self.domain, format="all")
        out_dir = write_detection_pack(self.domain, pack)
        self.assertTrue(out_dir.exists())
        self.assertTrue(out_dir.name.startswith("detection-pack-"))
        # Lands under .burp-intel/<domain>/reports/.
        parts = out_dir.parts
        self.assertIn(".burp-intel", parts)
        self.assertIn("reports", parts)
        # Expected files written.
        self.assertTrue((out_dir / "sigma.yml").exists())
        self.assertTrue((out_dir / "suricata.rules").exists())
        self.assertTrue((out_dir / "falco.yml").exists())
        self.assertTrue((out_dir / "pack.json").exists())
        # pack.json is valid JSON round-trip.
        reparsed = json.loads((out_dir / "pack.json").read_text(encoding="utf-8"))
        self.assertEqual(reparsed["domain"], self.domain)

    def test_sigma_yaml_file_is_well_formed(self):
        """Each rule block separated by a YAML doc boundary and starts with title:."""
        pack = build_detection_pack(self.domain, format="sigma")
        out_dir = write_detection_pack(self.domain, pack)
        text = (out_dir / "sigma.yml").read_text(encoding="utf-8")
        # Doc boundary between rules.
        self.assertIn("\n---\n", text)
        # Each doc has a title and a detection.
        self.assertRegex(text, r"(?m)^title: ")
        self.assertRegex(text, r"(?m)^detection:")

    def test_yaml_dumper_quotes_strings(self):
        out = _dump_yaml({"title": "a: b", "level": "low"})
        self.assertIn('title: "a: b"', out)
        self.assertIn('level: "low"', out)


if __name__ == "__main__":
    unittest.main()
