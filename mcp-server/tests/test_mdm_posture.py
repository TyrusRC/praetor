"""MDM posture detection tests."""

import unittest

from praetor import server
from praetor.tools.redteam._mdm_posture import (
    detect_mdm_from_processes,
    detect_mdm_from_registry,
    mdm_bypass_hints,
    summarise,
)


def _tool(name):
    return server.mcp._tool_manager._tools[name].fn


class TestRegistration(unittest.TestCase):
    def test_tools_registered(self):
        for name in ("detect_mdm_posture", "mdm_evasion_hints"):
            self.assertIn(name, server.mcp._tool_manager._tools)


class TestDetectRegistry(unittest.TestCase):
    def test_intune_detected(self):
        dump = r"[HKLM\SOFTWARE\Microsoft\Enrollments\A1B2]\nEnrollmentState=1"
        out = detect_mdm_from_registry(dump)
        self.assertIn("intune", out)

    def test_sccm_detected(self):
        out = detect_mdm_from_registry(r"HKLM\SOFTWARE\Microsoft\CCM\LocationServices")
        self.assertIn("sccm", out)

    def test_empty_dump_returns_empty(self):
        self.assertEqual(detect_mdm_from_registry(""), {})


class TestDetectProcesses(unittest.TestCase):
    def test_jamf_process(self):
        out = detect_mdm_from_processes(["/usr/local/bin/jamf policy", "launchd"])
        self.assertIn("jamf", out)

    def test_ws1_process(self):
        out = detect_mdm_from_processes(["ws1agent --daemon", "HubCLI"])
        self.assertIn("workspace_one", out)

    def test_unknown_processes(self):
        out = detect_mdm_from_processes(["bash", "systemd", "sshd"])
        self.assertEqual(out, {})


class TestHints(unittest.TestCase):
    def test_intune_hints_non_empty(self):
        hints = mdm_bypass_hints("intune")
        self.assertTrue(hints)
        self.assertTrue(any("Conditional Access" in h for h in hints))

    def test_unknown_mdm_returns_empty(self):
        self.assertEqual(mdm_bypass_hints("zenmobile"), [])


class TestSummarise(unittest.TestCase):
    def test_mixed_registry_and_process(self):
        out = summarise(
            reg_dump=r"HKLM\SOFTWARE\Microsoft\Enrollments\abc",
            proc_list=["IntuneManagementExtension.exe"],
        )
        self.assertIn("intune", out["families"])
        self.assertEqual(out["posture"]["intune"]["confidence"], 100)

    def test_no_signal(self):
        out = summarise(reg_dump="", proc_list=[])
        self.assertEqual(out["families"], [])


class TestMcpTools(unittest.IsolatedAsyncioTestCase):
    async def test_detect_posture_tool(self):
        out = await _tool("detect_mdm_posture")(
            reg_dump="",
            processes=["jamfAgent"],
        )
        self.assertIn("jamf", out["families"])

    async def test_hints_tool(self):
        out = await _tool("mdm_evasion_hints")(mdm_name="intune")
        self.assertGreater(out["count"], 0)


if __name__ == "__main__":
    unittest.main()
