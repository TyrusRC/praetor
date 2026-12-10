"""EDR / AV family identification tests."""

import unittest

from praetor import server
from praetor.tools.redteam._edr_identify import identify_edr


def _tool(name):
    return server.mcp._tool_manager._tools[name].fn


class TestRegistration(unittest.TestCase):
    def test_tool_registered(self):
        self.assertIn("identify_edr_stack", server.mcp._tool_manager._tools)


class TestIdentify(unittest.TestCase):
    def test_crowdstrike_from_process_and_driver(self):
        out = identify_edr(
            proc_list=["CSFalconService.exe"],
            driver_list=["csagent.sys"],
            reg_keys=[],
        )
        fams = [r["family"] for r in out]
        self.assertIn("crowdstrike_falcon", fams)
        cs = [r for r in out if r["family"] == "crowdstrike_falcon"][0]
        self.assertGreaterEqual(cs["confidence"], 60)

    def test_sentinelone_from_process_only(self):
        out = identify_edr(proc_list=["SentinelAgent.exe"], driver_list=[], reg_keys=[])
        self.assertTrue(any(r["family"] == "sentinelone" for r in out))

    def test_mde_from_registry(self):
        out = identify_edr(
            proc_list=[],
            driver_list=[],
            reg_keys=[r"HKLM\SYSTEM\CurrentControlSet\Services\Sense"],
        )
        self.assertTrue(any(r["family"] == "defender_for_endpoint" for r in out))

    def test_mixed_two_families(self):
        out = identify_edr(
            proc_list=["CSFalconService.exe", "MsSense.exe"],
            driver_list=["csagent.sys", "WdFilter.sys"],
            reg_keys=[],
        )
        fams = {r["family"] for r in out}
        self.assertIn("crowdstrike_falcon", fams)
        self.assertIn("defender_for_endpoint", fams)

    def test_no_edr(self):
        out = identify_edr(
            proc_list=["bash", "systemd"],
            driver_list=["null.sys"],
            reg_keys=[],
        )
        self.assertEqual(out, [])

    def test_sorted_by_confidence(self):
        out = identify_edr(
            proc_list=["CSFalconService.exe", "SentinelAgent.exe"],
            driver_list=["csagent.sys"],
            reg_keys=[r"HKLM\SYSTEM\CurrentControlSet\Services\CSAgent"],
        )
        confs = [r["confidence"] for r in out]
        self.assertEqual(confs, sorted(confs, reverse=True))


class TestMcpTool(unittest.IsolatedAsyncioTestCase):
    async def test_tool_runs(self):
        out = await _tool("identify_edr_stack")(
            processes=["SentinelAgent.exe"],
            drivers=[],
            registry_keys=[],
        )
        self.assertGreaterEqual(out["count"], 1)
        self.assertIn("evasion_notes", out["families"][0])


if __name__ == "__main__":
    unittest.main()
