"""Stable tool-manifest ordering for prompt-cache prefix reuse."""

from __future__ import annotations

import unittest
from unittest import mock

from praetor import _lanes


class _FakeToolManager:
    def __init__(self, tools: dict):
        self._tools = dict(tools)

    def remove_tool(self, name: str) -> None:
        self._tools.pop(name, None)


class _FakeMCP:
    def __init__(self, tools: dict):
        self._tool_manager = _FakeToolManager(tools)


def _mk_tool(lane: str):
    def _fn():
        return None
    mod = f"praetor.tools.{lane}.auto"
    _fn.__module__ = mod
    return mock.Mock(fn=_fn)


class SortManifestTest(unittest.TestCase):
    def test_sort_alphabetical_after_apply_profile(self):
        _lanes.HIDDEN.clear()
        tools = {
            "zebra_scan": _mk_tool("web"),
            "alpha_probe": _mk_tool("web"),
            "mid_tool": _mk_tool("web"),
        }
        mcp = _FakeMCP(tools)
        _lanes.apply_profile(mcp, "web")
        self.assertEqual(
            list(mcp._tool_manager._tools.keys()),
            ["alpha_probe", "mid_tool", "zebra_scan"],
        )

    def test_order_stable_across_two_applies(self):
        _lanes.HIDDEN.clear()
        tools = {
            "z": _mk_tool("web"), "a": _mk_tool("web"),
            "m": _mk_tool("web"),
        }
        mcp = _FakeMCP(tools)
        _lanes.apply_profile(mcp, "web")
        first = list(mcp._tool_manager._tools.keys())
        _lanes.apply_profile(mcp, "web")
        second = list(mcp._tool_manager._tools.keys())
        self.assertEqual(first, second)

    def test_promote_lane_resorts(self):
        _lanes.HIDDEN.clear()
        tools = {
            "z_web": _mk_tool("web"),
            "a_web": _mk_tool("web"),
            "m_network": _mk_tool("network"),
        }
        mcp = _FakeMCP(tools)
        _lanes.apply_profile(mcp, "web")
        self.assertNotIn("m_network", mcp._tool_manager._tools)
        _lanes.promote_lane(mcp, "network")
        after = list(mcp._tool_manager._tools.keys())
        self.assertEqual(after, sorted(after))
        self.assertIn("m_network", mcp._tool_manager._tools)

    def test_hidden_tools_still_executable(self):
        _lanes.HIDDEN.clear()
        tools = {
            "web_tool": _mk_tool("web"),
            "net_tool": _mk_tool("network"),
        }
        mcp = _FakeMCP(tools)
        _lanes.apply_profile(mcp, "web")
        self.assertIn("net_tool", _lanes.HIDDEN)
        self.assertNotIn("net_tool", mcp._tool_manager._tools)
        promoted = _lanes.promote_lane(mcp, "network")
        self.assertEqual(promoted, ["net_tool"])
        self.assertIn("net_tool", mcp._tool_manager._tools)

    def test_order_identical_regardless_of_insertion_order(self):
        _lanes.HIDDEN.clear()
        order_a = {"b": _mk_tool("web"), "a": _mk_tool("web")}
        order_b = {"a": _mk_tool("web"), "b": _mk_tool("web")}
        mcp_a = _FakeMCP(order_a)
        mcp_b = _FakeMCP(order_b)
        _lanes.apply_profile(mcp_a, "web")
        _lanes.apply_profile(mcp_b, "web")
        self.assertEqual(
            list(mcp_a._tool_manager._tools.keys()),
            list(mcp_b._tool_manager._tools.keys()),
        )


if __name__ == "__main__":
    unittest.main()
