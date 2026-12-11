"""list_knowledge filters + search_knowledge BM25 scoring.

The tools live inside `register()` as FastMCP closures, so capture them with a
stub mcp.tool() decorator and invoke directly.
"""

from __future__ import annotations

import asyncio
import unittest

from praetor.tools import knowledge_access


class _StubMCP:
    """Minimal FastMCP-shaped stub that records every decorated tool."""

    def __init__(self) -> None:
        self.tools: dict[str, callable] = {}

    def tool(self):
        def wrap(fn):
            self.tools[fn.__name__] = fn
            return fn
        return wrap


def _load_tools() -> dict[str, callable]:
    stub = _StubMCP()
    knowledge_access.register(stub)
    return stub.tools


class TestListKnowledge(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        cls.tools = _load_tools()
        cls.list_knowledge = staticmethod(cls.tools["list_knowledge"])
        cls.search_knowledge = staticmethod(cls.tools["search_knowledge"])

    def test_no_filter_returns_many(self) -> None:
        out = asyncio.run(self.list_knowledge())
        self.assertIn("categories", out)
        self.assertGreater(len(out["categories"]), 100)

    def test_tech_filter_narrows_set(self) -> None:
        narrow = asyncio.run(self.list_knowledge(tech="php"))
        full = asyncio.run(self.list_knowledge())
        self.assertLess(len(narrow["categories"]), len(full["categories"]))

    def test_min_severity_drops_low_tiers(self) -> None:
        crit = asyncio.run(self.list_knowledge(min_severity="critical"))
        full = asyncio.run(self.list_knowledge())
        self.assertLessEqual(len(crit["categories"]), len(full["categories"]))


class TestSearchKnowledge(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        cls.search_knowledge = staticmethod(_load_tools()["search_knowledge"])

    def test_sqli_query_ranks_sqli_first(self) -> None:
        out = asyncio.run(self.search_knowledge("sql injection database"))
        self.assertIn("results", out)
        self.assertGreater(len(out["results"]), 0)
        top = [r["name"] for r in out["results"][:5]]
        self.assertTrue(any("sqli" in c for c in top),
                        f"expected sqli-related top hit, got {top}")

    def test_empty_query_safe(self) -> None:
        out = asyncio.run(self.search_knowledge(""))
        self.assertIn("results", out)

    def test_max_results_respected(self) -> None:
        out = asyncio.run(self.search_knowledge("auth", max_results=3))
        self.assertLessEqual(len(out["results"]), 3)


if __name__ == "__main__":
    unittest.main()
