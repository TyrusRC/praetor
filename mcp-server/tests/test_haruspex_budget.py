"""Per-domain Haruspex re-rank budget + cache (P3)."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from praetor.tools.scan import _haruspex_budget as hb
from praetor.tools.scan._prioritise import prioritise_with_haruspex


class TestSignature(unittest.TestCase):

    def test_stable_across_input_order(self) -> None:
        a = hb._signature(["sqli", "xss"],
                          [{"parameter": "id"}, {"parameter": "q"}],
                          ["php", "mysql"])
        b = hb._signature(["sqli", "xss"],
                          [{"parameter": "q"}, {"parameter": "id"}],
                          ["mysql", "php"])
        self.assertEqual(a, b)

    def test_changes_when_top_key_order_changes(self) -> None:
        a = hb._signature(["sqli", "xss"], [], [])
        b = hb._signature(["xss", "sqli"], [], [])
        self.assertNotEqual(a, b)


class TestConfidenceSkip(unittest.TestCase):

    def test_wide_class_value_gap_skips(self) -> None:
        # sqli (9) vs ssl_config (2) — 9 >= 2*2, skip.
        top = [{"category": "sqli", "contexts": {}},
               {"category": "ssl_config", "contexts": {}}]
        self.assertTrue(hb.should_skip_by_confidence(top))

    def test_targeted_vs_unconstrained_skips(self) -> None:
        # Same value, but #1 has a param_match and #2 does not.
        top = [{"category": "xss_reflected",
                "contexts": {"c1": {"param_match": ["q"]}}},
               {"category": "xss_stored", "contexts": {"c1": {}}}]
        self.assertTrue(hb.should_skip_by_confidence(top))

    def test_close_race_runs_rerank(self) -> None:
        top = [{"category": "xss_reflected", "contexts": {"c1": {}}},
               {"category": "xss_stored", "contexts": {"c1": {}}}]
        self.assertFalse(hb.should_skip_by_confidence(top))


class _FakePath:
    """Resolves _intel_path(domain) to a tempdir for the duration of a test."""

    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp

    def __call__(self, domain: str) -> Path:
        d = self.tmp / "burp-intel" / domain
        d.mkdir(parents=True, exist_ok=True)
        return d


class TestCacheAndBudget(unittest.TestCase):

    def test_record_call_increments_and_caches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with patch("praetor.tools.intel._intel_path", _FakePath(Path(tmp))):
                hb.record_call("t.example", ["sqli", "xss"], [{"parameter": "id"}],
                               ["php"], ["xss", "sqli"])
                cached = hb.cached_order("t.example", ["sqli", "xss"],
                                        [{"parameter": "id"}], ["php"])
                self.assertEqual(cached, ["xss", "sqli"])
                # Second call with same shape bumps the counter via record_call.
                hb.record_call("t.example", ["sqli", "xss"], [{"parameter": "id"}],
                               ["php"], ["xss", "sqli"])
                p = Path(tmp) / "burp-intel" / "t.example" / "haruspex.json"
                data = json.loads(p.read_text())
                self.assertEqual(data["calls"], 2)

    def test_budget_exceeded_at_env_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict("os.environ", {"PRAETOR_HARUSPEX_MAX_PER_DOMAIN": "2"}), \
                    patch("praetor.tools.intel._intel_path", _FakePath(Path(tmp))):
                hb.record_call("t.example", ["a"], [], [], ["a"])
                self.assertFalse(hb.is_budget_exceeded("t.example"))
                hb.record_call("t.example", ["b"], [], [], ["b"])
                self.assertTrue(hb.is_budget_exceeded("t.example"))

    def test_cache_miss_on_different_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with patch("praetor.tools.intel._intel_path", _FakePath(Path(tmp))):
                hb.record_call("t.example", ["sqli"], [], ["php"], ["sqli"])
                miss = hb.cached_order("t.example", ["xss"], [], ["php"])
                self.assertIsNone(miss)


class TestPrioritiseWithHaruspexIntegration(unittest.IsolatedAsyncioTestCase):
    """Exercise prioritise_with_haruspex end-to-end with the LLM mocked out."""

    def _kb(self) -> list[dict]:
        return [
            {"category": "xss_reflected", "value": 7, "contexts": {"c1": {}}},
            {"category": "xss_stored", "value": 7, "contexts": {"c1": {}}},
            {"category": "ssl_config", "value": 2, "contexts": {"c1": {}}},
        ]

    async def test_cache_hit_skips_llm_call(self) -> None:
        # Seed the cache by deriving the signature the way prioritise_with_haruspex
        # does: run prioritise() to get the actual top-key order, then record_call
        # against those keys with a custom "forced" ordering.
        from praetor.tools.scan._prioritise import prioritise
        with tempfile.TemporaryDirectory() as tmp:
            with patch("praetor.tools.intel._intel_path", _FakePath(Path(tmp))):
                kb = self._kb()
                ordered = prioritise(kb, [], None, domain="cache.example")
                top_keys = [k["category"] for k in ordered[:10]]
                forced = list(reversed(top_keys))
                hb.record_call("cache.example", top_keys, [], [], forced)
                with patch("praetor.tools._decision.rank_relevant") as rank:
                    out = await prioritise_with_haruspex(
                        kb, [], None, budget=10, domain="cache.example")
                    rank.assert_not_called()
                # Cache replayed: top is what the cache forced (last key of
                # `ordered` becomes first).
                self.assertEqual(out[0]["category"], forced[0])
                data = json.loads((Path(tmp) / "burp-intel" / "cache.example"
                                   / "haruspex.json").read_text())
                self.assertGreaterEqual(data.get("skips", {}).get("cache", 0), 1)

    async def test_confidence_skip_avoids_llm(self) -> None:
        # sqli (9) + ssl_config (2) — 9 >= 2*2 triggers confidence skip.
        kb = [{"category": "sqli", "value": 9, "contexts": {}},
              {"category": "ssl_config", "value": 2, "contexts": {}}]
        with tempfile.TemporaryDirectory() as tmp:
            with patch("praetor.tools.intel._intel_path", _FakePath(Path(tmp))):
                with patch("praetor.tools._decision.rank_relevant") as rank:
                    out = await prioritise_with_haruspex(
                        kb, [], None, budget=10, domain="conf.example")
                    rank.assert_not_called()
                self.assertEqual(out[0]["category"], "sqli")


if __name__ == "__main__":
    unittest.main()
