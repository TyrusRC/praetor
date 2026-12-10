"""Tests for the prompt-cache TTL hint emitter."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from praetor.tools._cache_hint import (
    DEFAULT_TTL,
    emit_cache_hint,
    pick_cache_ttl,
)


class PickCacheTtlTest(unittest.TestCase):
    def setUp(self) -> None:
        self._env_patch = mock.patch.dict(os.environ, {}, clear=False)
        self._env_patch.start()
        os.environ.pop("PRAETOR_CACHE_TTL", None)

    def tearDown(self) -> None:
        self._env_patch.stop()

    def test_default_is_five_min(self):
        self.assertEqual(pick_cache_ttl(None), DEFAULT_TTL)
        self.assertEqual(pick_cache_ttl({}), DEFAULT_TTL)

    def test_max_rounds_five_triggers_one_hour(self):
        self.assertEqual(pick_cache_ttl({"max_rounds": 5}), "1h")
        self.assertEqual(pick_cache_ttl({"max_rounds": 20}), "1h")

    def test_parallel_workers_three_triggers_one_hour(self):
        self.assertEqual(pick_cache_ttl({"parallel_workers": 3}), "1h")
        self.assertEqual(pick_cache_ttl({"parallel_workers": 6}), "1h")

    def test_long_running_flag(self):
        self.assertEqual(pick_cache_ttl({"long_running": True}), "1h")

    def test_env_override_wins(self):
        os.environ["PRAETOR_CACHE_TTL"] = "1h"
        self.assertEqual(pick_cache_ttl({"max_rounds": 1}), "1h")
        os.environ["PRAETOR_CACHE_TTL"] = "5m"
        self.assertEqual(pick_cache_ttl({"max_rounds": 20}), "5m")

    def test_env_junk_falls_back_to_context(self):
        os.environ["PRAETOR_CACHE_TTL"] = "nonsense"
        self.assertEqual(pick_cache_ttl({"max_rounds": 10}), "1h")
        self.assertEqual(pick_cache_ttl({}), DEFAULT_TTL)

    def test_malformed_context_falls_back(self):
        self.assertEqual(pick_cache_ttl({"max_rounds": "oops"}), DEFAULT_TTL)
        self.assertEqual(pick_cache_ttl({"parallel_workers": None}), DEFAULT_TTL)


class EmitCacheHintTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._env = mock.patch.dict(
            os.environ, {"BURP_INTEL_DIR": self._tmp.name}, clear=False
        )
        self._env.start()

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()

    def test_emit_writes_jsonl_line(self):
        entry = emit_cache_hint("1h", "long-loop:example.com:round=10")
        self.assertEqual(entry["ttl"], "1h")
        self.assertIn("long-loop", entry["reason"])
        log = Path(self._tmp.name) / "_cache_hints.log"
        self.assertTrue(log.exists())
        line = log.read_text().strip().splitlines()[-1]
        parsed = json.loads(line)
        self.assertEqual(parsed["ttl"], "1h")

    def test_emit_normalises_bad_ttl(self):
        entry = emit_cache_hint("decade", "typo")
        self.assertEqual(entry["ttl"], DEFAULT_TTL)

    def test_emit_truncates_long_reason(self):
        entry = emit_cache_hint("1h", "x" * 500)
        self.assertLessEqual(len(entry["reason"]), 200)

    def test_emit_appends_not_truncates(self):
        emit_cache_hint("1h", "first")
        emit_cache_hint("5m", "second")
        log = Path(self._tmp.name) / "_cache_hints.log"
        self.assertEqual(len(log.read_text().strip().splitlines()), 2)


if __name__ == "__main__":
    unittest.main()
