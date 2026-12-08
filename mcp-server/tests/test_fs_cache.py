"""Mtime-keyed fs_cache tests."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from praetor.tools import _fs_cache


class FsCacheTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "profile.json"
        self.path.write_text(json.dumps({"v": 1}), encoding="utf-8")
        _fs_cache.clear()

    def tearDown(self):
        self.tmp.cleanup()

    def test_read_returns_parsed(self):
        self.assertEqual(_fs_cache.read_json(self.path), {"v": 1})

    def test_cache_hit_returns_same_object_until_mtime_change(self):
        a = _fs_cache.read_json(self.path)
        b = _fs_cache.read_json(self.path)
        self.assertIs(a, b, "second read must return cached object")

    def test_mtime_bump_invalidates(self):
        _fs_cache.read_json(self.path)
        time.sleep(0.01)
        # Write new content with a different mtime.
        self.path.write_text(json.dumps({"v": 2}), encoding="utf-8")
        os.utime(self.path, None)
        self.assertEqual(_fs_cache.read_json(self.path), {"v": 2})

    def test_explicit_invalidate(self):
        _fs_cache.read_json(self.path)
        _fs_cache.invalidate(self.path)
        self.path.write_text(json.dumps({"v": 3}), encoding="utf-8")
        # Even if mtime is the same (fast WSL clock), invalidate must win.
        self.assertEqual(_fs_cache.read_json(self.path), {"v": 3})

    def test_missing_file_returns_default(self):
        self.assertEqual(
            _fs_cache.read_json(Path(self.tmp.name) / "no.json", default={}),
            {},
        )

    def test_default_is_a_fresh_copy(self):
        d1 = _fs_cache.read_json(Path(self.tmp.name) / "nope.json", default={})
        d1["x"] = 1
        d2 = _fs_cache.read_json(Path(self.tmp.name) / "nope.json", default={})
        self.assertEqual(d2, {}, "default must not be shared across calls")

    def test_bad_json_returns_default(self):
        bad = Path(self.tmp.name) / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        self.assertEqual(_fs_cache.read_json(bad, default={}), {})


if __name__ == "__main__":
    unittest.main()
