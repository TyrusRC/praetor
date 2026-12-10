"""Tests for the compact description tier."""

from __future__ import annotations

import unittest

from praetor.tools._desc_compact import (
    COMPACT_DESCRIPTIONS,
    MAX_COMPACT_LEN,
    apply_compact,
    get_compact,
)


class GetCompactTest(unittest.TestCase):
    def test_hardcoded_wins(self):
        self.assertEqual(get_compact("auto_probe", "Long doc..."),
                         COMPACT_DESCRIPTIONS["auto_probe"])

    def test_hardcoded_within_limit(self):
        for name, desc in COMPACT_DESCRIPTIONS.items():
            self.assertLessEqual(len(desc), MAX_COMPACT_LEN,
                                 f"{name} exceeds compact limit")

    def test_docstring_fallback(self):
        doc = "Confirm a thing in a short line."
        self.assertEqual(get_compact("unknown_tool_xyz", doc), doc)

    def test_docstring_fallback_truncates(self):
        doc = "x" * (MAX_COMPACT_LEN * 2)
        out = get_compact("unknown_tool_xyz", doc)
        self.assertLessEqual(len(out), MAX_COMPACT_LEN)
        self.assertTrue(out.endswith("…"))

    def test_no_docstring_returns_empty(self):
        self.assertEqual(get_compact("unknown_tool_xyz", None), "")
        self.assertEqual(get_compact("unknown_tool_xyz", ""), "")

    def test_docstring_first_line_only(self):
        doc = "One line only.\n\nAnd a second paragraph that must be ignored."
        self.assertEqual(get_compact("unknown_tool_xyz", doc), "One line only.")


class ApplyCompactTest(unittest.TestCase):
    def test_short_replaces_description(self):
        tool = {"tool": "auto_probe", "description": "a" * 500}
        out = apply_compact(tool, detail="short")
        self.assertEqual(out["description"], COMPACT_DESCRIPTIONS["auto_probe"])

    def test_full_keeps_description(self):
        tool = {"tool": "auto_probe", "description": "a" * 500}
        out = apply_compact(tool, detail="full")
        self.assertEqual(out["description"], "a" * 500)

    def test_unknown_detail_defaults_short(self):
        tool = {"tool": "auto_probe", "description": "a" * 500}
        out = apply_compact(tool, detail="verbose")
        self.assertEqual(out["description"], COMPACT_DESCRIPTIONS["auto_probe"])

    def test_handles_name_key_variant(self):
        tool = {"name": "auto_probe", "description": "a" * 500}
        out = apply_compact(tool, detail="short")
        self.assertEqual(out["description"], COMPACT_DESCRIPTIONS["auto_probe"])

    def test_token_economy_delta(self):
        long_doc = "x" * 2000
        tool = {"tool": "unknown_tool_xyz", "description": long_doc}
        short = apply_compact(tool, detail="short")
        full = apply_compact(tool, detail="full")
        self.assertLess(len(short["description"]), len(full["description"]))
        self.assertLessEqual(len(short["description"]), MAX_COMPACT_LEN)


if __name__ == "__main__":
    unittest.main()
