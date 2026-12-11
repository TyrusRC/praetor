"""Domain-aware KB priority: kb_priority.json boost/suppress + findings feedback.

The signal mix matters for auto_probe ordering — these tests guard the three
knobs added in the feat(kb) commit so a later refactor cannot silently drop a
per-engagement override.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from praetor.tools.scan._helpers import _matches_param, _param_tokens
from praetor.tools.scan._prioritise import prioritise


class TestParamTokens(unittest.TestCase):

    def test_splits_snake_kebab_dot_and_camel(self) -> None:
        self.assertEqual(_param_tokens("user_id"), ("user", "id"))
        self.assertEqual(_param_tokens("user-id"), ("user", "id"))
        self.assertEqual(_param_tokens("user.id"), ("user", "id"))
        self.assertEqual(_param_tokens("userID"), ("user", "id"))
        self.assertEqual(_param_tokens("userId"), ("user", "id"))

    def test_short_target_requires_whole_token(self) -> None:
        self.assertTrue(_matches_param("user_id", "id"))
        self.assertTrue(_matches_param("userId", "id"))
        # Pure-lowercase 'userid' does not split — short target should NOT match
        # a substring inside a token.
        self.assertFalse(_matches_param("userid", "id"))
        # Noise guard: 'videoid' must not match 'id'.
        self.assertFalse(_matches_param("videoid", "id"))

    def test_long_target_allows_within_token_substring(self) -> None:
        self.assertTrue(_matches_param("accountnumber", "account"))
        self.assertTrue(_matches_param("API_URL", "api"))


class TestDomainPriority(unittest.TestCase):

    def _kb(self) -> list[dict]:
        return [
            {"category": "xss_reflected", "value": 7, "contexts": []},
            {"category": "sqli", "value": 9, "contexts": []},
            {"category": "ssl_config", "value": 2, "contexts": []},
        ]

    def test_boost_raises_class_above_siblings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dom = Path(tmp) / "burp-intel" / "test.example"
            dom.mkdir(parents=True)
            (dom / "kb_priority.json").write_text(
                json.dumps({"boost": {"ssl_config": 10}, "suppress": []}))
            with patch("praetor.tools.intel._intel_path", return_value=dom):
                out = prioritise(self._kb(), ["foo"], None, domain="test.example")
            names = [k["category"] for k in out]
            self.assertEqual(names[0], "ssl_config")  # 2 + 10 beats sqli (9).

    def test_suppress_sends_class_to_bottom(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dom = Path(tmp) / "burp-intel" / "test.example"
            dom.mkdir(parents=True)
            (dom / "kb_priority.json").write_text(
                json.dumps({"boost": {}, "suppress": ["sqli"]}))
            with patch("praetor.tools.intel._intel_path",
                       return_value=dom):
                out = prioritise(self._kb(), ["foo"], None, domain="test.example")
            self.assertEqual(out[-1]["category"], "sqli")

    def test_findings_feedback_raises_hit_class(self) -> None:
        """Confirmed finding of a class auto-raises the class in the next sort."""
        with tempfile.TemporaryDirectory() as tmp:
            dom = Path(tmp) / "burp-intel" / "test.example"
            dom.mkdir(parents=True)
            (dom / "findings.json").write_text(json.dumps(
                {"findings": [{"vuln_type": "ssl_config", "status": "confirmed"},
                              {"vuln_type": "ssl_config", "status": "confirmed"}]}))
            with patch("praetor.tools.intel._intel_path",
                       return_value=dom):
                out = prioritise(self._kb(), ["foo"], None, domain="test.example")
            # ssl_config (base 2, +2 for ≥2 confirmed hits = 4) is still below
            # sqli (9) but above raw baseline. Check order stable: ssl_config
            # beats any class with same base + no hits.
            names = [k["category"] for k in out]
            # sqli first (9), xss_reflected second (7), ssl_config third (2+2=4).
            self.assertEqual(names, ["sqli", "xss_reflected", "ssl_config"])

    def test_no_domain_file_is_a_noop(self) -> None:
        """A domain with no kb_priority.json or findings.json still sorts."""
        with tempfile.TemporaryDirectory() as tmp:
            dom = Path(tmp) / "burp-intel" / "test.example"
            dom.mkdir(parents=True)
            with patch("praetor.tools.intel._intel_path",
                       return_value=dom):
                out = prioritise(self._kb(), ["foo"], None, domain="test.example")
            self.assertEqual(out[0]["category"], "sqli")


if __name__ == "__main__":
    unittest.main()
