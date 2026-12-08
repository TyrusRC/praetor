"""max_body_bytes contract on _slice_request_detail (praetor.tools.read._helpers)."""

import unittest

from praetor.tools.read._helpers import _slice_request_detail


def _sample(body: str) -> dict:
    return {
        "method": "GET",
        "url": "https://example.com/x?a=1",
        "status_code": 200,
        "response_headers": [{"name": "Content-Type", "value": "text/html"}],
        "request_headers": [],
        "response_body": body,
        "request_body": "",
    }


class MaxBodyBytesTest(unittest.TestCase):
    def test_body_under_cap_not_marked_truncated(self):
        out = _slice_request_detail(
            _sample("hello"), ["status_code", "response_body"],
            body_first=1024, body_last=0, max_body_bytes=4096,
        )
        self.assertEqual(out["response_body"], "hello")
        self.assertNotIn("truncated", out)
        self.assertNotIn("response_body_sha256", out)

    def test_body_over_cap_truncated_with_sha(self):
        big = "x" * 20000
        out = _slice_request_detail(
            _sample(big), ["status_code", "response_body"],
            body_first=1024, body_last=0, max_body_bytes=4096,
        )
        self.assertEqual(len(out["response_body"]), 4096)
        self.assertTrue(out["truncated"])
        self.assertEqual(len(out["response_body_sha256"]), 64)

    def test_zero_falls_back_to_legacy_head_tail(self):
        # Legacy path: body_first governs head length; truncated/sha absent.
        big = "x" * 20000
        out = _slice_request_detail(
            _sample(big), ["response_body"],
            body_first=100, body_last=0, max_body_bytes=0,
        )
        self.assertGreater(len(out["response_body"]), 100)  # head + TRUNCATED tag
        self.assertNotIn("truncated", out)

    def test_compact_drops_none_scalars(self):
        # mime_type is None here and must not appear in the envelope.
        sample = _sample("hi")
        sample["mime_type"] = None
        out = _slice_request_detail(
            sample, ["status_code", "mime_type"],
            body_first=0, body_last=0, max_body_bytes=4096,
        )
        self.assertIn("status_code", out)
        self.assertNotIn("mime_type", out)


if __name__ == "__main__":
    unittest.main()
