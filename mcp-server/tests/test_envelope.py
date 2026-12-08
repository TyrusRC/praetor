"""Token-economy envelope helper (praetor.tools._envelope)."""

import unittest

from praetor.tools._envelope import apply_fields, compact, paginate, truncate_body


class CompactTest(unittest.TestCase):
    def test_drops_none_and_empty_strings(self):
        self.assertEqual(
            compact({"a": 1, "b": None, "c": "", "d": "x"}),
            {"a": 1, "d": "x"},
        )

    def test_keeps_false_and_zero(self):
        # Load-bearing primitives — status_code=0, has_form=False must survive.
        self.assertEqual(
            compact({"status_code": 0, "has_form": False, "miss": None}),
            {"status_code": 0, "has_form": False},
        )

    def test_drops_empty_nested_containers(self):
        self.assertEqual(
            compact({"a": {"b": None}, "c": [], "d": {}, "e": {"f": 1}}),
            {"e": {"f": 1}},
        )

    def test_recursive_list_compaction(self):
        self.assertEqual(
            compact([{"a": 1, "b": None}, {"a": None, "b": 2}]),
            [{"a": 1}, {"b": 2}],
        )


class ApplyFieldsTest(unittest.TestCase):
    def test_none_returns_entry_unchanged(self):
        entry = {"a": 1, "b": 2}
        self.assertIs(apply_fields(entry, None), entry)

    def test_unknown_fields_are_ignored(self):
        self.assertEqual(
            apply_fields({"a": 1, "b": 2}, ["a", "z"]),
            {"a": 1},
        )


class TruncateBodyTest(unittest.TestCase):
    def test_none_passthrough(self):
        self.assertEqual(truncate_body(None, 100), (None, False, None))

    def test_under_cap_not_truncated(self):
        body, trunc, sha = truncate_body("hello", 100)
        self.assertEqual(body, "hello")
        self.assertFalse(trunc)
        self.assertIsNone(sha)

    def test_over_cap_truncated_with_sha(self):
        body, trunc, sha = truncate_body("x" * 5000, 100)
        self.assertEqual(len(body), 100)
        self.assertTrue(trunc)
        self.assertIsNotNone(sha)
        self.assertEqual(len(sha), 64)  # sha256 hex

    def test_zero_max_means_full(self):
        body, trunc, sha = truncate_body("x" * 5000, 0)
        self.assertEqual(len(body), 5000)
        self.assertFalse(trunc)
        self.assertIsNone(sha)


class PaginateTest(unittest.TestCase):
    def test_basic_window(self):
        page, off, nxt = paginate(list(range(100)), limit=25, offset=0)
        self.assertEqual(page, list(range(25)))
        self.assertEqual(off, 0)
        self.assertEqual(nxt, 25)

    def test_tail_sets_none_next(self):
        _, _, nxt = paginate(list(range(30)), limit=25, offset=25)
        self.assertIsNone(nxt)

    def test_cap_enforced(self):
        page, _, nxt = paginate(list(range(200)), limit=500, offset=0, cap=50)
        self.assertEqual(len(page), 50)
        self.assertEqual(nxt, 50)

    def test_bad_inputs_default_sensibly(self):
        page, off, nxt = paginate(list(range(10)), limit=0, offset=-1)
        # limit=0 -> default 25 cap; offset<0 -> 0
        self.assertEqual(off, 0)
        self.assertEqual(len(page), 10)
        self.assertIsNone(nxt)


if __name__ == "__main__":
    unittest.main()
