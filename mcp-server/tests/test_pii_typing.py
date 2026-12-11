import json
import unittest

from praetor.tools.intel._pii_typing import classify_response_fields

JSON = "application/json"


def _types(body, content_type=JSON):
    return {d["type"]: d for d in classify_response_fields(body, content_type)}


class PiiTypingTests(unittest.TestCase):
    def test_major_types(self):
        body = json.dumps({
            "ssn": "123-45-6789",
            "card": "4111 1111 1111 1111",
            "mail": "a@example.com",
            "key": "AKIAIOSFODNN7EXAMPLE",
            "tok": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdef",
            "gh": "ghp_" + "a" * 36,
            "dsn": "postgres://user:hunter2@db.internal/app",
            "hash": "$2b$12$" + "a" * 53,
        })
        found = _types(body)
        for expected in ("ssn", "credit_card", "email", "aws_access_key", "jwt",
                         "github_pat", "url_with_credentials", "password_hash_bcrypt"):
            self.assertIn(expected, found)

    def test_clean_body_has_no_detections(self):
        self.assertEqual(classify_response_fields('{"name": "Widget", "qty": 3}', JSON), [])

    def test_confidence_boost_from_keyword(self):
        plain = classify_response_fields('{"x": "123-45-6789"}', JSON)[0]["confidence"]
        hinted = classify_response_fields('{"ssn": "123-45-6789"}', JSON)[0]["confidence"]
        self.assertGreater(hinted, plain)

    def test_json_path_walk(self):
        body = json.dumps({"users": [{"id": 1}, {"ssn": "123-45-6789"}]})
        detections = classify_response_fields(body, JSON)
        self.assertEqual(detections[0]["path"], "users[1].ssn")

    def test_values_are_masked(self):
        found = _types(json.dumps({"ssn": "123-45-6789", "card": "4111111111111111"}))
        self.assertEqual(found["ssn"]["value_sample"], "123-45-xxxx")
        self.assertNotIn("4111111111111", found["credit_card"]["value_sample"])

    def test_key_hint_and_plain_text(self):
        found = _types('{"password": "s3cretValue", "dob": "1990-02-03"}')
        self.assertIn("generic_secret", found)
        self.assertIn("date_of_birth", found)
        text = classify_response_fields("contact: bob@example.com", "text/plain")
        self.assertEqual(text[0]["type"], "email")


if __name__ == "__main__":
    unittest.main()
