"""Tests for skill / KB checksum signing."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from praetor.tools.intel._skill_sign import (
    build_manifest,
    verify_file_checksum,
    write_manifest,
)


class SkillSignTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.skill = self.root / "example.md"
        self.skill.write_text("one two three\n", encoding="utf-8")
        self.sub = self.root / "nested"
        self.sub.mkdir()
        self.nested = self.sub / "probe.json"
        self.nested.write_text('{"a": 1}', encoding="utf-8")
        self.manifest_path = self.root / "_manifest.sha256"

    def tearDown(self):
        self.tmp.cleanup()

    def test_build_manifest_hashes_known_extensions(self):
        manifest = build_manifest(self.root)
        self.assertIn("example.md", manifest)
        self.assertIn("nested/probe.json", manifest)
        expected = hashlib.sha256(b"one two three\n").hexdigest()
        self.assertEqual(manifest["example.md"], expected)

    def test_write_manifest_round_trip(self):
        manifest = write_manifest(self.root, self.manifest_path)
        self.assertTrue(self.manifest_path.exists())
        loaded = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest, loaded)

    def test_verify_matches_ok(self):
        write_manifest(self.root, self.manifest_path)
        result = verify_file_checksum(self.skill, self.manifest_path)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["expected"], result["actual"])

    def test_verify_detects_mismatch(self):
        write_manifest(self.root, self.manifest_path)
        # Mutate the skill AFTER signing.
        self.skill.write_text("tampered\n", encoding="utf-8")
        result = verify_file_checksum(self.skill, self.manifest_path)
        self.assertEqual(result["status"], "mismatch")
        self.assertNotEqual(result["expected"], result["actual"])

    def test_verify_missing_manifest(self):
        # No manifest on disk.
        result = verify_file_checksum(self.skill, self.manifest_path)
        self.assertEqual(result["status"], "missing")
        self.assertIsNotNone(result["actual"])
        self.assertIsNone(result["expected"])

    def test_verify_absent_file(self):
        write_manifest(self.root, self.manifest_path)
        missing = self.root / "does-not-exist.md"
        result = verify_file_checksum(missing, self.manifest_path)
        self.assertEqual(result["status"], "absent")


if __name__ == "__main__":
    unittest.main()
