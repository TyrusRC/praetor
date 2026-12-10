"""Red-team operator log and loot chain-of-custody."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from praetor import server
from praetor.tools.redteam import _oplog


def _tool(name):
    return server.mcp._tool_manager._tools[name].fn


class _Base(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / ".burp-intel").mkdir()
        self._cwd = mock.patch("pathlib.Path.cwd", return_value=self.root)
        self._cwd.start()

    def tearDown(self):
        self._cwd.stop()
        self._tmp.cleanup()


class TestOperatorLog(_Base):
    async def test_record_action_auto_maps_attack(self):
        op = _oplog.record_action("box", "impacket-secretsdump",
                                  "secretsdump.py DOM/u:p@10.0.0.1",
                                  target="10.0.0.1", user_context="DOM\\u")
        self.assertTrue(op.startswith("op"))
        entries = _oplog.read_oplog("box")
        self.assertEqual(len(entries), 1)
        e = entries[0]
        self.assertEqual(e["technique"], "T1003")  # OS Credential Dumping
        self.assertEqual(e["tactic"], "Credential Access")
        self.assertIn("ttp:T1003", e["tags"])

    async def test_sequence_increments(self):
        _oplog.record_action("box", "nmap", "nmap x")
        _oplog.record_action("box", "netexec", "nxc smb x")
        ids = [e["id"] for e in _oplog.read_oplog("box")]
        self.assertEqual(ids, ["op0001", "op0002"])

    async def test_get_operator_log_views(self):
        _oplog.record_action("box", "responder", "responder -I eth0", target="10.0.0.0/24")
        tl = await _tool("get_operator_log")("box", "timeline")
        self.assertIn("responder", tl)
        atk = await _tool("get_operator_log")("box", "attack")
        self.assertIn("T1557.001", atk)  # LLMNR/NBT-NS poisoning


class TestLoot(_Base):
    async def test_loot_manifest_redacts_and_hashes(self):
        secret = "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
        row = _oplog.record_loot("box", "ntlm_hash", secret,
                                 source_host="DC01", obtained_via="secretsdump", oplog_id="op0001")
        manifest = (self.root / ".burp-intel" / "box" / "network" / "loot.jsonl").read_text()
        self.assertNotIn(secret, manifest)
        self.assertIn(row["sha256"], manifest)
        self.assertIn("len", row["preview"])
        self.assertTrue(Path(row["stored_path"]).exists())
        self.assertEqual(Path(row["stored_path"]).read_text(), secret)

    async def test_loot_view(self):
        _oplog.record_loot("box", "kerberos_tgs", "$krb5tgs$23$...", source_host="DC01")
        out = await _tool("get_operator_log")("box", "loot")
        self.assertIn("kerberos_tgs", out)
        self.assertIn("loot0001", out)


if __name__ == "__main__":
    unittest.main()
