"""Tests for the self-hosted OOB HTTP logger."""
import socket
import unittest
import urllib.request

from praetor.tools.testing._local_oob import LocalOobServer


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class LocalOobServerTest(unittest.TestCase):

    def setUp(self):
        self.server = LocalOobServer(host="127.0.0.1", port=_free_port())
        self.server.start()
        self.assertTrue(self.server.running)

    def tearDown(self):
        try:
            self.server.stop(timeout=2.0)
        except Exception:
            pass
        self.assertFalse(self.server.running)

    def _hit(self, path: str, data: bytes | None = None) -> int:
        url = f"{self.server.url_base()}{path}"
        req = urllib.request.Request(url, data=data,
                                     method="POST" if data else "GET")
        with urllib.request.urlopen(req, timeout=3) as resp:
            return resp.status

    def test_start_returns_status_and_url(self):
        status = self.server.status()
        self.assertTrue(status["running"])
        self.assertTrue(status["url_base"].startswith("http://127.0.0.1:"))

    def test_get_hit_is_logged(self):
        self.assertEqual(self._hit("/abc123/ping"), 200)
        rows = self.server.get_interactions()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["method"], "GET")
        self.assertEqual(row["payload_id"], "abc123")
        self.assertEqual(row["rest"], "ping")

    def test_filter_by_payload_id(self):
        self._hit("/one/x")
        self._hit("/two/y")
        self._hit("/one/z")
        only_one = self.server.get_interactions(payload_id="one")
        self.assertEqual(len(only_one), 2)
        for row in only_one:
            self.assertEqual(row["payload_id"], "one")

    def test_post_body_captured(self):
        body = b"payload=marker"
        self.assertEqual(self._hit("/sink/one", data=body), 200)
        rows = self.server.get_interactions(payload_id="sink")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["method"], "POST")
        self.assertEqual(rows[0]["body"], "payload=marker")
        self.assertEqual(rows[0]["body_len"], len(body))

    def test_stop_idempotent(self):
        self.server.stop()
        result = self.server.stop()
        self.assertEqual(result["status"], "not_running")


if __name__ == "__main__":
    unittest.main()
