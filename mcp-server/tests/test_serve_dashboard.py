"""serve_dashboard — localhost HTTP view of `.burp-intel/<domain>/`."""

from __future__ import annotations

import json
import socket
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _Stub:
    def __init__(self):
        self.tools: dict = {}

    def tool(self, *a, **kw):
        def deco(fn):
            self.tools[fn.__name__] = fn
            return fn
        return deco


class ServeDashboardTest(unittest.IsolatedAsyncioTestCase):

    async def test_start_fetch_stop(self):
        from praetor.tools.intel import dashboard

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".burp-intel" / "demo.example.com").mkdir(parents=True)
            fjson = root / ".burp-intel" / "demo.example.com" / "findings.json"
            fjson.write_text(json.dumps({
                "findings": [
                    {"id": "f001", "severity": "HIGH", "title": "SQLi",
                     "endpoint": "https://demo.example.com/x", "status": "confirmed"},
                ],
            }))

            stub = _Stub()
            dashboard.register(stub)
            port = _free_port()
            with mock.patch("pathlib.Path.cwd", return_value=root):
                res = await stub.tools["serve_dashboard"]("demo.example.com", port=port)
                try:
                    self.assertEqual(res["status"], "running")
                    self.assertEqual(res["domain"], "demo.example.com")
                    self.assertIn(str(port), res["url"])
                    with urllib.request.urlopen(res["url"], timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        body = resp.read().decode("utf-8")
                    self.assertIn("demo.example.com", body)
                    self.assertIn("SQLi", body)
                    self.assertIn("/graph", body)

                    graph_url = res["url"] + "graph"
                    with urllib.request.urlopen(graph_url, timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        gbody = resp.read().decode("utf-8")
                    self.assertIn("cytoscape", gbody.lower())
                    self.assertIn("graph-container", gbody)

                    with urllib.request.urlopen(res["url"] + "graph/data.json",
                                                timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        payload = json.loads(resp.read().decode("utf-8"))
                    self.assertIn("nodes", payload)
                    self.assertIn("edges", payload)
                    ids = {n["data"]["id"] for n in payload["nodes"]}
                    self.assertIn("finding:f001", ids)
                    self.assertIn("endpoint:https://demo.example.com/x", ids)

                    with urllib.request.urlopen(res["url"] + "health",
                                                timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        health = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(health["ok"])
                    self.assertEqual(health["domain"], "demo.example.com")
                    self.assertEqual(health["port"], port)

                    with urllib.request.urlopen(res["url"] + "findings.json",
                                                timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        raw = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(raw["findings"][0]["id"], "f001")
                finally:
                    stop = await stub.tools["stop_dashboard"]("demo.example.com")
                    self.assertEqual(stop["status"], "stopped")

    async def test_missing_domain_errors(self):
        from praetor.tools.intel import dashboard
        stub = _Stub()
        dashboard.register(stub)
        with tempfile.TemporaryDirectory() as td, \
                mock.patch("pathlib.Path.cwd", return_value=Path(td)):
            res = await stub.tools["serve_dashboard"]("nope.example.com", port=_free_port())
        self.assertIn("error", res)


if __name__ == "__main__":
    unittest.main()
