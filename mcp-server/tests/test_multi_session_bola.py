"""test_multi_session_bola — Escape-Cascade-style concurrent multi-identity testing.

Fires every endpoint under every operator-supplied session in one round and
diffs response bodies across identities to surface BOLA / cross-tenant reads
and auth bypass.
"""

from __future__ import annotations

import unittest
from unittest.mock import patch


def _stub_mcp():
    captured: dict = {}

    class _Stub:
        def tool(self, *a, **kw):
            def deco(fn):
                captured[fn.__name__] = fn
                return fn
            return deco

    return _Stub(), captured


class MultiSessionBola(unittest.IsolatedAsyncioTestCase):

    def _register(self):
        from praetor.tools.testing import multi_session_bola
        stub, captured = _stub_mcp()
        multi_session_bola.register(stub)
        return multi_session_bola, captured["test_multi_session_bola"]

    async def test_bola_same_body_different_rank(self):
        """A lower-priv session reads the same body as the higher-priv session."""
        mod, fn = self._register()

        async def fake_post(path, json=None):
            headers = (json or {}).get("headers", {})
            # Both identities get back the admin's private resource unchanged.
            return {"status_code": 200, "response_length": 50, "response_body": "ADMIN-SECRET"}

        with patch.object(mod.client, "post", side_effect=fake_post):
            out = await fn(
                domain="example.com",
                sessions=[
                    {"label": "admin", "headers": {"Authorization": "Bearer a"}},
                    {"label": "userB", "headers": {"Authorization": "Bearer b"}},
                ],
                endpoints=["https://example.com/api/account/1"],
            )

        self.assertEqual(out["tested"], 1)
        self.assertEqual(out["auth_boundary_broken"], 1)
        self.assertEqual(out["findings"][0]["verdict"], "BOLA")
        self.assertEqual(out["verdict"], "CONFIRMED")

    async def test_ok_different_bodies_same_rank_boundary_holds(self):
        """Different, same-rank identities legitimately see different own data."""
        mod, fn = self._register()

        async def fake_post(path, json=None):
            headers = (json or {}).get("headers", {})
            if headers.get("Authorization") == "Bearer a":
                return {"status_code": 200, "response_length": 10, "response_body": "USER-A-DATA"}
            return {"status_code": 200, "response_length": 10, "response_body": "USER-B-DATA"}

        with patch.object(mod.client, "post", side_effect=fake_post):
            out = await fn(
                domain="example.com",
                sessions=[
                    {"label": "userA", "headers": {"Authorization": "Bearer a"}},
                    {"label": "userB", "headers": {"Authorization": "Bearer b"}},
                ],
                endpoints=["https://example.com/api/me"],
            )

        self.assertEqual(out["auth_boundary_broken"], 1)
        self.assertEqual(out["findings"][0]["verdict"], "CROSS_TENANT_READ")

    async def test_auth_bypass_on_anon_200(self):
        """An unauthenticated probe getting 200 is flagged AUTH_BYPASS."""
        mod, fn = self._register()

        async def fake_post(path, json=None):
            headers = (json or {}).get("headers")
            if not headers:
                return {"status_code": 200, "response_length": 50, "response_body": "SECRET"}
            return {"status_code": 200, "response_length": 50, "response_body": "SECRET"}

        with patch.object(mod.client, "post", side_effect=fake_post):
            out = await fn(
                domain="example.com",
                sessions=[{"label": "userA", "headers": {"Authorization": "Bearer a"}}],
                endpoints=["https://example.com/api/data"],
                include_anon=True,
            )

        self.assertEqual(out["findings"][0]["verdict"], "AUTH_BYPASS")
        self.assertEqual(out["verdict"], "CONFIRMED")

    async def test_empty_endpoints_returns_error(self):
        mod, fn = self._register()

        out = await fn(domain="example.com", sessions=[{"label": "userA"}], endpoints=[])

        self.assertEqual(out["verdict"], "ERROR")

    async def test_empty_sessions_returns_error(self):
        mod, fn = self._register()

        out = await fn(domain="example.com", sessions=[], endpoints=["https://example.com/api"])

        self.assertEqual(out["verdict"], "ERROR")


if __name__ == "__main__":
    unittest.main()
