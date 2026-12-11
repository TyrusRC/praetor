"""test_multi_session_bola — Escape-Cascade-style concurrent multi-identity testing.

Holds N operator-supplied sessions in parallel and fires every endpoint under
every identity in one round, so cross-tenant reads and privilege-boundary
breaks surface without a manual per-session replay loop.
"""

from __future__ import annotations

import asyncio
import hashlib

from mcp.server.fastmcp import FastMCP

from praetor import client

from ._verdict import error_verdict, make_verdict


def _hash_body(body: str) -> str:
    """Return a short stable hash of a response body, for cross-session diff."""
    return hashlib.sha256((body or "").encode("utf-8", errors="replace")).hexdigest()[:16]


def register(mcp: FastMCP):

    @mcp.tool()
    async def test_multi_session_bola(  # cost: medium (sessions x endpoints requests, fired concurrently)
        domain: str,
        sessions: list[dict],
        endpoints: list[str],
        include_anon: bool = False,
        method: str = "GET",
    ) -> dict:
        """Test every endpoint under every identity at once; find BOLA/cross-tenant reads.

        Holds N operator-supplied sessions in parallel (Escape-Cascade style) and
        probes each endpoint with every identity in the same round, through Burp.
        Diffs the response bodies across identities to surface unauthorized data
        access, instead of a manual per-session replay for each endpoint.

        Session list order sets the privilege rank. List the highest-privilege
        identity first (for example, admin before a standard user).

        Returns a VerdictResult (W7 schema) plus top-level `tested`, `findings`,
        `auth_boundary_ok`, `auth_boundary_broken` keys for direct use.

        Args:
            domain: Target domain. Recorded in the result; not used to route the probe.
            sessions: Session dicts. Each has 'label' (str, required) and optional
                'headers' (dict) and 'cookies' (dict). Example:
                {'label': 'userA', 'headers': {'Authorization': 'Bearer ...'}}.
            endpoints: Absolute URLs to test. Every endpoint runs against every session.
            include_anon: When True, add one unauthenticated probe per endpoint
                (no headers, no cookies) to catch a full auth bypass.
            method: HTTP method for every probe (default GET).
        """
        if not endpoints:
            return error_verdict("no endpoints supplied", vuln_type="bola")
        if not sessions:
            return error_verdict("no sessions supplied", vuln_type="bola")

        probes: list[tuple[str, str, dict]] = []
        for endpoint in endpoints:
            for session in sessions:
                probes.append((endpoint, session.get("label", "unnamed"), session))
            if include_anon:
                probes.append((endpoint, "anon", {}))

        async def _fire(endpoint: str, label: str, session: dict) -> dict:
            payload: dict = {"method": method, "url": endpoint}
            headers = dict(session.get("headers") or {})
            cookies = session.get("cookies") or {}
            if headers:
                payload["headers"] = headers
            if cookies:
                payload["cookies"] = cookies
            data = await client.post("/api/http/curl", json=payload)
            if "error" in data:
                return {"endpoint": endpoint, "label": label, "error": str(data["error"])}
            body = data.get("response_body", "")
            return {
                "endpoint": endpoint,
                "label": label,
                "status": data.get("status_code", 0),
                "size": data.get("response_length", 0),
                "body_hash": _hash_body(body),
            }

        results = await asyncio.gather(*[_fire(ep, lbl, s) for ep, lbl, s in probes])

        by_endpoint: dict[str, list[dict]] = {}
        for r in results:
            by_endpoint.setdefault(r["endpoint"], []).append(r)

        priv_rank = {s.get("label", "unnamed"): i for i, s in enumerate(sessions)}

        findings: list[dict] = []
        broken = 0
        for endpoint, rows in by_endpoint.items():
            body_hashes = {r["label"]: r.get("body_hash") for r in rows if "error" not in r}
            ok_rows = [r for r in rows if "error" not in r and r.get("status") == 200]
            verdict = "OK"

            anon_row = next((r for r in rows if r["label"] == "anon"), None)
            if anon_row and "error" not in anon_row and anon_row.get("status") == 200:
                verdict = "AUTH_BYPASS"

            if verdict == "OK" and len(ok_rows) >= 2:
                bola_hit = False
                cross_tenant_hit = False
                named_rows = [r for r in ok_rows if r["label"] != "anon"]
                for i, row_a in enumerate(named_rows):
                    for row_b in named_rows[i + 1:]:
                        if row_a["body_hash"] == row_b["body_hash"]:
                            rank_a = priv_rank.get(row_a["label"], 999)
                            rank_b = priv_rank.get(row_b["label"], 999)
                            if rank_a != rank_b:
                                bola_hit = True
                        else:
                            cross_tenant_hit = True
                if bola_hit:
                    verdict = "BOLA"
                elif cross_tenant_hit:
                    verdict = "CROSS_TENANT_READ"

            if verdict != "OK":
                broken += 1
                findings.append({
                    "endpoint": endpoint,
                    "verdict": verdict,
                    "body_hashes": body_hashes,
                })

        tested = len(by_endpoint)
        ok_count = tested - broken

        human = [f"Multi-session BOLA: {len(sessions)} identities x {len(endpoints)} endpoints"]
        if include_anon:
            human.append("(+ 1 anonymous probe per endpoint)")
        for f in findings:
            human.append(f"  {f['verdict']}: {f['endpoint']}")
        if not findings:
            human.append("  No cross-identity leak found. The auth boundary holds.")

        if any(f["verdict"] in ("BOLA", "AUTH_BYPASS") for f in findings):
            overall_verdict, confidence = "CONFIRMED", 0.8
        elif findings:
            overall_verdict, confidence = "SUSPECTED", 0.55
        else:
            overall_verdict, confidence = "FAILED", 0.1

        ev = (
            f"{broken} of {tested} endpoint(s) show a cross-identity access issue"
            if findings else "all endpoints differentiate identities correctly"
        )

        result = make_verdict(
            overall_verdict, confidence, ev,
            vuln_type="bola",
            summary="\n".join(human),
        )
        result.update({
            "tested": tested,
            "findings": findings,
            "auth_boundary_ok": ok_count,
            "auth_boundary_broken": broken,
        })
        return result
