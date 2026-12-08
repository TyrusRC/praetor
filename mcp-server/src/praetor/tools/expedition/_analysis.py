"""Expedition analysis — derived views over captured traffic.

OpenAPI synthesizes an API schema from observed HTTP messages; the report
is a per-connection summary (dissector verdicts, anomalies, byte totals).

Wraps POST /analysis/openapi and GET /analysis/report.
"""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from . import _client


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def tcp_analysis_openapi(
        connection_ids: list[int] | None = None,
        title: str = "",
    ) -> dict:
        """Derive an OpenAPI 3.x schema from captured HTTP messages.

        Args:
            connection_ids: scope the synthesis to these connections (empty = all).
            title: optional title to put on the generated schema.
        """
        body: dict = {}
        if connection_ids:
            body["connections"] = connection_ids
        if title:
            body["title"] = title
        return await _client.post("/analysis/openapi", json=body)

    @mcp.tool()
    async def tcp_analysis_report() -> dict:
        """Per-connection report: dissector picks, parse results, anomalies,
        bytes in/out. Fast triage read for a session.
        """
        return await _client.get("/analysis/report")
