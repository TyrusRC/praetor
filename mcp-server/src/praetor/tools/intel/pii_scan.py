"""scan_response_for_pii — type every field of a captured response."""

from __future__ import annotations

from collections import Counter

from mcp.server.fastmcp import FastMCP

from ._pii_typing import classify_response_fields


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def scan_response_for_pii(proxy_history_index: int) -> dict:
        """Classify response fields as PII, secrets, or identifiers.

        Reads the captured response at `proxy_history_index`. Samples are masked.
        A detection is a lead: verify it against the live response before filing.

        Returns `{count, by_type, detections}`.
        """
        from praetor import client
        detail = await client.get(
            f"/api/proxy/history/{int(proxy_history_index)}",
            params={"include_body": "true"})
        if "error" in detail:
            return {"error": detail["error"]}
        content_type = ""
        for header in detail.get("response_headers") or []:
            if str(header.get("name", "")).lower() == "content-type":
                content_type = header.get("value", "")
        detections = classify_response_fields(detail.get("response_body", ""), content_type)
        return {
            "count": len(detections),
            "by_type": dict(Counter(item["type"] for item in detections)),
            "detections": detections,
        }
