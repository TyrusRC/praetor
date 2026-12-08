"""Expedition HAR + snippet export/import.

HAR carries HTTP-shaped captures; snippet renders one captured message as a
sendable curl/python/raw form. These let non-HTTP evidence feed Burp-style
workflows and vice-versa.

Wraps GET /export/har, POST /import/har, GET /export/snippet.
"""

from __future__ import annotations

import os

from mcp.server.fastmcp import FastMCP

from . import _client

# Caps the HAR blob accepted by tcp_import_har. A multi-MB HAR comes through
# the MCP tool-arg channel as one string: it crosses JSON, model context, and
# process boundaries. Reject early with a clear error so the operator can
# split the HAR instead of silently failing downstream. Override via env.
_HAR_MAX_BYTES = int(os.environ.get("EXPEDITION_HAR_MAX_BYTES", str(8 * 1024 * 1024)))


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def tcp_export_har(connection_id: int = 0) -> dict:
        """Export captured traffic as HAR (HTTP Archive). Omit connection_id
        (or 0) for every connection; pass one id to scope the export.
        """
        path = f"/export/har?connection={connection_id}" if connection_id else "/export/har"
        return await _client.get(path)

    @mcp.tool()
    async def tcp_import_har(har_json: str) -> dict:
        """Import a HAR document into expedition. Use with a prior tcp_export_har
        (round-trip) or a HAR captured elsewhere (e.g. Chrome DevTools).

        Rejects payloads over EXPEDITION_HAR_MAX_BYTES (default 8 MiB) with an
        explicit error — a larger HAR should be split, or routed through a file
        path on the server rather than a tool arg.
        """
        size = len(har_json.encode("utf-8", errors="ignore"))
        if size > _HAR_MAX_BYTES:
            return {
                "error": (
                    f"har_json is {size} bytes, over the {_HAR_MAX_BYTES}-byte cap. "
                    f"Split the HAR (one page / one connection at a time), or raise "
                    f"EXPEDITION_HAR_MAX_BYTES in the server env."
                )
            }
        return await _client.post("/import/har", json={"har": har_json})

    @mcp.tool()
    async def tcp_export_snippet(
        connection_id: int,
        message_id: int = 0,
        target: str = "curl",
    ) -> dict:
        """Render a captured message as a sendable snippet.

        Args:
            connection_id: capture connection id.
            message_id: specific message id (omit/0 for the first message).
            target: 'curl' | 'python' | 'raw'.
        """
        qs = f"/export/snippet?connection={connection_id}&target={target}"
        if message_id:
            qs += f"&message={message_id}"
        return await _client.get(qs)
