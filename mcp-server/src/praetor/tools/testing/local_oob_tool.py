"""MCP tool wrappers for the local OOB fallback server."""

from __future__ import annotations

import threading

from mcp.server.fastmcp import FastMCP

from ._local_oob import LocalOobServer

# Single process-wide instance. The server is NOT started until the operator
# calls ``start_local_oob``.
_LOCK = threading.Lock()
_SERVER: LocalOobServer | None = None


def _get() -> LocalOobServer | None:
    with _LOCK:
        return _SERVER


def _set(server: LocalOobServer | None) -> None:
    global _SERVER
    with _LOCK:
        _SERVER = server


def register(mcp: FastMCP):

    @mcp.tool()
    async def start_local_oob(port: int = 4443, host: str = "127.0.0.1") -> dict:
        """Start the self-hosted OOB HTTP logger.

        Use this when Burp Collaborator is not available. The server logs any
        HTTP hit at ``http://<host>:<port>/<payload_id>``. It binds to
        ``127.0.0.1`` by default — pass ``host='0.0.0.0'`` only when the
        target must reach the operator host from the network under test.

        Args:
            port: TCP port (0 = ephemeral).
            host: Bind address.
        """
        existing = _get()
        if existing is not None and existing.running:
            return existing.status() | {"status": "already_running"}
        server = LocalOobServer(host=host, port=port)
        try:
            result = server.start()
        except OSError as exc:
            return {"status": "error", "error": str(exc)}
        _set(server)
        return result

    @mcp.tool()
    async def stop_local_oob() -> dict:
        """Stop the local OOB HTTP logger."""
        server = _get()
        if server is None or not server.running:
            return {"status": "not_running"}
        result = server.stop()
        _set(None)
        return result

    @mcp.tool()
    async def get_local_oob_interactions(payload_id: str | None = None) -> dict:
        """Return captured OOB hits, newest first.

        Args:
            payload_id: Optional filter — return only hits whose first path
                segment matches this id.
        """
        server = _get()
        if server is None or not server.running:
            return {"status": "not_running", "interactions": []}
        rows = server.get_interactions(payload_id=payload_id)
        return {"status": "ok", "count": len(rows), "interactions": rows,
                "url_base": server.url_base()}
