"""MCP tool: response-to-param sourcing graph (Escape-Cascade style)."""

from mcp.server.fastmcp import FastMCP

from ._response_sourcing import build_sourcing_graph


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def build_response_sourcing_graph(domain: str, max_pairs: int = 50) -> dict:
        """Link captured response fields to later requests that reuse them.

        Scans captured response bodies for id/uuid/email/token/url/filename
        values, then checks every later request on the same host for the
        same value in its path, query, a header, or its body. The result
        is a chain an agent can walk to craft a BOLA/IDOR test — a value
        from one response feeds a later request's identifier.

        Args:
            domain: Target domain. Reads the existing
                `.burp-intel/<domain>/` workspace and captured proxy
                history for this host.
            max_pairs: Max sourcing tuples to return (default 50).

        Returns:
            dict with `domain`, `pairs` (sourcing tuples), and `count`.
            `pairs` is empty when the workspace does not exist, no proxy
            history is captured for the host, or no value reappears.
        """
        pairs = await build_sourcing_graph(domain, max_pairs=max_pairs)
        return {"domain": domain, "pairs": pairs, "count": len(pairs)}
