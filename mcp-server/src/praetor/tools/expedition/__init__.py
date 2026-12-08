"""burp-expedition lane — MCP tools for the non-HTTP TCP/UDP proxy extension."""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from . import (
    _analysis,
    _har,
    _rules,
    _setup,
    evidence_tools,
    protocol_probes,
    scripting_dns,
    tools,
)


def register(mcp: FastMCP) -> None:
    tools.register(mcp)
    protocol_probes.register(mcp)
    evidence_tools.register(mcp)
    scripting_dns.register(mcp)
    _setup.register(mcp)
    _rules.register(mcp)
    _har.register(mcp)
    _analysis.register(mcp)


__all__ = ["register"]
