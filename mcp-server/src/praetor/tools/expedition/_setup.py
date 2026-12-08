"""Expedition setup targets — drive the one-click integration helpers
(Burp proxy chain, Chrome/Firefox proxy flags, Frida, ADB, Docker, JVM env).

Wraps POST /setup/<target>/apply|undo and GET /setup, /setup/targets.
"""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from . import _client


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def tcp_setup_list() -> dict:
        """List all expedition setup targets (adb, frida, terminal, docker,
        jvm, browser, os, burp-chain) and their configurable parameters."""
        return await _client.get("/setup/targets")

    @mcp.tool()
    async def tcp_setup_describe(target: str) -> dict:
        """Get the current setup guide + CA path for one target.

        Args:
            target: target id (e.g. 'browser', 'burp-chain', 'jvm', 'frida',
                'adb', 'docker', 'terminal', 'os').
        """
        return await _client.get(f"/setup/{target}")

    @mcp.tool()
    async def tcp_setup_apply(target: str, params: dict | None = None) -> dict:
        """Apply a setup target. Returns {ok, log} with the exact commands run.

        Args:
            target: target id (see tcp_setup_list for the full set).
            params: target-specific parameters as a flat object. For 'browser':
                {"browser": "google-chrome", "url": "https://..."}. For
                'burp-chain': {"burp_host": "127.0.0.1", "burp_port": "8080"}.
        """
        body = {"params": params} if params else {}
        return await _client.post(f"/setup/{target}/apply", json=body)

    @mcp.tool()
    async def tcp_setup_undo(target: str, params: dict | None = None) -> dict:
        """Reverse a previously-applied setup target. Same params as apply."""
        body = {"params": params} if params else {}
        return await _client.post(f"/setup/{target}/undo", json=body)
