"""MCP tools over the MDM posture seed.

  detect_mdm_posture(host_dump)   - merge registry + process signals
  mdm_evasion_hints(mdm_name)     - public awareness notes per family
"""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from ._mdm_posture import mdm_bypass_hints, summarise


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def detect_mdm_posture(
        reg_dump: str = "",
        processes: list[str] | None = None,
    ) -> dict:
        """Detect installed MDM agents from a host dump.

        Args:
          reg_dump: registry export text (Windows) or filesystem path dump (macOS).
          processes: a list of running process names / command lines.

        Returns `{families, posture}` — one entry per detected MDM with a
        confidence score and the raw markers. Pure analysis — nothing is sent.
        """

        return summarise(reg_dump or "", processes or [])

    @mcp.tool()
    async def mdm_evasion_hints(mdm_name: str = "") -> dict:
        """Return public awareness notes for one MDM family.

        The notes are control-surface observations (CA evaluation windows,
        BYOD scope limits, user-approved MDM requirements) — not exploit code.
        """

        if not mdm_name:
            return {"error": "mdm_name is required"}
        hints = mdm_bypass_hints(mdm_name)
        return {"family": mdm_name.strip().lower(), "hints": hints, "count": len(hints)}


__all__ = ["register"]
