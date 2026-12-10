"""MCP tool: `identify_edr_stack` — EDR / AV family identification.

Pure pattern match from host inventory. See `_edr_identify` for the footprint
catalog.
"""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from ._edr_identify import identify_edr


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def identify_edr_stack(
        processes: list[str] | None = None,
        drivers: list[str] | None = None,
        registry_keys: list[str] | None = None,
    ) -> dict:
        """Identify EDR / AV families from host inventory.

        Args:
          processes: running process names / command lines.
          drivers: loaded driver file names (`.sys`).
          registry_keys: service / install registry key paths.

        Returns `{families: [...], count}`. Each family entry carries the
        display name, a confidence score, the raw markers hit, and public
        evasion-awareness notes. No weaponised exploit is returned.
        """

        families = identify_edr(
            proc_list=processes or [],
            driver_list=drivers or [],
            reg_keys=registry_keys or [],
        )
        return {"families": families, "count": len(families)}


__all__ = ["register"]
