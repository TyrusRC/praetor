"""MCP tool: `inventory_m365_defender` — tenant Defender XDR inventory.

Combines a license SKU, an ASR rule list, and a conditional-access policy
summary into one blind-spot report. Pure analysis.
"""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from ._m365_defender import defender_feature_matrix


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def inventory_m365_defender(
        license_sku: str = "",
        asr_rules: list[str] | None = None,
        ca_policies: list[str] | None = None,
    ) -> dict:
        """Score tenant Defender XDR coverage and list blind spots.

        Args:
          license_sku: tenant SKU name (E3, E5, Business Premium, MDE P1/P2, ...).
          asr_rules: enforced ASR rule GUIDs or short-name fragments.
          ca_policies: enforced conditional-access policy names.

        Returns the license classification, ASR enforcement vs catalog, a
        detection-strength heuristic (0..100), and the blind-spot list a
        red-team operator uses to pick an under-monitored lane.
        """

        return defender_feature_matrix(
            license_sku=license_sku or "",
            asr_rules=asr_rules or [],
            conditional_access=ca_policies or [],
        )


__all__ = ["register"]
