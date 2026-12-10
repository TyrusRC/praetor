"""MCP tool: `profile_av_evasion` — static Defender / AMSI signature score.

Pure analysis. The tool scores a payload against the static-signature anchors
documented in `_av_profile` and returns public obfuscation technique classes.
Nothing is executed and nothing is sent.
"""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from ._av_profile import recommend_obfuscation, score_payload_evasion


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def profile_av_evasion(payload: str = "", payload_type: str = "") -> dict:
        """Score a payload against static Defender / AMSI signature shape.

        Args:
          payload: the payload text (powershell, csharp, hex shellcode as text).
          payload_type: one of `powershell`, `csharp`, `shellcode` (or an alias).

        Returns a dict with `score` (0..100), `entropy`, `signature_hits`,
        `encoded_markers`, `flags`, `recommendations`, and `techniques` — a
        list of MITRE ATT&CK technique ids and one-line hints. The tool does
        NOT execute or send the payload.
        """

        if not payload:
            return {"error": "payload is empty"}
        profile = score_payload_evasion(payload)
        profile["techniques"] = recommend_obfuscation(payload_type)
        profile["payload_type"] = (payload_type or "").strip().lower() or "unknown"
        return profile


__all__ = ["register"]
