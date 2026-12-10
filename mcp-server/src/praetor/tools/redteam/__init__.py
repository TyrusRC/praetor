"""Red-team knowledge and operator-log evidence.

  lookup_gtfobins / lookup_lolbas / redteam_tool_guide  - knowledge (lookup.py)
  record_redteam_action / record_loot / get_operator_log - evidence (oplog_tools.py)
  ingest_bloodhound                                     - AD attack-path ingest (bloodhound_tools.py)
  run_credshound / run_credshound_update_templates       - local credential-surface scan (credshound.py)
  ip_allowlist_coverage                                  - IP-allowlist control audit (ip_allowlist.py)

The web lane cites Burp proxy_history_index; this lane cites operator-log ids.
Both lanes persist to the engagement workspace under `.burp-intel/<domain>/`.
"""

from mcp.server.fastmcp import FastMCP

from . import (
    bloodhound_tools,
    credshound,
    ip_allowlist,
    lookup,
    oplog_tools,
    postex,
)


def register(mcp: FastMCP) -> None:
    lookup.register(mcp)
    oplog_tools.register(mcp)
    postex.register(mcp)
    bloodhound_tools.register(mcp)
    credshound.register(mcp)
    ip_allowlist.register(mcp)


__all__ = ["register"]
