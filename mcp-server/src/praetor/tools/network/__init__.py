"""Network / red-team lane: recon + AD/post-ex tools that bypass Burp.

Evidence lands in the operator log (network/oplog.jsonl, ATT&CK-tagged), not a
Burp proxy_history_index. Tools: run_nmap, run_groma, get_network_inventory,
run_network_tool, run_network_recon, check_linux_hardening,
check_windows_hardening. HARD safety (Rules 5-9) and mode-aware scope
(Rule 1) apply.
"""

from mcp.server.fastmcp import FastMCP

from . import (
    groma,
    linux_hardening,
    nmap,
    pipeline,
    run_tool,
    vuln_diff_tool,
    windows_hardening,
)


def register(mcp: FastMCP) -> None:
    nmap.register(mcp)
    groma.register(mcp)
    run_tool.register(mcp)
    pipeline.register(mcp)
    linux_hardening.register(mcp)
    windows_hardening.register(mcp)
    vuln_diff_tool.register(mcp)


__all__ = ["register"]
