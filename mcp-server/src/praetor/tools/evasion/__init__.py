"""Defensive-stack evasion / detection-coverage testing (ws3).

Lab + authorized internal pentest only. Every tool:
  * Reads scope via `praetor.client.check_scope` before any send.
  * Writes an operator-log entry via `redteam._oplog.record_action` (ATT&CK tagged).
  * Accepts `dry_run=True` to return the plan without sending.
  * Refuses implant drops, service tampering, or disk writes on target hosts —
    presence/configuration probing only.

Modules:
  siem_probe        - log injection, event flood, rule-coverage mapping
  edr_probe         - AMSI/ETW/user-hook/agent-marker telemetry (read-only)
  av_lab            - local hash-mutation + entropy profiling (lab-only)
  fw_probe          - fragmentation, tunnel, SNI/Host mismatch, app-ID
  xdr_correlation   - multi-stage benign kill-chain correlation test
"""

from mcp.server.fastmcp import FastMCP

from . import av_lab, edr_probe, fw_probe, siem_probe, xdr_correlation


def register(mcp: FastMCP) -> None:
    siem_probe.register(mcp)
    edr_probe.register(mcp)
    av_lab.register(mcp)
    fw_probe.register(mcp)
    xdr_correlation.register(mcp)


__all__ = ["register"]
