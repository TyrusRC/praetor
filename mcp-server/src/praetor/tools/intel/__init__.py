"""Persistent target intelligence — split from a single 925-line intel.py.

Public surface preserved:
- register(mcp) — wires every intel @mcp.tool() onto the server.
- _intel_path / _intel_root / _ensure_dir — used by save_finding,
  auto_probe, advisor for path resolution.
- _atomic_write_json — used by notes.py and the advisor for safe writes.
- _knowledge_version — auto_probe coverage stamping.
- recon_gate_check — Rule 20a entry point.
- _empty_structure / _finding_vuln_type / _deduplicate_finding — used
  internally and by tests/tools that compose findings.
- INTEL_DIR — legacy attribute proxied through __getattr__.
- load_active_program_policy — read-only helper for advisor.assess.
- KNOWLEDGE_DIR — same path as before (one level up from this package).
"""

from mcp.server.fastmcp import FastMCP

from . import (
    brief,
    business_context,
    calibration,
    checkpoint,
    cost_cap,
    cross_target,
    dashboard,
    engagement,
    episodes,
    findings_graph,
    freshness,
    header_profile,
    kb_tune_tool,
    pii_scan,
    program_policy,
    save_load,
    skill_sign_tool,
    sourcing,
    test_journal,
)
from ._internals import (
    KNOWLEDGE_DIR,
    VALID_CATEGORIES,
    _atomic_write_json,
    _deduplicate_finding,
    _empty_structure,
    _ensure_dir,
    _finding_vuln_type,
    _intel_path,
    _intel_root,
    _knowledge_version,
    recon_gate_check,
)
from .program_policy import load_active_program_policy


def __getattr__(name: str):
    """Backwards-compat shim — older callers read intel.INTEL_DIR directly."""
    if name == "INTEL_DIR":
        return _intel_root()
    raise AttributeError(name)


def register(mcp: FastMCP) -> None:
    save_load.register(mcp)
    freshness.register(mcp)
    cross_target.register(mcp)
    header_profile.register(mcp)
    program_policy.register(mcp)
    business_context.register(mcp)
    findings_graph.register(mcp)
    engagement.register(mcp)  # goal→intent→fact→finding→asset lineage (dsh-pentest interop)
    cost_cap.register(mcp)
    episodes.register(mcp)
    checkpoint.register(mcp)  # W37 — durable engagement checkpoint + task ledger
    brief.register(mcp)       # target_brief — one-call situational orientation (Spec E)
    test_journal.register(mcp)
    calibration.register(mcp)  # verdict-confidence calibration ledger + report (RLCD-inspired)
    dashboard.register(mcp)    # serve_dashboard / stop_dashboard — localhost HTTP view
    skill_sign_tool.register(mcp)  # verify_skill_integrity / rebuild_skill_manifest
    kb_tune_tool.register(mcp) # propose_kb_patterns — self-improving KB proposal loop
    sourcing.register(mcp)     # build_response_sourcing_graph — response-to-param BOLA/IDOR chains
    pii_scan.register(mcp)     # scan_response_for_pii — dynamic sensitive-data typing


__all__ = [
    "register",
    "KNOWLEDGE_DIR",
    "VALID_CATEGORIES",
    "_atomic_write_json",
    "_deduplicate_finding",
    "_empty_structure",
    "_ensure_dir",
    "_finding_vuln_type",
    "_intel_path",
    "_intel_root",
    "_knowledge_version",
    "recon_gate_check",
    "load_active_program_policy",
]
