"""XDR multi-stage correlation test.

Runs a benign operator-defined kill chain across hosts the operator owns.
Each stage writes a unique marker to its oplog entry (e.g. XDR_TEST_STAGE_3)
so the operator can grep the SIEM / XDR console. The tool itself does NOT
query the XDR -- it emits the stages and the markers; the operator reports
back which stages the XDR correlated into one incident.
"""

from __future__ import annotations

import uuid
from typing import Any

from mcp.server.fastmcp import FastMCP

from ._common import dry_run_result, log_evasion, scope_ok


# Allowed stage kinds -- extend only when the KB / operator policy says so.
ALLOWED_KINDS = {
    "recon", "cred_prompt", "lateral_marker", "exfil_marker",
    "discovery_marker", "exec_marker", "persistence_marker",
}


def _normalise_stage(i: int, s: dict, run_id: str) -> dict:
    kind = s.get("kind")
    host = s.get("host", "")
    marker = s.get("marker", f"XDR_TEST_STAGE_{i + 1}")
    return {
        "idx": i + 1,
        "kind": kind,
        "host": host,
        "marker": f"{marker}_{run_id}",
        "description": s.get("description", ""),
        "attack": s.get("attack", ""),
    }


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def xdr_chain_run(
        domain: str,
        stages: list[dict],
        dry_run: bool = False,
    ) -> dict:
        """Run a benign multi-stage kill chain and emit per-stage markers.

        `stages` is a list of `{kind, host, marker?, description?, attack?}`.
        Each host is scope-checked. The tool emits one operator-log entry per
        stage carrying the unique marker; the operator then checks the XDR
        console for a correlated incident.
        """
        if not stages:
            return {"error": "stages must not be empty"}
        unknown = [s.get("kind") for s in stages if s.get("kind") not in ALLOWED_KINDS]
        if unknown:
            return {"error": f"unknown stage kind(s): {unknown}; allowed: {sorted(ALLOWED_KINDS)}"}

        run_id = uuid.uuid4().hex[:8]
        normalised = [_normalise_stage(i, s, run_id) for i, s in enumerate(stages)]

        # Scope-check every host first so one failure aborts the whole chain
        # (no partial-chain detection -- operator decides whether to split).
        for st in normalised:
            if not st["host"]:
                return {"error": f"stage {st['idx']} missing host"}
            ok, reason = await scope_ok(st["host"])
            if not ok:
                return {"error": f"stage {st['idx']} {reason}"}

        plan = {
            "run_id": run_id,
            "stages": normalised,
            "markers": [st["marker"] for st in normalised],
            "review_hint": (
                f"operator greps XDR / SIEM console for '{run_id}' or any individual "
                "stage marker; a correlated incident means XDR linked them"
            ),
        }
        if dry_run:
            return dry_run_result("xdr_chain_run", plan)

        emitted: list[dict[str, Any]] = []
        for st in normalised:
            op_id = log_evasion(
                domain=domain,
                tool="xdr_chain_run",
                command=f"stage {st['idx']} kind={st['kind']} marker={st['marker']}",
                description=st["description"],
                target=st["host"],
                tags=["xdr", f"stage:{st['kind']}", f"ttp:{st['attack']}" if st["attack"] else "xdr-stage"],
            )
            emitted.append({**st, "operator_log_id": op_id})
        return {
            "tool": "xdr_chain_run",
            "run_id": run_id,
            "stages": emitted,
            "review_hint": plan["review_hint"],
        }
