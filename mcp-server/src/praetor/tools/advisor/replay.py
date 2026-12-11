"""replay_finding_reproduction — MCP wrapper over `_reproduction.replay_reproduction`.

Loads a finding's stored `reproductions[]` from `.burp-intel/<domain>/findings.json`,
replays the first step against the live target, and returns the drift
verdict. The goldfish-reviewer agent calls this before it issues any
verdict on a HIGH/CRITICAL candidate finding (Rule 10a/13b): a stored
reproduction is a claim until it is replayed again, now.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from ._reproduction import replay_reproduction


def _findings_path(domain: str) -> Path:
    return Path.cwd() / ".burp-intel" / domain / "findings.json"


def _load_finding(domain: str, finding_id: str) -> dict[str, Any] | None:
    path = _findings_path(domain)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    for f in data.get("findings", []) or []:
        if f.get("id") == finding_id or f.get("finding_id") == finding_id:
            return f
    return None


def register(mcp: FastMCP) -> None:
    @mcp.tool()
    async def replay_finding_reproduction(finding_id: str, domain: str) -> dict:
        """Replay a candidate finding's stored reproduction step against the live target.

        Loads `finding_id` from `.burp-intel/<domain>/findings.json`, takes the
        first entry of its `reproductions[]`, and fires it again — via
        resend_with_modification's endpoint when the step carries a
        `proxy_history_index`, via curl_request's endpoint when it carries a
        `request` dict instead. Compares the fresh response against the
        step's stored `status` / `response_hash` / `body_contains`.

        The goldfish-reviewer agent MUST call this before any verdict on a
        HIGH/CRITICAL candidate (Rule 10a/13b) — a stored reproduction is a
        claim, not proof, until replayed again in the current session. Any
        drift downgrades the verdict to NEEDS_MORE_EVIDENCE.

        Args:
            finding_id: finding id as stored in findings.json
            domain: target domain (the .burp-intel subdirectory)

        Returns:
            {"reproduced": bool, "drift": [...], "tool_used": "...",
             "status_code": int | None, "response_hash": str | None,
             "finding_id": ..., "domain": ...}
            On lookup failure, {"error": <reason>}.
        """
        finding = _load_finding(domain, finding_id)
        if finding is None:
            return {"error": f"finding {finding_id!r} not found for domain {domain!r}"}

        reproductions = finding.get("reproductions") or []
        step = reproductions[0] if reproductions else None

        result = await replay_reproduction(step, domain)
        result["finding_id"] = finding_id
        result["domain"] = domain
        return result
