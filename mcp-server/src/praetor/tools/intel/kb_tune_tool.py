"""propose_kb_patterns — MCP tool that persists KB-gap proposals.

The tool reads `.burp-intel/<domain>/findings.json`, runs
`analyze_kb_gaps` against the shipping knowledge directory, and writes one
proposal file per stale-matcher class to `.burp-intel/_kb_proposals/`.
Operator reviews proposals and merges accepted matchers into the KB.
"""

from __future__ import annotations

import json
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from ._internals import KNOWLEDGE_DIR, _atomic_write_json, _intel_path, _intel_root
from ._kb_tune import analyze_kb_gaps


def _proposals_dir() -> Path:
    """Return the `.burp-intel/_kb_proposals/` directory, creating it."""
    path = _intel_root() / "_kb_proposals"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _load_findings(domain: str) -> list[dict]:
    """Read the finding list from `findings.json` for a domain."""
    fpath = _intel_path(domain) / "findings.json"
    if not fpath.is_file():
        return []
    try:
        data = json.loads(fpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    findings = data.get("findings") if isinstance(data, dict) else data
    return findings if isinstance(findings, list) else []


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def propose_kb_patterns(domain: str) -> str:
        """Scan confirmed findings for stale KB matchers and write proposals.

        For every canonical vuln_type with 3 or more confirmed findings
        whose evidence shares a token no KB matcher covers, this writes
        one proposal file to `.burp-intel/_kb_proposals/`. The operator
        merges accepted proposals into the knowledge base.

        Args:
            domain: Target domain whose findings to scan.

        Returns:
            JSON summary with the proposal count and file paths.
        """
        findings = _load_findings(domain)
        if not findings:
            return json.dumps({
                "domain": domain,
                "status": "no_findings",
                "proposals": [],
            })

        proposals = analyze_kb_gaps(findings, KNOWLEDGE_DIR)
        if not proposals:
            return json.dumps({
                "domain": domain,
                "status": "no_gaps",
                "proposals": [],
            })

        out_dir = _proposals_dir()
        written: list[str] = []
        for p in proposals:
            p["domain"] = domain
            fname = f"{p['proposal_id']}.json"
            target = out_dir / fname
            _atomic_write_json(target, p)
            written.append(str(target))

        return json.dumps({
            "domain": domain,
            "status": "ok",
            "proposal_count": len(written),
            "proposals": written,
        })
