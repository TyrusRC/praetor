"""goldfish_review — MCP wrapper over `_goldfish.goldfish_review_payload`.

Loads the finding from `.burp-intel/<domain>/findings.json`, resolves the
`proxy_history_index` to request/response bytes via the Burp bridge, then
calls the pure review function. The tool is intended as the pre-save gate
for HIGH/CRITICAL findings — call it before `save_finding`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from mcp.server.fastmcp import FastMCP

from praetor import client

from ._goldfish import default_class_bar, goldfish_review_payload


def _findings_path(domain: str) -> Path:
    """Resolve the per-domain findings.json under .burp-intel/."""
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


def _coerce_detail(detail: dict[str, Any]) -> dict[str, Any]:
    """Shape a `get_request_detail` dict into the goldfish evidence_bytes schema."""
    url = detail.get("url") or ""
    host = detail.get("host") or ""
    path = detail.get("path") or ""
    if url and not host:
        p = urlparse(url)
        host = p.hostname or ""
        path = p.path or path
    return {
        "url": url,
        "host": host,
        "path": path,
        "status_code": detail.get("status_code"),
        "request_headers": detail.get("request_headers") or [],
        "response_headers": detail.get("response_headers") or [],
        "request_body": detail.get("request_body") or "",
        "response_body": detail.get("response_body") or "",
    }


def register(mcp: FastMCP) -> None:
    @mcp.tool()
    async def goldfish_review(
        finding_id: str,
        domain: str,
        class_bar: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Pre-save fresh-eyes review for HIGH/CRITICAL findings.

        Loads the finding, resolves its proxy_history_index to raw bytes,
        and runs the goldfish gate. Returns verdict + unstated assumptions
        + missing evidence. Caller may override the default class bar by
        passing `class_bar`.

        Args:
            finding_id: finding id as stored in findings.json
            domain: target domain (the .burp-intel subdirectory)
            class_bar: optional per-class evidence requirements

        Returns:
            dict with verdict, unstated_assumptions, missing_evidence, notes.
            On lookup failure, returns {"error": <reason>}.
        """
        finding = _load_finding(domain, finding_id)
        if finding is None:
            return {"error": f"finding {finding_id!r} not found for domain {domain!r}"}

        evidence = finding.get("evidence") or {}
        index = evidence.get("proxy_history_index")
        evidence_bytes: dict[str, Any] = {}
        if index is not None:
            detail = await client.get(f"/api/proxy/history/{index}")
            if isinstance(detail, dict) and "error" not in detail:
                evidence_bytes = _coerce_detail(detail)

        bar = class_bar if class_bar is not None else default_class_bar(
            finding.get("vuln_type") or ""
        )
        result = goldfish_review_payload(finding, evidence_bytes, bar)
        result["finding_id"] = finding_id
        result["domain"] = domain
        return result
