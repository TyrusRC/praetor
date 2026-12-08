"""Read-side notes tools: get_findings, export_report."""

import json

from mcp.server.fastmcp import FastMCP

from praetor import client
from praetor.tools._envelope import apply_fields, compact, paginate
from praetor.tools._errors import err


_SUMMARY_FIELDS = ("id", "severity", "endpoint", "title", "status")


def register(mcp: FastMCP):

    _SEV_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

    @mcp.tool()
    async def get_findings(
        endpoint: str = "",
        severity_min: str = "",
        status: str = "",
        limit: int = 25,
        offset: int = 0,
        summary_only: bool = False,
        fields: list[str] | None = None,
    ) -> dict:
        """Get saved pentest findings. Paginated and severity-filterable.

        Defaults to the 25 highest-severity findings. On an engagement with
        dozens of findings, returning all of them at full detail floods the
        context and degrades every later decision — filter to what you are
        acting on, then page.

        Returns {total, returned, offset, next_offset, findings, human_summary}.

        Args:
            endpoint: Filter by endpoint URL substring (empty = all)
            severity_min: Only CRITICAL/HIGH/MEDIUM/LOW/INFO and above
            status: Filter by status (confirmed / suspected / stale / ...)
            limit: Max findings returned (1-100). Default 25.
            offset: Skip this many after sorting — page with next_offset.
            summary_only: Return only id/severity/endpoint/title/status per
                finding. Drops description, evidence, reproductions, cvss
                vector, remediation. Cheapest way to see the board.
            fields: Allowlist of keys to keep per finding (ignored when
                summary_only=True). None (default) returns every stored
                field. Unknown names are ignored.
        """
        params = {}
        if endpoint:
            params["endpoint"] = endpoint

        data = await client.get("/api/notes/findings", params=params)
        if "error" in data:
            return {"error": data["error"]}

        findings = data.get("findings", []) or []
        if status:
            want = status.strip().lower()
            findings = [f for f in findings if (f.get("status") or "").lower() == want]
        if severity_min:
            floor = _SEV_RANK.get(severity_min.strip().upper(), 0)
            findings = [
                f for f in findings
                if _SEV_RANK.get((f.get("severity") or "INFO").upper(), 0) >= floor
            ]

        total = len(findings)
        if not findings:
            return {
                "total": 0, "returned": 0, "offset": 0, "next_offset": None,
                "findings": [], "human_summary": "No findings match.",
            }

        # Highest severity first — the finding you should act on leads the page.
        findings.sort(
            key=lambda f: -_SEV_RANK.get((f.get("severity") or "INFO").upper(), 0)
        )

        page, offset, next_offset = paginate(findings, limit=limit, offset=offset, cap=100)

        if summary_only:
            projected = [apply_fields(f, _SUMMARY_FIELDS) for f in page]
        elif fields:
            projected = [apply_fields(f, fields) for f in page]
        else:
            projected = page

        # One header line always, one footer line when there is a next page.
        # The per-finding prose dump that used to live here duplicated the
        # structured `findings[]` — on a 25-entry page that doubled tokens.
        lines = [f"Findings {offset + 1}-{offset + len(page)} of {total}."]
        if next_offset is not None:
            lines.append(f"... {total - (offset + len(page))} more — offset={next_offset}")

        # Rule 29: a board with nothing MEDIUM+ means the target was
        # fingerprinted, not tested. Say so while the session can still
        # change approach.
        if total >= 3 and not any(
            _SEV_RANK.get((f.get("severity") or "INFO").upper(), 0) >= _SEV_RANK["MEDIUM"]
            for f in findings
        ):
            lines.append(
                f"Rule 29: all {total} findings are LOW/INFO. Escalate each "
                "LOW (propose_chains) or move to authorization / auth-session "
                "/ business-logic surface where MEDIUM+ lives."
            )

        # Rule 29. A board with nothing at MEDIUM or above means the target has
        # been fingerprinted, not tested — and a pile of INFO findings is what
        # programs close as Informative. Say so while there is still session
        # left to change approach, not at report time.
        if total >= 3 and not any(
            _SEV_RANK.get((f.get("severity") or "INFO").upper(), 0) >= _SEV_RANK["MEDIUM"]
            for f in findings
        ):
            lines.append("")
            lines.append(
                f"Rule 29: all {total} findings are LOW/INFO. Escalate before filing — "
                "ask what each one ENABLES (propose_chains), or move to authorization "
                "(test_auth_matrix), auth/session, and business-logic surface where "
                "MEDIUM+ lives."
            )

        return compact({
            "total": total,
            "returned": len(page),
            "offset": offset,
            "next_offset": next_offset,
            "findings": projected,
            "human_summary": "\n".join(lines),
        })

    @mcp.tool()
    async def export_report(format: str = "markdown") -> str:
        """Export all findings as a pentest report.

        Args:
            format: 'markdown' or 'json'
        """
        data = await client.get("/api/notes/export", params={"format": format})
        if "error" in data:
            return err(data['error'])

        if format == "json":
            return json.dumps(data, indent=2, default=str)
        return data.get("content", "No findings to export.")
