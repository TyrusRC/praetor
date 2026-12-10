"""Read-only multi-cloud config-posture audit CLIs: ScoutSuite.

Reads provider state and reports misconfigurations; no account mutation.
"""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

import praetor.tools.cloud_audit as _c  # resolve _check_tool / _run_cmd / _hint at call time


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def run_scout_suite(provider: str = "aws", timeout: int = 1800) -> str:
        """Run ScoutSuite cloud config audit. Read-only. Writes HTML+JSON report.

        Args:
            provider: aws | azure | gcp | aliyun | oci.
            timeout: seconds.
        """
        if not _c._check_tool("scout"):
            return _c._hint("scout",
                            "pipx install scoutsuite  |  https://github.com/nccgroup/ScoutSuite")
        if provider not in {"aws", "azure", "gcp", "aliyun", "oci"}:
            return f"Error: provider must be aws|azure|gcp|aliyun|oci (got {provider!r})."
        cmd = ["scout", provider, "--no-browser", "--force"]
        out, err, rc = await _c._run_cmd(cmd, timeout=timeout, bypass_proxy=True)
        tail = "\n".join(out.splitlines()[-30:])
        lines = [f"scoutsuite [{provider}] rc={rc}", tail]
        if rc != 0:
            lines.append(f"[stderr] {err[:200]}")
        lines.append("Report written to scoutsuite-report/ (open scoutsuite-report.html).")
        return "\n".join(lines)
