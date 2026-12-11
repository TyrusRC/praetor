"""MCP tool: export confirmed findings as replayable regression tests.

Thin wrapper over `_regression_test.export_regression_tests` — keeps the
tool-registration surface separate from the pure export logic so the logic
stays unit-testable without an MCP server running.
"""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from ._regression_test import export_regression_tests as _export_regression_tests


def register(mcp: FastMCP):

    @mcp.tool()
    async def export_regression_tests(domain: str) -> dict:
        """Export each confirmed finding for a domain as a replayable regression test.

        Reads `.burp-intel/<domain>/findings.json`. For every finding with
        status `confirmed` and a non-empty `poc_request`, writes a YAML file
        to `.burp-intel/<domain>/regression/<finding_id>.yaml` with a
        baseline step and an exploit step, each carrying the HTTP request
        and the expected outcome. Re-run the file on a later build to catch
        a regression of the same vuln.

        Findings that are not confirmed, or carry no PoC request, are
        skipped and counted, not written.

        Args:
            domain: target domain (e.g. "example.com").

        Returns:
            {"written": int, "skipped": int, "out_dir": str}
        """
        return _export_regression_tests(domain)
