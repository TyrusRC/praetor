"""Software-composition analysis wrappers — osv-scanner, trivy, grype.

Also: scan_model_artifacts (pickle opcode scan), check_binary_hardening
(checksec), and check_dependency_typosquat (name-distance check).
"""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from . import _binary, _pickle_scan, _scanners, _typosquat
# Re-exports: these private helpers moved into submodules when the package
# was split; a few tests and external callers import them from the top-level
# `sca` module. Keep the aliases so a submodule reorganisation does not
# break the import surface.
from ._pickle_scan import _scan_pickle_bytes
from ._scanners import _fmt_retire
from ._typosquat import _edit_distance

__all__ = ["register", "_scan_pickle_bytes", "_fmt_retire", "_edit_distance"]


def register(mcp: FastMCP) -> None:
    _scanners.register(mcp)
    _pickle_scan.register(mcp)
    _binary.register(mcp)
    _typosquat.register(mcp)
