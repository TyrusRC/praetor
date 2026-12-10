"""Pure helpers for per-host SBOM + CVE differential tracking.

A snapshot captures the package inventory and known CVEs for one host at a
point in time. Diffing two snapshots yields the drift between them: packages
that appeared or disappeared, CVEs that are new or resolved, and KEV-listed
CVEs that were not present before.

These functions are pure (no I/O) and are safe to unit-test in isolation.
The MCP tool wrapper lives in `vuln_diff_tool.py`.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Iterable


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _norm_pkg(pkg: dict) -> dict:
    """Return a normalised package record with name, version, type.

    Accepts syft-shaped artifacts, grype-shaped artifacts, or already-normalised
    rows. Unknown fields fall back to '?'.
    """
    name = pkg.get("name") or pkg.get("pkg") or "?"
    version = pkg.get("version") or pkg.get("installed_version") or "?"
    ptype = pkg.get("type") or pkg.get("purl_type") or "?"
    return {"name": str(name), "version": str(version), "type": str(ptype)}


def _pkg_key(pkg: dict) -> str:
    """Stable identity for a package: type|name|version."""
    return f"{pkg['type']}|{pkg['name']}|{pkg['version']}"


def _norm_cve(cve: dict) -> dict:
    """Return a normalised CVE record: id, severity, pkg, kev."""
    cid = cve.get("id") or cve.get("cve") or cve.get("vulnerability_id") or "?"
    sev = cve.get("severity") or cve.get("sev") or "?"
    pkg = cve.get("pkg") or cve.get("package") or ""
    kev = bool(cve.get("kev", False))
    return {
        "id": str(cid).upper(),
        "severity": str(sev).upper(),
        "pkg": str(pkg),
        "kev": kev,
    }


def _cve_key(cve: dict) -> str:
    """Stable identity for a CVE on a given package: CVE-ID|pkg."""
    return f"{cve['id']}|{cve['pkg']}"


def snapshot_inventory(packages: Iterable[dict], cves: Iterable[dict]) -> dict:
    """Build a point-in-time inventory snapshot.

    Returns:
        {
            "ts": ISO8601 UTC timestamp,
            "packages": [normalised package rows, sorted],
            "cves": [normalised CVE rows, sorted],
            "kev_count": count of CVEs flagged kev=True,
        }

    Input is read defensively: non-dict entries are dropped. No I/O.
    """
    norm_pkgs: list[dict] = []
    seen_pkg: set[str] = set()
    for p in packages or []:
        if not isinstance(p, dict):
            continue
        row = _norm_pkg(p)
        key = _pkg_key(row)
        if key in seen_pkg:
            continue
        seen_pkg.add(key)
        norm_pkgs.append(row)
    norm_pkgs.sort(key=_pkg_key)

    norm_cves: list[dict] = []
    seen_cve: set[str] = set()
    kev_count = 0
    for c in cves or []:
        if not isinstance(c, dict):
            continue
        row = _norm_cve(c)
        key = _cve_key(row)
        if key in seen_cve:
            continue
        seen_cve.add(key)
        norm_cves.append(row)
        if row["kev"]:
            kev_count += 1
    norm_cves.sort(key=_cve_key)

    return {
        "ts": _now_iso(),
        "packages": norm_pkgs,
        "cves": norm_cves,
        "kev_count": kev_count,
    }


def diff_inventory(prev: dict, curr: dict) -> dict:
    """Compute the drift from prev to curr.

    Returns:
        {
            "added_packages":   packages in curr but not prev,
            "removed_packages": packages in prev but not curr,
            "added_cves":       CVEs in curr but not prev,
            "removed_cves":     CVEs in prev but not curr,
            "new_kev":          KEV-flagged CVEs in added_cves,
        }

    Missing or empty prev is treated as an empty inventory — the first-ever
    snapshot therefore appears as fully "added" against a baseline of nothing.
    """
    prev = prev or {}
    curr = curr or {}
    prev_pkgs = {_pkg_key(p): p for p in prev.get("packages", []) if isinstance(p, dict)}
    curr_pkgs = {_pkg_key(p): p for p in curr.get("packages", []) if isinstance(p, dict)}
    prev_cves = {_cve_key(c): c for c in prev.get("cves", []) if isinstance(c, dict)}
    curr_cves = {_cve_key(c): c for c in curr.get("cves", []) if isinstance(c, dict)}

    added_packages = [curr_pkgs[k] for k in curr_pkgs.keys() - prev_pkgs.keys()]
    removed_packages = [prev_pkgs[k] for k in prev_pkgs.keys() - curr_pkgs.keys()]
    added_cves = [curr_cves[k] for k in curr_cves.keys() - prev_cves.keys()]
    removed_cves = [prev_cves[k] for k in prev_cves.keys() - curr_cves.keys()]
    new_kev = [c for c in added_cves if c.get("kev")]

    added_packages.sort(key=_pkg_key)
    removed_packages.sort(key=_pkg_key)
    added_cves.sort(key=_cve_key)
    removed_cves.sort(key=_cve_key)
    new_kev.sort(key=_cve_key)

    return {
        "added_packages": added_packages,
        "removed_packages": removed_packages,
        "added_cves": added_cves,
        "removed_cves": removed_cves,
        "new_kev": new_kev,
    }


_SLUG_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def host_slug(host: str) -> str:
    """Return a filesystem-safe slug for a host identifier.

    Keeps alnum, dot, underscore, dash. Rejects traversal attempts.
    """
    if not host or not isinstance(host, str):
        raise ValueError("host must be a non-empty string")
    cleaned = _SLUG_RE.sub("_", host).strip("._-")
    if not cleaned or ".." in cleaned:
        raise ValueError(f"Invalid host: {host!r}")
    return cleaned
