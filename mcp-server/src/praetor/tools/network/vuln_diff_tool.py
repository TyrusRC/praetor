"""MCP tools: per-host SBOM + CVE snapshot and differential tracker.

`snapshot_host_inventory` builds a point-in-time inventory for one host and
writes it under `.burp-intel/<domain>/hosts/<host-slug>/sbom-<ts>.json`. The
SBOM source can be pre-parsed data, a syft/grype JSON path, or a live syft
run on the host target. Writes are atomic.

`diff_host_inventory` loads the two most recent snapshots for a host and
returns the drift plus a candidate finding list: every new CVE is a lead, and
every new KEV CVE escalates to a MEDIUM candidate for the operator to assess.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from praetor.tools.notes._helpers import atomic_write_json
from praetor.tools.workspace import ensure_workspace

from ._store import _domain_root
from ._vuln_diff import (
    diff_inventory,
    host_slug,
    snapshot_inventory,
)


def _hosts_dir(domain: str, host: str) -> Path:
    slug = host_slug(host)
    root = _domain_root(domain)
    return root / "hosts" / slug


def _list_snapshots(host_dir: Path) -> list[Path]:
    if not host_dir.exists():
        return []
    snaps = sorted(host_dir.glob("sbom-*.json"))
    return snaps


def _parse_syft_json(raw: dict) -> tuple[list[dict], list[dict]]:
    """Extract (packages, cves) from a syft-shaped JSON document.

    syft only emits an SBOM, not vulnerabilities — CVEs always come back empty
    for pure syft input. grype input populates CVEs.
    """
    pkgs: list[dict] = []
    for a in raw.get("artifacts", []) or raw.get("components", []) or []:
        if not isinstance(a, dict):
            continue
        pkgs.append({
            "name": a.get("name"),
            "version": a.get("version"),
            "type": a.get("type") or a.get("purl_type"),
        })
    return pkgs, []


def _parse_grype_json(raw: dict) -> tuple[list[dict], list[dict]]:
    """Extract (packages, cves) from a grype-shaped JSON document."""
    pkgs: list[dict] = []
    cves: list[dict] = []
    for m in raw.get("matches", []) or []:
        if not isinstance(m, dict):
            continue
        a = m.get("artifact", {}) or {}
        v = m.get("vulnerability", {}) or {}
        pkg_name = a.get("name") or "?"
        pkg_ver = a.get("version") or "?"
        pkgs.append({
            "name": pkg_name,
            "version": pkg_ver,
            "type": a.get("type") or "?",
        })
        cves.append({
            "id": v.get("id"),
            "severity": v.get("severity"),
            "pkg": f"{pkg_name}@{pkg_ver}",
            "kev": bool(v.get("kev") or v.get("knownExploited")),
        })
    return pkgs, cves


def register(mcp: FastMCP) -> None:
    @mcp.tool()
    async def snapshot_host_inventory(
        host: str,
        domain: str,
        sbom_source: str = "syft",
        sbom_json_path: str = "",
        packages_inline: list | None = None,
        cves_inline: list | None = None,
    ) -> str:
        """Capture a per-host SBOM + CVE snapshot and persist it.

        Args:
            host: Host identifier (IP, hostname, or container tag).
            domain: Engagement domain (the workspace root).
            sbom_source: Where package data comes from. One of
                `syft` (default), `grype`, `inline`.
            sbom_json_path: Path to a pre-existing syft/grype JSON file.
                When set, the tool reads this file instead of calling the
                scanner. Required unless `sbom_source='inline'`.
            packages_inline: Pre-parsed package list (for inline mode).
            cves_inline: Pre-parsed CVE list (for inline mode).

        Snapshot lands at `.burp-intel/<domain>/hosts/<slug>/sbom-<ts>.json`.
        The write is atomic (POSIX rename) so a concurrent diff cannot read a
        half-written file.
        """
        if sbom_source not in {"syft", "grype", "inline"}:
            return (
                "Error: sbom_source must be one of 'syft', 'grype', 'inline' "
                f"(got {sbom_source!r})."
            )

        packages: list[dict] = []
        cves: list[dict] = []

        if sbom_source == "inline":
            packages = list(packages_inline or [])
            cves = list(cves_inline or [])
        else:
            if not sbom_json_path:
                return (
                    f"Error: sbom_json_path is required when sbom_source="
                    f"{sbom_source!r}."
                )
            src = Path(sbom_json_path)
            if not src.exists():
                return f"Error: sbom_json_path does not exist: {sbom_json_path!r}."
            try:
                raw = json.loads(src.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                return f"Error: failed to read SBOM JSON: {exc}"
            if sbom_source == "syft":
                packages, cves = _parse_syft_json(raw)
            else:
                packages, cves = _parse_grype_json(raw)

        snap = snapshot_inventory(packages, cves)
        snap["host"] = host
        snap["source"] = sbom_source

        ensure_workspace(domain)
        host_dir = _hosts_dir(domain, host)
        host_dir.mkdir(parents=True, exist_ok=True)

        # Microsecond precision — back-to-back snapshots must not collide.
        ts_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        out = host_dir / f"sbom-{ts_tag}.json"
        atomic_write_json(out, snap, prefix=".sbom-")

        return (
            f"Snapshot written: {out}\n"
            f"  host={host}  source={sbom_source}\n"
            f"  packages={len(snap['packages'])}  cves={len(snap['cves'])}  "
            f"kev={snap['kev_count']}"
        )

    @mcp.tool()
    async def diff_host_inventory(host: str, domain: str) -> str:
        """Diff the two most recent SBOM snapshots for a host.

        Args:
            host: Host identifier used on a prior `snapshot_host_inventory`.
            domain: Engagement domain.

        Returns a short human-readable summary. The structured diff — including
        the candidate finding list — is also stored at
        `.burp-intel/<domain>/hosts/<slug>/diff-latest.json`.

        Candidate findings:
          - Every added CVE is a LEAD.
          - Every added KEV CVE is a MEDIUM candidate for operator assess.
        Candidates are LEADS, not findings; the operator still runs the
        save-finding pipeline (verify -> assess_finding -> save_finding).
        """
        host_dir = _hosts_dir(domain, host)
        snaps = _list_snapshots(host_dir)
        if not snaps:
            return (
                f"No snapshots for host={host} on domain={domain}. "
                "Call snapshot_host_inventory first."
            )
        if len(snaps) == 1:
            curr = json.loads(snaps[-1].read_text(encoding="utf-8"))
            diff = diff_inventory({}, curr)
            return (
                f"Baseline only (1 snapshot) for host={host}.\n"
                f"  packages={len(curr.get('packages', []))}  "
                f"cves={len(curr.get('cves', []))}  "
                f"kev={curr.get('kev_count', 0)}\n"
                f"Take a second snapshot later to see drift."
            )

        prev = json.loads(snaps[-2].read_text(encoding="utf-8"))
        curr = json.loads(snaps[-1].read_text(encoding="utf-8"))
        diff = diff_inventory(prev, curr)

        candidates: list[dict] = []
        for cve in diff["added_cves"]:
            candidates.append({
                "cve": cve["id"],
                "pkg": cve["pkg"],
                "severity": cve["severity"],
                "kev": cve["kev"],
                "candidate_tier": "MEDIUM" if cve["kev"] else "LEAD",
            })

        diff_doc = {
            "host": host,
            "prev_ts": prev.get("ts"),
            "curr_ts": curr.get("ts"),
            "diff": diff,
            "candidate_findings": candidates,
        }
        out = host_dir / "diff-latest.json"
        atomic_write_json(out, diff_doc, prefix=".diff-")

        return (
            f"Diff written: {out}\n"
            f"  host={host}\n"
            f"  +packages={len(diff['added_packages'])}  "
            f"-packages={len(diff['removed_packages'])}\n"
            f"  +cves={len(diff['added_cves'])}  "
            f"-cves={len(diff['removed_cves'])}  "
            f"new_kev={len(diff['new_kev'])}\n"
            f"  candidates={len(candidates)}"
        )
