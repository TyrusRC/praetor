"""MCP tool `emit_detection_pack` — blue-team detection bundle from findings + oplog.

Reads the per-domain findings and the shared operator log, maps each
offensive artefact to a candidate Sigma / Suricata / Falco rule, writes the
pack under `.burp-intel/<domain>/reports/detection-pack-<ts>/`, and returns
the structured bundle inline so the caller can hand it to a SIEM without a
second read.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from praetor.tools.defense.emit_detections import (
    finding_to_falco,
    finding_to_sigma,
    finding_to_suricata,
    oplog_entry_to_sigma,
)
from praetor.tools.intel._internals import _intel_path
from praetor.tools.oplog._store import read_entries
from praetor.tools.workspace import ensure_workspace


_VALID_FORMATS = {"all", "sigma", "suricata", "falco"}


def _dump_yaml(obj: Any, indent: int = 0) -> str:
    """Minimal YAML dumper for the dict shapes this module emits.

    Supports str/int/float/bool/None, lists of scalars and lists of dicts,
    and dicts keyed by strings — the exact subset the emit functions produce.
    Avoids a pyyaml dep (project rule: stdlib only for the MCP tools).
    """
    pad = " " * indent
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, (int, float)):
        return str(obj)
    if isinstance(obj, str):
        # Always quote — keeps regex / colons / leading dashes safe.
        safe = obj.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{safe}"'
    if isinstance(obj, list):
        if not obj:
            return "[]"
        lines = []
        for item in obj:
            if isinstance(item, dict):
                inner = _dump_yaml(item, indent + 2).lstrip()
                # Render dict items under "- " with the first key inline.
                first, _, rest = inner.partition("\n")
                lines.append(f"{pad}- {first}")
                if rest:
                    for line in rest.splitlines():
                        lines.append(f"{pad}  {line}")
            else:
                lines.append(f"{pad}- {_dump_yaml(item, 0)}")
        return "\n".join(lines)
    if isinstance(obj, dict):
        if not obj:
            return "{}"
        lines = []
        for k, v in obj.items():
            key = str(k)
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{key}:")
                lines.append(_dump_yaml(v, indent + 2))
            else:
                lines.append(f"{pad}{key}: {_dump_yaml(v, 0)}")
        return "\n".join(lines)
    return f'"{obj}"'


def _load_findings(domain: str) -> list[dict]:
    path = _intel_path(domain) / "findings.json"
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []
    return data.get("findings", []) or []


def build_detection_pack(domain: str, format: str = "all") -> dict[str, Any]:
    """Pure builder — no disk writes. Returns the structured pack."""
    fmt = (format or "all").strip().lower()
    if fmt not in _VALID_FORMATS:
        return {"error": f"format must be one of {sorted(_VALID_FORMATS)}"}

    findings = _load_findings(domain)
    try:
        oplog = read_entries(host=domain)
    except Exception:
        oplog = []

    sigma: list[dict] = []
    suricata: list[str] = []
    falco: list[dict] = []
    skipped = 0

    for f in findings:
        if fmt in {"all", "sigma"}:
            rule = finding_to_sigma(f)
            if rule is not None:
                sigma.append(rule)
            else:
                skipped += 1 if fmt == "sigma" else 0
        if fmt in {"all", "suricata"}:
            rule = finding_to_suricata(f)
            if rule is not None:
                suricata.append(rule)
        if fmt in {"all", "falco"}:
            rule = finding_to_falco(f)
            if rule is not None:
                falco.append(rule)

    if fmt in {"all", "sigma"}:
        for entry in oplog:
            rule = oplog_entry_to_sigma(entry)
            if rule is not None:
                sigma.append(rule)

    return {
        "domain": domain,
        "format": fmt,
        "sigma": sigma,
        "suricata": suricata,
        "falco": falco,
        "counts": {
            "findings": len(findings),
            "oplog_entries": len(oplog),
            "sigma": len(sigma),
            "suricata": len(suricata),
            "falco": len(falco),
            "skipped": skipped,
        },
    }


def write_detection_pack(domain: str, pack: dict[str, Any]) -> Path:
    """Write the pack under `.burp-intel/<domain>/reports/detection-pack-<ts>/`."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    paths = ensure_workspace(domain)
    out_dir = paths["reports"] / f"detection-pack-{ts}"
    out_dir.mkdir(parents=True, exist_ok=True)

    if pack.get("sigma"):
        sigma_text = "\n---\n".join(_dump_yaml(r) for r in pack["sigma"])
        (out_dir / "sigma.yml").write_text(sigma_text + "\n", encoding="utf-8")
    if pack.get("suricata"):
        (out_dir / "suricata.rules").write_text(
            "\n".join(pack["suricata"]) + "\n", encoding="utf-8")
    if pack.get("falco"):
        falco_text = "\n".join(_dump_yaml({"rules": pack["falco"]}).splitlines()) + "\n"
        (out_dir / "falco.yml").write_text(falco_text, encoding="utf-8")

    (out_dir / "pack.json").write_text(
        json.dumps(pack, indent=2), encoding="utf-8")
    return out_dir


def register(mcp: FastMCP):
    @mcp.tool()
    async def emit_detection_pack(domain: str, format: str = "all") -> dict:
        """Emit a blue-team detection pack (Sigma + Suricata + Falco) from findings + oplog.

        The pack maps each confirmed offensive artefact to one candidate
        detection. Sigma covers HTTP log streams, Suricata covers IDS wire
        traffic, Falco covers kernel syscalls on the exploited host. One
        finding may skip a family when the mapper has no useful shape for it
        (for example Falco skips XSS).

        Args:
            domain: Target domain. Reads `.burp-intel/<domain>/findings.json`
                and the shared operator log (filtered to this host).
            format: 'all' (default), 'sigma', 'suricata', or 'falco'.

        Writes the pack under
        `.burp-intel/<domain>/reports/detection-pack-<UTC>/`
        and returns the structured bundle + counts + output path.
        """
        pack = build_detection_pack(domain, format=format)
        if "error" in pack:
            return pack
        out_dir = write_detection_pack(domain, pack)
        pack["output_dir"] = str(out_dir)
        return pack
