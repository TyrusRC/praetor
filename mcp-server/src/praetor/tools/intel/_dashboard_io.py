"""Dashboard data layer: workspace file reads.

Pulled out of `dashboard.py` so page/panel/graph modules can share these
primitives without importing the HTTP handler. Pure functions: no side effects
beyond disk reads, no HTML, no HTTP.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_SEV_COLOR = {
    "CRITICAL": "#7F1D1D",
    "HIGH": "#DC2626",
    "MEDIUM": "#F59E0B",
    "LOW": "#FBBF24",
}
_NODE_COLOR = {
    "user": "#2B6CB0",
    "computer": "#D97706",
    "group": "#0F766E",
    "domain": "#B91C1C",
    "ou": "#475569",
    "gpo": "#475569",
    "endpoint": "#4F46E5",
    "asset": "#0891B2",
    "finding": "#DC2626",  # default; overridden by severity below
}


def _domain_root(domain: str) -> Path:
    return Path.cwd() / ".burp-intel" / domain


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _findings_sorted(root: Path) -> list[dict[str, Any]]:
    data = _read_json(root / "findings.json", {"findings": []})
    items = data.get("findings") or []
    items.sort(key=lambda f: (_SEV_ORDER.get(str(f.get("severity", "")).upper(), 9),
                              str(f.get("id", ""))))
    return items


def _oplog_lines(root: Path) -> list[str]:
    """Return raw jsonl lines from both the network oplog and the activity log."""
    lines: list[str] = []
    for rel in ("network/oplog.jsonl", "_activity.jsonl"):
        p = root / rel
        if not p.exists():
            continue
        try:
            lines += p.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
    return lines


def _oplog_tail(root: Path, n: int = 50) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for ln in _oplog_lines(root)[-n:]:
        ln = ln.strip()
        if not ln:
            continue
        try:
            entries.append(json.loads(ln))
        except json.JSONDecodeError:
            entries.append({"raw": ln})
    return entries


def _activity_tail_lines(root: Path, n: int = 20) -> list[str]:
    path = root / "_activity.jsonl"
    if not path.exists():
        return []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    return [ln for ln in lines if ln.strip()][-n:]


def _probed_tools_from_activity(root: Path) -> set[str]:
    """Collect tool names seen in _activity.jsonl so the gap panel can hide
    techs whose recommended tool already ran."""
    out: set[str] = set()
    path = root / "_activity.jsonl"
    if not path.exists():
        return out
    try:
        for ln in path.read_text(encoding="utf-8").splitlines():
            ln = ln.strip()
            if not ln:
                continue
            try:
                entry = json.loads(ln)
            except json.JSONDecodeError:
                continue
            tool = entry.get("tool") or entry.get("name") or ""
            if tool:
                out.add(str(tool).lower())
    except OSError:
        return out
    return out


def _kb_proposal_files(root: Path) -> list[Path]:
    """List `.burp-intel/_kb_proposals/*.json` entries, newest first."""
    kb_dir = root.parent / "_kb_proposals"
    if not kb_dir.exists() or not kb_dir.is_dir():
        return []
    try:
        files = [p for p in kb_dir.glob("*.json") if p.is_file()]
    except OSError:
        return []
    files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return files


def _current_phase(root: Path) -> str:
    """Read the latest checkpoint.phase. Empty string when absent."""
    data = _read_json(root / "checkpoint.json", {})
    if not isinstance(data, dict):
        return ""
    return str(data.get("phase") or "").strip().lower()
