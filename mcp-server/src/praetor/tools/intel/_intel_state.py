"""Intel delta-sync state helpers.

Lets `load_target_intel` return a stable ``intel_etag`` plus a
``next_since_ts`` hint so a long session can poll for just the delta
instead of re-reading the whole findings/endpoints/coverage set.

Pure helpers — no MCP tool registration. The intel tool imports and uses
them; tests exercise them directly.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path


def compute_findings_etag(path: Path) -> str:
    """Return a stable sha256 digest for a JSON file's mtime + size + count.

    Falls back to ``""`` when the file is missing or unreadable — callers
    treat an empty etag as "no state yet, re-read everything".
    """
    try:
        stat = path.stat()
    except OSError:
        return ""
    count = 0
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            for key in ("findings", "entries", "endpoints"):
                items = data.get(key)
                if isinstance(items, list):
                    count = len(items)
                    break
        elif isinstance(data, list):
            count = len(data)
    except (OSError, json.JSONDecodeError, TypeError):
        pass
    key = f"{int(stat.st_mtime * 1_000_000)}:{stat.st_size}:{count}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def latest_updated_ts(items: list[dict]) -> str:
    """Return the max `updated_at` / `last_updated` / `created` across items.

    Used as ``next_since_ts`` — the caller stores it and passes it back next
    time as ``since_ts=…`` to get only newer entries.
    """
    best = ""
    for item in items:
        for field in ("updated_at", "last_updated", "created"):
            v = item.get(field) if isinstance(item, dict) else None
            if v and isinstance(v, str) and v > best:
                best = v
    return best


def filter_since(items: list[dict], since_ts: str) -> list[dict]:
    """Return items whose updated/last_updated/created timestamp is > since_ts.

    An item without any timestamp is kept — the caller cannot distinguish
    whether such an item is older than ``since_ts`` or not, and dropping it
    would silently hide real state.
    """
    if not since_ts:
        return list(items)
    out: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        ts = (
            item.get("updated_at")
            or item.get("last_updated")
            or item.get("created")
            or ""
        )
        if not ts or not isinstance(ts, str) or ts > since_ts:
            out.append(item)
    return out


# Minimal projection for summary-only callers. Covers everything a Rule 20a
# recall needs to decide "which findings do I zoom in on?" without loading
# evidence / reproductions / poc_request / description.
SUMMARY_FINDING_FIELDS = (
    "id",
    "title",
    "severity",
    "status",
    "vuln_type",
    "endpoint",
    "updated_at",
    "last_updated",
)


def project_summary(items: list[dict], fields: tuple[str, ...] = SUMMARY_FINDING_FIELDS) -> list[dict]:
    """Keep only the listed fields of each dict. Unknown items pass through."""
    out: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            out.append(item)
            continue
        out.append({k: item.get(k) for k in fields if k in item})
    return out


def read_intel_state(domain_dir: Path) -> dict:
    """Load the ``.intel_state.json`` sidecar for a domain (or {})."""
    path = domain_dir / ".intel_state.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def write_intel_state(domain_dir: Path, state: dict) -> None:
    """Persist the ``.intel_state.json`` sidecar atomically.

    Silent on write failure — state is advisory, never load-blocking.
    """
    path = domain_dir / ".intel_state.json"
    tmp = path.with_suffix(path.suffix + ".tmp")
    try:
        domain_dir.mkdir(parents=True, exist_ok=True)
        tmp.write_text(
            json.dumps(state, sort_keys=True, ensure_ascii=False),
            encoding="utf-8",
        )
        os.replace(tmp, path)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


__all__ = [
    "SUMMARY_FINDING_FIELDS",
    "compute_findings_etag",
    "filter_since",
    "latest_updated_ts",
    "project_summary",
    "read_intel_state",
    "utcnow_iso",
    "write_intel_state",
]
