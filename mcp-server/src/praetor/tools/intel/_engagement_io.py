"""Engagement-view helpers: escaping, severity badges, graph node lookup, and
prior-review load. Pulled out of `_engagement_html.py` so the element/panel/
script modules share one copy and the top-level file stays small.
"""

from __future__ import annotations

import html
import json

from . import _engagement as E


_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unrated": 5, "": 5}
_SEV_CLASS = {"critical": "crit", "high": "high", "medium": "med", "low": "low"}

_GOAL = E.GOAL_ID


def _esc(v) -> str:
    return html.escape(str(v if v is not None else ""), quote=True)


def _trunc(s: str, n: int = 240) -> str:
    s = s or ""
    return s if len(s) <= n else s[:n] + " …"


def _sev_badge(sev: str) -> str:
    s = (sev or "").lower()
    cls = _SEV_CLASS.get(s, "unrated")
    return f'<span class="badge sev-{cls}">{_esc((sev or "unrated").upper())}</span>'


def _node(graph: dict, nid: str) -> dict | None:
    if nid == _GOAL:
        return graph.get("goal")
    return graph.get("nodes", {}).get(nid)


def _match_asset(target: str, assets: list[dict]) -> str | None:
    """The asset an operation acted on — target host/name matched either way."""
    t = (target or "").strip().lower()
    if not t:
        return None
    for a in assets:
        name = (a.get("name") or "").strip().lower()
        if name and (name in t or t in name):
            return a["id"]
    return None


def _slug(domain: str) -> str:
    return "".join(c if c.isalnum() or c in ".-_" else "_" for c in domain) or "target"


def _load_prior_reviews(domain: str) -> dict:
    """{finding_id: [collab entries]} from findings.json — prior human reviews
    the agent already imported, shown read-only so the human sees past rounds."""
    try:
        from ._internals import _intel_path
        p = _intel_path(domain) / "findings.json"
        if not p.exists():
            return {}
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    items = data if isinstance(data, list) else data.get("findings", [])
    out: dict[str, list] = {}
    for f in items:
        if isinstance(f, dict):
            fid = str(f.get("finding_id") or f.get("id") or "")
            col = f.get("collab")
            if fid and isinstance(col, list) and col:
                out[fid] = col
    return out
