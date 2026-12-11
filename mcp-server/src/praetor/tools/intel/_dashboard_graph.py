"""Graph assembly: Praetor findings + endpoints + BloodHound AD oplog + assets.

Returns Cytoscape.js node/edge data used by the `/graph` page. The HTML + JS
are in `_dashboard_pages.py`; this module is pure data.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ._dashboard_io import (
    _NODE_COLOR,
    _SEV_COLOR,
    _findings_sorted,
    _read_json,
)


def _bh_edges_from_oplog(root: Path) -> list[dict[str, Any]]:
    """Reconstruct AD edges from `network/oplog.jsonl` entries ingest_bloodhound
    wrote. Each entry has tool=='bloodhound', user_context==principal,
    target==target, tags include 'bh:<kind>' and 'sev:<sev>', description holds
    the edge title, command the abuse recipe."""
    out: list[dict[str, Any]] = []
    path = root / "network" / "oplog.jsonl"
    if not path.exists():
        return out
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return out
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            e = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if (e.get("tool") or "").lower() != "bloodhound":
            continue
        tags = e.get("tags") or []
        kind = ""
        sev = ""
        for t in tags:
            if isinstance(t, str) and t.startswith("bh:"):
                kind = t[3:]
            elif isinstance(t, str) and t.startswith("sev:"):
                sev = t[4:]
        principal = str(e.get("user_context") or "").strip()
        target = str(e.get("target") or "").strip()
        if not principal or not target:
            continue
        out.append({
            "principal": principal,
            "target": target,
            "kind": kind or "edge",
            "severity": sev or "medium",
            "label": str(e.get("description") or kind or "edge"),
            "op_id": e.get("id") or "",
        })
    return out


def _node_type_for_ad(name: str) -> str:
    """Rough heuristic: BloodHound names like `BOB@CORP.LAB` are users,
    `WS01.CORP.LAB` with no @ is a computer, uppercase group names end in `S`
    (Domain Admins, Enterprise Admins). Falls back to 'user'."""
    n = (name or "").upper()
    if "DOMAIN ADMINS" in n or "ENTERPRISE ADMINS" in n or n.endswith(" ADMINS"):
        return "group"
    if " " in name:  # BloodHound group / template labels often contain spaces
        return "group"
    if name.endswith("$"):
        return "computer"
    if "@" in name:
        return "user"
    if "." in name and "@" not in name:
        return "computer"
    return "user"


def _build_graph(root: Path) -> dict[str, Any]:
    """Merge findings + endpoints + BH oplog edges + assets into Cytoscape elements."""
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def add_node(nid: str, label: str, ntype: str, **extra: Any) -> None:
        if nid in nodes:
            return
        color = _NODE_COLOR.get(ntype, "#64748B")
        if ntype == "finding":
            sev = str(extra.get("severity", "")).upper()
            color = _SEV_COLOR.get(sev, color)
        nodes[nid] = {
            "data": {"id": nid, "label": label, "type": ntype, "color": color, **extra}
        }

    # 1. Praetor findings + endpoints
    findings = _findings_sorted(root)
    for f in findings:
        fid = str(f.get("id") or "")
        if not fid:
            continue
        sev = str(f.get("severity", "")).upper()
        add_node(f"finding:{fid}", f"{sev} {fid}", "finding",
                 severity=sev, title=str(f.get("title", "")),
                 endpoint=str(f.get("endpoint", "")),
                 status=str(f.get("status", "")))
        ep = str(f.get("endpoint") or "").strip()
        if ep:
            add_node(f"endpoint:{ep}", ep, "endpoint", url=ep)
            edges.append({"data": {
                "id": f"aff:{fid}:{ep}",
                "source": f"finding:{fid}",
                "target": f"endpoint:{ep}",
                "label": "affects",
                "type": "affects",
            }})
        for other in (f.get("chain_with") or []):
            oid = str(other).strip()
            if oid:
                edges.append({"data": {
                    "id": f"chain:{fid}:{oid}",
                    "source": f"finding:{fid}",
                    "target": f"finding:{oid}",
                    "label": "chains_to",
                    "type": "chains_to",
                }})

    # 2. BloodHound edges from oplog
    bh_edges = _bh_edges_from_oplog(root)
    for e in bh_edges:
        pn = e["principal"]
        tg = e["target"]
        add_node(f"ad:{pn}", pn, _node_type_for_ad(pn), ad=True)
        add_node(f"ad:{tg}", tg, _node_type_for_ad(tg), ad=True)
        edges.append({"data": {
            "id": f"bh:{e.get('op_id','')}:{pn}:{tg}:{e['kind']}",
            "source": f"ad:{pn}",
            "target": f"ad:{tg}",
            "label": e["kind"],
            "type": e["kind"],
            "severity": e.get("severity", ""),
            "op_id": e.get("op_id", ""),
        }})

    # 3. Endpoints inventory
    ep_data = _read_json(root / "endpoints.json", {})
    ep_list = ep_data.get("endpoints") if isinstance(ep_data, dict) else None
    if isinstance(ep_list, list):
        for ep in ep_list:
            if isinstance(ep, dict):
                url = str(ep.get("url") or ep.get("path") or "").strip()
            else:
                url = str(ep or "").strip()
            if url:
                add_node(f"endpoint:{url}", url, "endpoint", url=url)

    # 4. Assets
    assets_file = root / "network" / "_assets.json"
    assets_data = _read_json(assets_file, {})
    assets = assets_data.get("assets") if isinstance(assets_data, dict) else None
    if isinstance(assets, list):
        for a in assets:
            if isinstance(a, dict):
                aid = str(a.get("id") or a.get("host") or a.get("ip") or "").strip()
                label = str(a.get("label") or a.get("host") or aid)
            else:
                aid = str(a).strip()
                label = aid
            if not aid:
                continue
            add_node(f"asset:{aid}", label, "asset")
            for ep in (a.get("endpoints") if isinstance(a, dict) else []) or []:
                ep_url = str(ep).strip()
                if not ep_url:
                    continue
                add_node(f"endpoint:{ep_url}", ep_url, "endpoint", url=ep_url)
                edges.append({"data": {
                    "id": f"same:{aid}:{ep_url}",
                    "source": f"asset:{aid}",
                    "target": f"endpoint:{ep_url}",
                    "label": "same_endpoint",
                    "type": "same_endpoint",
                }})

    return {"nodes": list(nodes.values()), "edges": edges}
