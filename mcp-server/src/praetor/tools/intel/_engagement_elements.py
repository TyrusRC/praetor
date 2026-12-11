"""Cytoscape element builder for the engagement graph.

Walks the engagement model (goal / intent / fact / asset / finding) and the
operator log, producing the node+edge list the front-end graph consumes. The
`_attack_path` highlight marks goal→intent→finding→asset paths so the Wiz-style
"toxic combination" trail stands out.
"""

from __future__ import annotations

from praetor.tools.redteam._oplog import attack_for

from . import _engagement as E
from ._engagement_io import _GOAL, _SEV_CLASS, _match_asset, _trunc


def _attack_path(graph: dict) -> tuple[set, set]:
    """The goal→…→finding→asset paths (Wiz 'toxic-combination' highlight).

    Returns (node_ids, edge_pairs) to emphasise. Walks each finding back through
    its intent, following derived_from/yields hops up to the goal; cycle-guarded.
    """
    nodes = graph.get("nodes", {})
    hit_n: set = set()
    hit_e: set = set()
    for fn in E._nodes_of(graph, "finding"):
        hit_n.add(fn["id"])
        intent_id = fn.get("intent")
        hit_e.add((intent_id, fn["id"]))          # proves
        for a in fn.get("assets", []):
            hit_e.add((fn["id"], a))               # affects
            hit_n.add(a)
        cur = intent_id
        guard: set = set()
        while cur and cur in nodes and cur not in guard:
            guard.add(cur)
            hit_n.add(cur)
            parent = nodes[cur].get("parent")
            if parent == _GOAL:
                hit_e.add((_GOAL, cur))            # spawns
                hit_n.add(_GOAL)
                break
            if parent and parent in nodes:         # parent is a fact
                hit_e.add((parent, cur))           # derived_from
                hit_n.add(parent)
                fi = nodes[parent].get("intent")
                if fi:
                    hit_e.add((fi, parent))        # yields
                cur = fi
            else:
                break
    return hit_n, hit_e


def _build_elements(graph: dict, oplog: list[dict], loot: list[dict]) -> list[dict]:
    g = graph.get("goal", {})
    intents = {n["id"]: n for n in E._nodes_of(graph, "intent")}
    assets_l = E._nodes_of(graph, "asset")
    assets = {n["id"]: n for n in assets_l}
    hit_n, hit_e = _attack_path(graph)
    loot_by_op: dict[str, list[dict]] = {}
    for row in loot:
        loot_by_op.setdefault(row.get("oplog_id") or "", []).append(row)

    els: list[dict] = []

    def cls(nid: str) -> str:
        return "path" if nid in hit_n else ""

    # goal
    els.append({"data": {"id": _GOAL, "kind": "goal",
                         "label": g.get("target") or "goal",
                         "objective": g.get("objective", ""),
                         "authorization": g.get("authorization", "")},
                "classes": cls(_GOAL)})
    # intents
    for it in intents.values():
        els.append({"data": {"id": it["id"], "kind": "intent",
                             "label": _trunc(it.get("title", ""), 48),
                             "title": it.get("title", ""), "status": it.get("status", "")},
                    "classes": cls(it["id"])})
    # facts
    for f in E._nodes_of(graph, "fact"):
        els.append({"data": {"id": f["id"], "kind": "fact",
                             "label": _trunc(f.get("text", ""), 42),
                             "text": f.get("text", "")},
                    "classes": cls(f["id"])})
    # assets
    for a in assets_l:
        els.append({"data": {"id": a["id"], "kind": "asset",
                             "label": _trunc(a.get("name", ""), 40),
                             "name": a.get("name", ""), "atype": a.get("atype", "")},
                    "classes": cls(a["id"])})
    # findings (severity-tinted)
    for fn in E._nodes_of(graph, "finding"):
        sev = (fn.get("severity") or "").lower()
        it = intents.get(fn.get("intent"))
        aff = [assets[a]["name"] for a in fn.get("assets", []) if a in assets]
        els.append({"data": {"id": fn["id"], "kind": "finding",
                             "sev": _SEV_CLASS.get(sev, "unrated"),
                             "label": _trunc(fn.get("finding_id") or fn["id"], 24),
                             "finding_id": fn.get("finding_id", ""),
                             "title": fn.get("title", ""),
                             "severity": (fn.get("severity") or "unrated").upper(),
                             "proven_by": (it.get("title") if it else ""),
                             "affects": ", ".join(aff),
                             "steps": list(fn.get("repro") or [])},
                    "classes": "finding path"})
    # graph edges
    for e in graph.get("edges", []):
        pair = (e.get("from"), e.get("to"))
        els.append({"data": {"id": f'e-{e.get("from")}-{e.get("to")}-{e.get("type")}',
                             "source": e.get("from"), "target": e.get("to"),
                             "label": e.get("type", "")},
                    "classes": "path" if pair in hit_e else ""})

    # OPERATIONS — each oplog action a node, edged to the asset it acted on (else goal)
    for i, entry in enumerate(oplog):
        oid = entry.get("id") or f"op-{i+1}"
        tech = entry.get("technique") or ""
        name = entry.get("technique_name") or (attack_for(entry.get("tool", ""))[2] if tech else "")
        ts = entry.get("start") or entry.get("timestamp") or entry.get("ts") or entry.get("recorded") or ""
        lt = loot_by_op.get(entry.get("id") or "", [])
        loot_lbl = [f'{r.get("id","")}:{r.get("type") or r.get("loot_type") or "?"}' for r in lt]
        label = tech or (entry.get("tool") or oid)
        els.append({"data": {"id": oid, "kind": "operation",
                             "label": _trunc(str(label), 22),
                             "tool": entry.get("tool", ""),
                             "command": entry.get("command", ""),
                             "target": entry.get("target", ""),
                             "technique": tech, "technique_name": name,
                             "ts": ts, "rc": entry.get("returncode"),
                             "tactic": entry.get("tactic", ""),
                             "loot": loot_lbl}})
        anchor = _match_asset(entry.get("target", ""), assets_l) or _GOAL
        els.append({"data": {"id": f"e-{oid}-{anchor}", "source": oid, "target": anchor,
                             "label": "acts_on"}, "classes": "op-edge"})
    return els
