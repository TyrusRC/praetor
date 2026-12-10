"""Lightweight localhost dashboard for `.burp-intel/<domain>/`.

Replaces the Ghostwriter sync hub and the BloodHound CE UI with a zero-dep
HTTP view of the engagement workspace:

  /                 dark-theme index — findings worst-first + oplog tail + link
  /graph            BloodHound-style Cytoscape.js attack graph (CDN pinned)
  /graph/data.json  merged nodes/edges (findings + endpoints + AD oplog + assets)
  /findings.json    raw findings store for debugging
  /oplog.jsonl      last 200 operator-log lines
  /health           liveness probe

Served from a daemon ThreadingHTTPServer on 127.0.0.1 so the MCP stays
responsive. One server per domain; re-invocation restarts it idempotently.
Bind host defaults to 127.0.0.1 — never 0.0.0.0.
"""

from __future__ import annotations

import html
import json
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from ._pipeline import PIPELINE_STAGES, tech_coverage_gaps


# domain -> {"server": ThreadingHTTPServer, "thread": Thread, "url": str, "root": Path, "port": int}
_SERVERS: dict[str, dict[str, Any]] = {}
_LOCK = threading.Lock()

_CYTOSCAPE_CDN = "https://cdnjs.cloudflare.com/ajax/libs/cytoscape/3.30.2/cytoscape.min.js"


def _domain_root(domain: str) -> Path:
    return Path.cwd() / ".burp-intel" / domain


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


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


def _current_phase(root: Path) -> str:
    """Read the latest checkpoint.phase. Empty string when absent."""
    data = _read_json(root / "checkpoint.json", {})
    if not isinstance(data, dict):
        return ""
    return str(data.get("phase") or "").strip().lower()


def _render_progress_bar(phase: str) -> str:
    """Pipeline progress bar HTML. Stages up to and including `phase` are marked
    done; later stages are pending."""
    e = html.escape
    try:
        idx = PIPELINE_STAGES.index(phase)
    except ValueError:
        idx = -1
    cells: list[str] = []
    for i, stage in enumerate(PIPELINE_STAGES):
        state = "done" if i <= idx and idx >= 0 else "pending"
        cells.append(
            f"<div class='stage stage-{state}' title='{e(stage)}'>"
            f"<span class='stage-num'>{i + 1}</span>"
            f"<span class='stage-name'>{e(stage)}</span>"
            "</div>"
        )
    label = e(phase) if phase else "(no checkpoint)"
    return (
        f"<div class='progress-wrap'><div class='progress-label'>Pipeline: "
        f"<strong>{label}</strong></div><div class='progress-bar'>"
        + "".join(cells) + "</div></div>"
    )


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


def _render_tech_gap_panel(root: Path) -> str:
    fp = _read_json(root / "fingerprint.json", {})
    if not isinstance(fp, dict):
        fp = {}
    probed = _probed_tools_from_activity(root)
    gaps = tech_coverage_gaps(fp, probed_tools=probed)
    e = html.escape
    if not gaps:
        return "<h2>Tech stack coverage gaps</h2><p>(no gaps — every detected tech has a matching probe run)</p>"
    rows = "".join(
        f"<tr><td><code>{e(g['tech'])}</code></td>"
        f"<td><code>{e(g['recommended_tool'])}</code></td></tr>"
        for g in gaps
    )
    return (
        f"<h2>Tech stack coverage gaps ({len(gaps)})</h2>"
        "<table><tr><th>tech</th><th>recommended tool</th></tr>"
        + rows + "</table>"
    )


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


def _render_kb_proposals_panel(root: Path) -> str:
    files = _kb_proposal_files(root)
    e = html.escape
    if not files:
        return "<h2>KB proposals</h2><p>(none queued)</p>"
    rows = "".join(
        f"<tr><td><code>{e(p.name)}</code></td>"
        f"<td><code>{e(str(p))}</code></td></tr>"
        for p in files[:20]
    )
    return (
        f"<h2>KB proposals ({len(files)})</h2>"
        "<table><tr><th>file</th><th>path</th></tr>"
        + rows + "</table>"
    )


def _activity_tail_lines(root: Path, n: int = 20) -> list[str]:
    path = root / "_activity.jsonl"
    if not path.exists():
        return []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    return [ln for ln in lines if ln.strip()][-n:]


def _render_index(domain: str, root: Path) -> bytes:
    findings = _findings_sorted(root)
    oplog = _oplog_tail(root, 50)
    e = html.escape
    rows: list[str] = []
    for f in findings:
        sev = e(str(f.get("severity", "")).upper())
        rows.append(
            "<tr>"
            f"<td><code>{e(str(f.get('id', '')))}</code></td>"
            f"<td class='sev-{sev}'>{sev}</td>"
            f"<td>{e(str(f.get('title', '')))}</td>"
            f"<td><code>{e(str(f.get('endpoint', '')))}</code></td>"
            f"<td>{e(str(f.get('status', '')))}</td>"
            "</tr>"
        )
    op_rows: list[str] = []
    for entry in oplog:
        ident = entry.get("id") or entry.get("ts") or entry.get("time") or ""
        tool = entry.get("tool") or entry.get("name") or ""
        detail = (entry.get("command") or entry.get("description")
                  or entry.get("summary") or entry.get("raw") or "")
        op_rows.append(
            "<tr>"
            f"<td><code>{e(str(ident))}</code></td>"
            f"<td>{e(str(tool))}</td>"
            f"<td><code>{e(str(detail))[:300]}</code></td>"
            "</tr>"
        )
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>Praetor — {e(domain)}</title>"
        "<style>"
        "body{font-family:system-ui,sans-serif;margin:1.5rem;max-width:1100px;"
        "background:#0f172a;color:#e2e8f0}"
        "a{color:#38bdf8}"
        "table{border-collapse:collapse;width:100%;background:#1e293b}"
        "th,td{padding:4px 8px;border-bottom:1px solid #334155;text-align:left}"
        "th{background:#1e293b;color:#94a3b8}"
        "h1,h2{color:#f1f5f9}h2{margin-top:2rem}"
        ".sev-CRITICAL{color:#f87171;font-weight:600}"
        ".sev-HIGH{color:#fb923c;font-weight:600}"
        ".sev-MEDIUM{color:#fbbf24}"
        ".sev-LOW{color:#94a3b8}"
        "code{font-size:0.9em;color:#cbd5e1}"
        ".btn{display:inline-block;background:#0ea5e9;color:#0f172a;padding:8px 14px;"
        "border-radius:6px;text-decoration:none;font-weight:600;margin-right:8px}"
        ".btn:hover{background:#38bdf8}"
        ".progress-wrap{margin:1rem 0}"
        ".progress-label{color:#94a3b8;font-size:13px;margin-bottom:6px}"
        ".progress-bar{display:flex;gap:4px;flex-wrap:wrap}"
        ".stage{flex:1;min-width:80px;padding:6px 8px;border-radius:4px;"
        "text-align:center;font-size:12px;border:1px solid #334155}"
        ".stage-done{background:#065f46;color:#d1fae5;border-color:#10b981}"
        ".stage-pending{background:#1e293b;color:#64748b}"
        ".stage-num{display:block;font-weight:600}"
        ".stage-name{display:block;font-size:11px}"
        "#activity-tail{background:#0b1220;color:#cbd5e1;padding:8px;"
        "max-height:280px;overflow:auto;font-size:11px;white-space:pre-wrap;"
        "border:1px solid #334155;border-radius:4px}"
        "</style></head><body>"
        f"<h1>Praetor — {e(domain)}</h1>"
        + _render_progress_bar(_current_phase(root))
        + "<p>"
        "<a class='btn' href='/graph'>Attack Graph &rarr;</a>"
        "<a class='btn' href='/findings.json'>findings.json</a>"
        "<a class='btn' href='/oplog.jsonl'>oplog.jsonl</a>"
        "<a class='btn' href='/health'>health</a>"
        "</p>"
        f"<h2>Findings ({len(findings)})</h2>"
        + (
            "<table><tr><th>id</th><th>sev</th><th>title</th>"
            "<th>endpoint</th><th>status</th></tr>" + "".join(rows) + "</table>"
            if rows else "<p>(no findings yet)</p>"
        )
        + f"<h2>Operator log — last {len(oplog)}</h2>"
        + (
            "<table><tr><th>id / time</th><th>tool</th><th>detail</th></tr>"
            + "".join(op_rows) + "</table>"
            if op_rows else "<p>(operator log empty)</p>"
        )
        + _render_tech_gap_panel(root)
        + _render_kb_proposals_panel(root)
        + "<h2>Activity tail (live)</h2>"
        + f"<pre id='activity-tail'>{e(chr(10).join(_activity_tail_lines(root)))}</pre>"
        + "<script>"
        "async function refreshActivity(){"
        "try{const r=await fetch('/activity-tail?domain="
        + e(domain)
        + "',{cache:'no-store'});"
        "const t=await r.text();"
        "document.getElementById('activity-tail').textContent=t;"
        "}catch(e){}"
        "}setInterval(refreshActivity,5000);"
        "</script>"
        + "</body></html>"
    ).encode("utf-8")


def _render_graph_page(domain: str) -> bytes:
    """Cytoscape.js single-page view. No frameworks — vanilla JS, dark theme."""
    e = html.escape
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>Attack graph — {e(domain)}</title>"
        f"<script src='{_CYTOSCAPE_CDN}'></script>"
        "<style>"
        "html,body{margin:0;padding:0;height:100%;background:#0f172a;color:#e2e8f0;"
        "font-family:system-ui,sans-serif}"
        "#toolbar{position:fixed;top:0;left:0;right:0;padding:8px 12px;"
        "background:#1e293b;border-bottom:1px solid #334155;z-index:10;"
        "display:flex;flex-wrap:wrap;gap:10px;align-items:center}"
        "#toolbar a,#toolbar button{background:#0ea5e9;color:#0f172a;border:none;"
        "padding:6px 10px;border-radius:5px;cursor:pointer;text-decoration:none;"
        "font-weight:600;font-size:12px}"
        "#toolbar button:hover,#toolbar a:hover{background:#38bdf8}"
        "#filters label{margin-right:8px;font-size:12px;color:#cbd5e1}"
        "#graph-container{position:fixed;top:48px;bottom:0;left:0;right:320px;"
        "background:#0f172a}"
        "#side{position:fixed;top:48px;bottom:0;right:0;width:320px;"
        "background:#1e293b;border-left:1px solid #334155;padding:12px;"
        "overflow:auto;font-size:13px}"
        "#side h3{margin:0 0 8px 0;color:#f1f5f9}"
        "#legend{position:fixed;bottom:12px;left:12px;background:rgba(30,41,59,0.9);"
        "padding:8px 12px;border-radius:6px;font-size:11px;z-index:5}"
        "#legend span{display:inline-block;width:10px;height:10px;border-radius:50%;"
        "margin-right:4px;vertical-align:middle}"
        "#legend div{margin:2px 0}"
        "input[type=text]{background:#0f172a;color:#e2e8f0;border:1px solid #334155;"
        "padding:4px 6px;border-radius:4px;font-size:12px;width:120px}"
        "</style></head><body>"
        "<div id='toolbar'>"
        f"<strong>{e(domain)}</strong>"
        "<a href='/'>&larr; Index</a>"
        "<button onclick='doRefresh()'>Refresh</button>"
        "<button onclick='doFit()'>Fit</button>"
        "<span id='filters'></span>"
        "<span>Path:</span>"
        "<input id='pa' type='text' placeholder='from-id'>"
        "<input id='pb' type='text' placeholder='to-id'>"
        "<button onclick='doPath()'>Shortest</button>"
        "<button onclick='clearPath()'>Clear</button>"
        "</div>"
        "<div id='graph-container'></div>"
        "<div id='side'><h3>Selection</h3><div id='info'>Click a node.</div></div>"
        "<div id='legend'></div>"
        "<script>" + _GRAPH_JS + "</script>"
        "</body></html>"
    ).encode("utf-8")


_GRAPH_JS = r"""
const NODE_COLORS = {
  user:'#2B6CB0', computer:'#D97706', group:'#0F766E', domain:'#B91C1C',
  ou:'#475569', gpo:'#475569', endpoint:'#4F46E5', asset:'#0891B2',
  finding:'#DC2626'
};
const NODE_TYPES = Object.keys(NODE_COLORS);
const EDGE_TYPES = ['MemberOf','AdminTo','HasSession','GenericAll','GenericWrite',
  'WriteOwner','WriteDacl','AddMember','ForceChangePassword','AllowedToDelegate',
  'acl','dcsync','adcs_esc','trust','delegation',
  'exploits','chains_to','affects','same_endpoint'];
let cy = null;
let allElements = [];
const enabledNodes = new Set(NODE_TYPES);
const enabledEdges = new Set(EDGE_TYPES);

function buildLegend(){
  const el = document.getElementById('legend');
  el.innerHTML = '<strong>Nodes</strong>' +
    NODE_TYPES.map(t => `<div><span style="background:${NODE_COLORS[t]}"></span>${t}</div>`).join('');
}

function buildFilters(){
  const host = document.getElementById('filters');
  host.innerHTML = '';
  NODE_TYPES.forEach(t => {
    const id = 'f-n-'+t;
    host.insertAdjacentHTML('beforeend',
      `<label><input type="checkbox" id="${id}" checked> ${t}</label>`);
    document.getElementById(id).addEventListener('change', (ev) => {
      if (ev.target.checked) enabledNodes.add(t); else enabledNodes.delete(t);
      applyFilters();
    });
  });
}

function applyFilters(){
  if (!cy) return;
  cy.nodes().forEach(n => {
    const t = n.data('type');
    n.style('display', enabledNodes.has(t) ? 'element' : 'none');
  });
  cy.edges().forEach(e => {
    const t = e.data('type');
    const show = enabledEdges.has(t)
      && e.source().style('display') !== 'none'
      && e.target().style('display') !== 'none';
    e.style('display', show ? 'element' : 'none');
  });
}

function pickLayout(nNodes){
  if (nNodes < 60) return { name: 'cose', animate: false, nodeRepulsion: 8000, idealEdgeLength: 90 };
  return { name: 'concentric', animate: false,
    concentric: (n) => n.data('type') === 'domain' ? 10
      : n.data('type') === 'group' ? 7
      : n.data('type') === 'finding' ? 5
      : 1,
    levelWidth: () => 1, minNodeSpacing: 40 };
}

function render(data){
  const nodes = (data.nodes || []).map(n => ({ data: n.data || n }));
  const edges = (data.edges || []).map(e => ({ data: e.data || e }));
  allElements = nodes.concat(edges);
  if (cy) { cy.destroy(); cy = null; }
  cy = cytoscape({
    container: document.getElementById('graph-container'),
    elements: allElements,
    style: [
      { selector: 'node', style: {
          'background-color': 'data(color)',
          'label': 'data(label)',
          'color': '#e2e8f0',
          'font-size': 10,
          'text-outline-color': '#0f172a',
          'text-outline-width': 2,
          'width': 28, 'height': 28
      }},
      { selector: 'node[type="domain"]', style: { 'width': 48, 'height': 48 }},
      { selector: 'node[type="finding"]', style: { 'shape': 'diamond' }},
      { selector: 'node[type="endpoint"]', style: { 'shape': 'round-rectangle' }},
      { selector: 'edge', style: {
          'width': 1.4, 'line-color': '#64748B',
          'target-arrow-color': '#64748B', 'target-arrow-shape': 'triangle',
          'curve-style': 'bezier', 'label': 'data(label)',
          'font-size': 8, 'color': '#94a3b8',
          'text-background-color': '#0f172a', 'text-background-opacity': 0.8,
          'text-background-padding': 2
      }},
      { selector: 'edge[severity="critical"]', style: { 'line-color':'#ef4444', 'target-arrow-color':'#ef4444' }},
      { selector: 'edge[severity="high"]', style: { 'line-color':'#f97316', 'target-arrow-color':'#f97316' }},
      { selector: '.path', style: { 'line-color':'#38bdf8', 'target-arrow-color':'#38bdf8', 'width': 3, 'z-index': 99 }},
      { selector: 'node.path', style: { 'border-color': '#38bdf8', 'border-width': 3 }},
      { selector: ':selected', style: { 'border-color':'#facc15', 'border-width': 3 }}
    ],
    layout: pickLayout(nodes.length),
    wheelSensitivity: 0.2
  });
  cy.on('tap', 'node', (ev) => showInfo(ev.target.data()));
  applyFilters();
}

function showInfo(d){
  const info = document.getElementById('info');
  const rows = Object.entries(d).filter(([k]) => k !== 'color').map(
    ([k,v]) => `<div><strong>${k}:</strong> ${String(v).replace(/</g,'&lt;')}</div>`);
  info.innerHTML = rows.join('') || '(no data)';
}

function doFit(){ if (cy) cy.fit(null, 40); }

function clearPath(){
  if (!cy) return;
  cy.elements().removeClass('path');
}

function doPath(){
  if (!cy) return;
  const a = document.getElementById('pa').value.trim();
  const b = document.getElementById('pb').value.trim();
  const na = cy.getElementById(a), nb = cy.getElementById(b);
  if (!na || na.empty() || !nb || nb.empty()) {
    alert('Enter two node ids. Click a node to copy its id from the side panel.');
    return;
  }
  clearPath();
  // BFS over the current undirected visible graph.
  const visited = new Map(); visited.set(a, null);
  const queue = [a];
  while (queue.length) {
    const cur = queue.shift();
    if (cur === b) break;
    const node = cy.getElementById(cur);
    const neigh = node.neighborhood('node').filter(n => n.style('display') !== 'none');
    neigh.forEach(n => {
      const id = n.id();
      if (!visited.has(id)) { visited.set(id, cur); queue.push(id); }
    });
  }
  if (!visited.has(b)) { alert('No path.'); return; }
  const trail = [];
  for (let n = b; n !== null; n = visited.get(n)) trail.push(n);
  trail.reverse();
  for (let i = 0; i < trail.length; i++) {
    cy.getElementById(trail[i]).addClass('path');
    if (i > 0) {
      const edges = cy.getElementById(trail[i-1]).edgesWith(cy.getElementById(trail[i]));
      edges.addClass('path');
    }
  }
}

async function doRefresh(){
  let viewport = null;
  if (cy) viewport = { zoom: cy.zoom(), pan: cy.pan() };
  const res = await fetch('/graph/data.json', { cache: 'no-store' });
  const data = await res.json();
  render(data);
  if (viewport && cy) { cy.zoom(viewport.zoom); cy.pan(viewport.pan); }
}

buildLegend();
buildFilters();
doRefresh();
"""


def _make_handler(domain: str, root: Path):

    class _Handler(SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=str(root), **kw)

        def log_message(self, fmt, *args):
            return

        def _send(self, body: bytes, ctype: str, status: int = 200) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                self._send(_render_index(domain, root), "text/html; charset=utf-8")
                return
            if path == "/graph":
                self._send(_render_graph_page(domain), "text/html; charset=utf-8")
                return
            if path == "/graph/data.json":
                body = json.dumps(_build_graph(root)).encode("utf-8")
                self._send(body, "application/json")
                return
            if path == "/findings.json":
                data = _read_json(root / "findings.json", {"findings": []})
                self._send(json.dumps(data).encode("utf-8"), "application/json")
                return
            if path == "/oplog.jsonl":
                tail = _oplog_lines(root)[-200:]
                body = ("\n".join(tail) + ("\n" if tail else "")).encode("utf-8")
                self._send(body, "application/x-ndjson")
                return
            if path == "/activity-tail":
                # Query param `domain` is advisory; this handler is bound to one
                # domain root already. Allows the client to pass it for symmetry.
                tail = _activity_tail_lines(root, 20)
                self._send(("\n".join(tail)).encode("utf-8"),
                           "text/plain; charset=utf-8")
                return
            if path == "/health":
                entry = _SERVERS.get(domain, {})
                body = json.dumps({
                    "ok": True,
                    "domain": domain,
                    "port": entry.get("port", 0),
                }).encode("utf-8")
                self._send(body, "application/json")
                return
            if ".." in path:
                self.send_error(403, "forbidden")
                return
            return super().do_GET()

    return _Handler


def _stop_locked(domain: str) -> dict[str, Any]:
    entry = _SERVERS.pop(domain, None)
    if not entry:
        return {"status": "stopped", "domain": domain, "note": "not running"}
    try:
        entry["server"].shutdown()
        entry["server"].server_close()
    except OSError as e:
        return {"status": "error", "domain": domain, "error": str(e)}
    return {"status": "stopped", "domain": domain}


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def serve_dashboard(domain: str, port: int = 9090,
                              host: str = "127.0.0.1") -> dict:
        """Start a localhost HTTP dashboard for `.burp-intel/<domain>/`.

        Args:
            domain: engagement key.
            port: TCP port (default 9090).
            host: bind address; defaults to 127.0.0.1. Override only when you
                have an explicit reason — never bind 0.0.0.0 on an engagement.

        Returns:
            dict with the dashboard URL, root path, and status. Routes:
            `/` index, `/graph` Cytoscape.js attack graph, `/graph/data.json`
            merged nodes/edges, `/findings.json`, `/oplog.jsonl` (tail 200),
            `/health`.
        """
        root = _domain_root(domain)
        if not root.exists():
            return {"error": f"no .burp-intel/{domain} yet — run intel first"}
        with _LOCK:
            _stop_locked(domain)
            try:
                handler = _make_handler(domain, root)
                srv = ThreadingHTTPServer((host, int(port)), handler)
            except OSError as exc:
                return {"error": f"bind failed on {host}:{port}: {exc}"}
            thread = threading.Thread(target=srv.serve_forever,
                                      name=f"praetor-dash-{domain}", daemon=True)
            thread.start()
            url = f"http://{host}:{int(port)}/"
            _SERVERS[domain] = {"server": srv, "thread": thread, "url": url,
                                "root": root, "port": int(port)}
            return {"url": url, "domain": domain, "status": "running",
                    "root": str(root), "graph": f"{url}graph"}

    @mcp.tool()
    async def stop_dashboard(domain: str) -> dict:
        """Stop the dashboard for `domain` if one is running."""
        with _LOCK:
            return _stop_locked(domain)

    @mcp.tool()
    async def get_integration_urls(domain: str) -> dict:
        """One-call directory of the operator-facing URLs and files for a domain.

        Resolves the running `serve_dashboard` URL (if any), the static
        engagement-graph HTML, the latest report, and the raw stores
        (findings.json / oplog). Avoids five separate path lookups mid-session.
        """
        root = _domain_root(domain)
        if not root.exists():
            return {"error": f"no .burp-intel/{domain} yet — run intel first"}
        with _LOCK:
            live = _SERVERS.get(domain, {})
        reports = sorted((root / "reports").glob("*.html")) \
            if (root / "reports").exists() else []
        graphs = sorted(root.glob("engagement_graph*.html"))
        return {
            "domain": domain,
            "root": str(root),
            "dashboard": {"url": live.get("url"), "running": bool(live),
                          "graph": (live.get("url") + "graph") if live else None},
            "static_graph": str(graphs[-1]) if graphs else None,
            "latest_report": str(reports[-1]) if reports else None,
            "findings_json": str(root / "findings.json"),
            "operator_log": str(root / "_activity.jsonl"),
        }
