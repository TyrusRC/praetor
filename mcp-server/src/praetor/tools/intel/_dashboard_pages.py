"""Full HTML page renderers for the dashboard: index and graph.

Kept in one module because both share the dark theme and the CDN-pinned
Cytoscape setup, and a split between HTML and JS for one page costs more
indirection than it buys readability.
"""

from __future__ import annotations

import html
from pathlib import Path

from ._dashboard_io import (
    _activity_tail_lines,
    _current_phase,
    _findings_sorted,
    _oplog_tail,
)
from ._dashboard_panels import (
    _render_kb_proposals_panel,
    _render_progress_bar,
    _render_tech_gap_panel,
)


_CYTOSCAPE_CDN = "https://cdnjs.cloudflare.com/ajax/libs/cytoscape/3.30.2/cytoscape.min.js"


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
