"""Cytoscape style + layout configs, legend, and the two inline scripts that
drive the engagement page (graph interaction + human-review autosave/export).
Kept together because they share the dark palette and the same escaping rules.
"""

from __future__ import annotations

import json

from ._engagement_io import _slug


_TAB_CSS = """
.tabs{position:sticky;top:0;z-index:20;display:flex;flex-wrap:wrap;gap:6px;
  background:#0b0f14;border-bottom:1px solid var(--line);padding:10px 0 8px;margin-bottom:18px}
.tab{background:#161b22;color:var(--muted);border:1px solid var(--line);border-radius:6px;
  padding:7px 15px;font-size:.92em;cursor:pointer;font-family:inherit}
.tab:hover{color:var(--fg);border-color:var(--accent)}
.tab.active{color:#fff;background:var(--accent);border-color:var(--accent)}
.panel{display:none}
.panel.active{display:block}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:.78em;
  font-weight:600;border:1px solid var(--line);white-space:nowrap}
.sev-crit{background:#3a1216;color:#ff8894;border-color:var(--crit)}
.sev-high{background:#3a2410;color:#ffb066;border-color:#ff8c42}
.sev-med{background:#3a3410;color:#f2d06b;border-color:#f2c94c}
.sev-low{background:#0f2740;color:#79c0ff;border-color:var(--accent)}
.sev-unrated{background:#161b22;color:var(--muted)}
.ttp{background:#101f16;color:#7ee2a8;border-color:#2ea06a}
.card{border:1px solid var(--line);border-radius:8px;padding:14px 16px;margin:12px 0;background:#0d1117}
.card h3{margin:.1em 0 .5em}
.meta{color:var(--muted);font-size:.9em;margin:.2em 0}
.tbl-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:8px}
.ops td{font-size:.86em;vertical-align:top}
.ops code{white-space:pre-wrap;word-break:break-all}
.loot-yes{color:#7ee2a8}
.empty{color:var(--muted);font-style:italic;padding:18px 2px}
/* --- security graph canvas --- */
.graph-wrap{position:relative;width:100%;height:74vh;min-height:460px;border:1px solid var(--line);
  border-radius:10px;overflow:hidden;
  background:#070b10;
  background-image:linear-gradient(#0e1620 1px,transparent 1px),linear-gradient(90deg,#0e1620 1px,transparent 1px);
  background-size:34px 34px}
#cy{position:absolute;inset:0}
.gx{position:absolute;z-index:8;background:rgba(13,17,23,.92);border:1px solid var(--line);
  border-radius:8px;padding:10px 12px;font-size:.82em;backdrop-filter:blur(3px)}
.legend{top:12px;left:12px;max-width:190px}
.legend .row{display:flex;align-items:center;gap:7px;padding:2px 0;cursor:pointer;user-select:none}
.legend .row.off{opacity:.35}
.legend .dot{width:13px;height:13px;border-radius:4px;flex:0 0 auto;border:1px solid #0008}
.legend .dot.round{border-radius:50%}
.legend h4{margin:0 0 6px;font-size:.9em;color:#cdd9e5}
.detail{top:12px;right:12px;width:290px;max-width:66%;max-height:calc(74vh - 24px);overflow:auto;display:none}
.detail.show{display:block}
.detail h4{margin:0 0 6px;font-size:.98em;color:#cdd9e5;padding-right:18px}
.detail .k{color:var(--muted);font-size:.76em;text-transform:uppercase;letter-spacing:.4px;margin-top:8px}
.detail .v{color:var(--fg);font-size:.9em;word-break:break-word;white-space:pre-wrap}
.detail .close{position:absolute;top:8px;right:10px;cursor:pointer;color:var(--muted);font-size:1.1em}
.hint{bottom:12px;left:12px;color:var(--muted);font-size:.76em;background:none;border:none}
.cy-fail{padding:22px;color:#ff8894}
/* --- header count chips (intents/facts/findings/assets) --- */
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0 4px}
.chip{display:inline-flex;align-items:center;gap:7px;background:#0d1117;border:1px solid var(--line);
  border-radius:20px;padding:4px 13px;font-size:.84em;color:var(--muted)}
.chip b{color:#e6edf3;font-size:1.08em}
.chip .cdot{width:9px;height:9px;border-radius:50%;flex:0 0 auto}
.tab .cnt{color:var(--muted);font-size:.86em;margin-left:5px}
.tab.active .cnt{color:#dceaff}
/* --- graph layout toggle (Flow = dsh LR chain · Force = Wiz blob) --- */
.controls{bottom:12px;right:12px;display:flex;gap:4px;padding:5px}
.ctl-btn{background:#161b22;color:var(--muted);border:1px solid var(--line);border-radius:6px;
  padding:4px 12px;font-size:.8em;cursor:pointer;font-family:inherit}
.ctl-btn:hover{color:var(--fg);border-color:var(--accent)}
.ctl-btn.active{color:#fff;background:var(--accent);border-color:var(--accent)}
/* --- assets tab tree --- */
.asset-tree{list-style:none;padding-left:2px;line-height:1.9}
.asset-tree ul{list-style:none;padding-left:18px;border-left:1px solid var(--line);margin:2px 0 2px 5px}
.asset-tree li{padding:1px 0}
.asset-tree .atype{color:var(--muted);font-size:.82em;margin-left:7px}
.asset-tree .adot{display:inline-block;width:8px;height:8px;border-radius:2px;background:#1f9e8f;margin-right:7px}
"""

# Node palette by kind — deep navy canvas, Wiz-style typed nodes.
_STYLE = json.dumps([
    {"selector": "node", "style": {
        "label": "data(label)", "color": "#e6edf3", "font-size": 10, "font-family": "Segoe UI,Roboto,sans-serif",
        "text-valign": "center", "text-halign": "center", "text-wrap": "wrap", "text-max-width": 96,
        "width": 48, "height": 48, "border-width": 1.5, "border-color": "#0b0f14",
        "text-outline-width": 2, "text-outline-color": "#0b0f14"}},
    {"selector": 'node[kind="goal"]', "style": {
        "shape": "round-hexagon", "background-color": "#f2c94c", "color": "#1a1200",
        "text-outline-color": "#f2c94c", "width": 78, "height": 78, "font-size": 12, "font-weight": "bold"}},
    {"selector": 'node[kind="intent"]', "style": {
        "shape": "round-rectangle", "background-color": "#4aa3ff", "width": 66, "height": 40}},
    {"selector": 'node[kind="fact"]', "style": {
        "shape": "ellipse", "background-color": "#586b7d", "width": 40, "height": 40}},
    {"selector": 'node[kind="asset"]', "style": {
        "shape": "round-rectangle", "background-color": "#1f9e8f", "width": 64, "height": 42}},
    {"selector": 'node[kind="operation"]', "style": {
        "shape": "round-tag", "background-color": "#b48ead", "color": "#160a1a",
        "text-outline-color": "#b48ead", "width": 58, "height": 40}},
    {"selector": 'node[kind="finding"]', "style": {"shape": "diamond", "width": 58, "height": 58}},
    {"selector": 'node[sev="crit"]', "style": {"background-color": "#ff5c6c", "text-outline-color": "#3a1216"}},
    {"selector": 'node[sev="high"]', "style": {"background-color": "#ff8c42", "text-outline-color": "#3a2410"}},
    {"selector": 'node[sev="med"]', "style": {"background-color": "#f2c94c", "color": "#1a1200", "text-outline-color": "#f2c94c"}},
    {"selector": 'node[sev="low"]', "style": {"background-color": "#8b98a5", "text-outline-color": "#20262d"}},
    {"selector": 'node[sev="unrated"]', "style": {"background-color": "#6e7681"}},
    {"selector": "edge", "style": {
        "label": "data(label)", "font-size": 7, "color": "#8b98a5", "text-rotation": "autorotate",
        "text-outline-width": 2, "text-outline-color": "#0b0f14",
        "width": 1, "line-color": "#2c3742", "target-arrow-color": "#2c3742",
        "target-arrow-shape": "triangle", "arrow-scale": 0.7, "curve-style": "bezier"}},
    {"selector": "edge.op-edge", "style": {
        "line-color": "#5a3d63", "target-arrow-color": "#5a3d63", "line-style": "dashed"}},
    {"selector": "edge.path", "style": {
        "width": 3, "line-color": "#4aa3ff", "target-arrow-color": "#4aa3ff", "color": "#cdd9e5", "z-index": 20}},
    {"selector": "node.path", "style": {"border-width": 2.5, "border-color": "#4aa3ff"}},
    {"selector": ".faded", "style": {"opacity": 0.12, "text-opacity": 0.05}},
    {"selector": "node.sel", "style": {"border-width": 3, "border-color": "#fff"}},
])

_FCOSE = json.dumps({"name": "fcose", "quality": "proof", "animate": True, "animationDuration": 600,
                     "nodeSeparation": 90, "idealEdgeLength": 105, "nodeRepulsion": 8500,
                     "padding": 30, "randomize": True})

# Left-to-right hierarchical "exploration chain" — the dsh-pentest flow.png look
# (goal → intent → fact → finding reads as a pipeline, not a force blob).
_DAGRE = json.dumps({"name": "dagre", "rankDir": "LR", "nodeSep": 26, "rankSep": 70,
                     "edgeSep": 12, "animate": True, "animationDuration": 500,
                     "padding": 30, "fit": True})

_LEGEND_KINDS = [
    ("goal", "Goal", ""), ("intent", "Intent", ""), ("fact", "Fact", "round"),
    ("asset", "Asset", ""), ("finding", "Finding", ""), ("operation", "Operation", ""),
]
_LEGEND_COLORS = {"goal": "#f2c94c", "intent": "#4aa3ff", "fact": "#586b7d",
                  "asset": "#1f9e8f", "finding": "#ff5c6c", "operation": "#b48ead"}


def _legend_html() -> str:
    rows = []
    for kind, label, shp in _LEGEND_KINDS:
        rows.append(
            f'<div class="row" data-kind="{kind}">'
            f'<span class="dot {shp}" style="background:{_LEGEND_COLORS[kind]}"></span>{label}</div>')
    return ('<div class="gx legend"><h4>Node types</h4>' + "".join(rows)
            + '<div class="meta" style="margin-top:6px">click to filter</div></div>')


def _script(elements: list[dict]) -> str:
    # Embed graph data as JSON assigned to a var (labels are canvas text; the
    # detail panel uses textContent) — guard the </script> break-out sequence.
    data = json.dumps({"elements": elements}).replace("</", "<\\/")
    return f"""
<script>
(function(){{
  var GRAPH = {data};
  var STYLE = {_STYLE};
  var LAYOUT_FORCE = {_FCOSE};
  var LAYOUT_FLOW = {_DAGRE};
  var cy=null, hidden={{}}, currentLayout="flow";

  function layoutFor(name){{
    if(name==="force") return window.cytoscapeFcose ? LAYOUT_FORCE : {{name:"cose",animate:false}};
    if(window.cytoscapeDagre) return LAYOUT_FLOW;           // preferred LR flow
    if(window.cytoscapeFcose) return LAYOUT_FORCE;          // fallback: force
    return {{name:"breadthfirst",directed:true,spacingFactor:1.15,animate:true}};  // built-in
  }}
  function runLayout(name){{
    currentLayout=name;
    if(cy){{ cy.layout(layoutFor(name)).run(); }}
    document.querySelectorAll(".ctl-btn").forEach(function(b){{
      b.classList.toggle("active", b.dataset.layout===name); }});
  }}

  function fieldRows(d){{
    var rows=[];
    function add(k,v){{ if(v!==undefined&&v!==null&&v!=="") rows.push([k,v]); }}
    add("Type", d.kind);
    if(d.kind==="goal"){{ add("Target", d.label); add("Objective", d.objective); add("Authorization", d.authorization); }}
    else if(d.kind==="intent"){{ add("Intent", d.title); add("Status", d.status); }}
    else if(d.kind==="fact"){{ add("Observation", d.text); }}
    else if(d.kind==="asset"){{ add("Name", d.name); add("Asset type", d.atype); }}
    else if(d.kind==="finding"){{ add("Finding", d.finding_id); add("Title", d.title); add("Severity", d.severity);
        add("Proven by", d.proven_by); add("Affects", d.affects);
        if(d.steps&&d.steps.length) add("Steps", d.steps.map(function(s,i){{return (i+1)+". "+s;}}).join("\\n")); }}
    else if(d.kind==="operation"){{ add("Technique", (d.technique||"")+(d.technique_name?" — "+d.technique_name:""));
        add("Tactic", d.tactic); add("Tool", d.tool); add("Command", d.command); add("Target", d.target);
        add("Time", d.ts); if(d.rc!==null&&d.rc!==undefined) add("Return code", d.rc);
        if(d.loot&&d.loot.length) add("Loot", d.loot.join("\\n")); }}
    return rows;
  }}
  function showDetail(d){{
    var box=document.getElementById("detail");
    box.innerHTML="";
    var close=document.createElement("span"); close.className="close"; close.textContent="✕";
    close.onclick=function(){{ box.classList.remove("show"); if(cy) cy.$(".sel").removeClass("sel"); }};
    box.appendChild(close);
    var h=document.createElement("h4"); h.textContent=(d.label||d.id||d.kind); box.appendChild(h);
    fieldRows(d).forEach(function(r){{
      var k=document.createElement("div"); k.className="k"; k.textContent=r[0]; box.appendChild(k);
      var v=document.createElement("div"); v.className="v"; v.textContent=String(r[1]); box.appendChild(v);
    }});
    box.classList.add("show");
  }}
  function initGraph(){{
    var host=document.getElementById("cy");
    if(!window.cytoscape){{ host.innerHTML='<div class="cy-fail">Security graph unavailable: cytoscape.js failed to load from jsdelivr (offline?). Retry with network access.</div>'; return; }}
    if(window.cytoscapeFcose){{ try{{ cytoscape.use(window.cytoscapeFcose); }}catch(e){{}} }}
    if(window.cytoscapeDagre){{ try{{ cytoscape.use(window.cytoscapeDagre); }}catch(e){{}} }}
    cy=cytoscape({{ container:host, elements:GRAPH.elements, style:STYLE,
                    layout:layoutFor(currentLayout), wheelSensitivity:0.25 }});
    cy.on("tap","node",function(ev){{ cy.$(".sel").removeClass("sel"); ev.target.addClass("sel"); showDetail(ev.target.data()); }});
    cy.on("tap",function(ev){{ if(ev.target===cy){{ document.getElementById("detail").classList.remove("show"); cy.$(".sel").removeClass("sel"); }} }});
    cy.on("mouseover","node",function(ev){{ var n=ev.target; var keep=n.closedNeighborhood(); cy.elements().not(keep).addClass("faded"); }});
    cy.on("mouseout","node",function(){{ cy.elements().removeClass("faded"); }});
  }}
  function applyFilter(){{
    if(!cy) return;
    cy.batch(function(){{
      cy.nodes().forEach(function(n){{
        var off=hidden[n.data("kind")];
        n.style("display", off?"none":"element");
      }});
    }});
  }}
  function wireLegend(){{
    document.querySelectorAll(".legend .row").forEach(function(row){{
      row.addEventListener("click",function(){{
        var k=row.dataset.kind; hidden[k]=!hidden[k];
        row.classList.toggle("off", !!hidden[k]); applyFilter();
      }});
    }});
  }}
  function show(name){{
    document.querySelectorAll(".tab").forEach(function(t){{ t.classList.toggle("active", t.dataset.tab===name); }});
    document.querySelectorAll(".panel").forEach(function(p){{ p.classList.toggle("active", p.id==="panel-"+name); }});
    if(name==="graph"&&cy){{ setTimeout(function(){{ cy.resize(); cy.fit(null,40); }},30); }}
  }}
  document.addEventListener("DOMContentLoaded",function(){{
    document.querySelectorAll(".tab").forEach(function(t){{ t.addEventListener("click",function(){{ show(t.dataset.tab); }}); }});
    document.querySelectorAll(".ctl-btn").forEach(function(b){{ b.addEventListener("click",function(){{ runLayout(b.dataset.layout); }}); }});
    wireLegend();
    initGraph();  // graph is the default-active panel — its container is visible now.
    document.querySelectorAll(".ctl-btn").forEach(function(b){{ b.classList.toggle("active", b.dataset.layout===currentLayout); }});
  }});
}})();
</script>
"""


_REVIEW_CSS = """
.review-bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:4px 0 8px}
.review-bar input{background:#0d1117;color:var(--fg);border:1px solid var(--line);
  border-radius:6px;padding:6px 10px;font-family:inherit}
.review-bar button{background:var(--accent);color:#fff;border:1px solid var(--accent);
  border-radius:6px;padding:6px 14px;cursor:pointer;font-family:inherit}
#rv-notes{width:100%;min-height:52px;background:#0d1117;color:var(--fg);
  border:1px solid var(--line);border-radius:6px;padding:8px 10px;font-family:inherit;margin-bottom:6px}
.collab{display:flex;flex-direction:column;gap:6px;margin-top:10px;
  border-top:1px dashed var(--line);padding-top:10px}
.collab select{background:#0d1117;color:var(--fg);border:1px solid var(--line);
  border-radius:6px;padding:4px 8px;font-family:inherit}
.collab textarea{min-height:44px;background:#0d1117;color:var(--fg);
  border:1px solid var(--line);border-radius:6px;padding:7px 10px;font-family:inherit}
.prior{margin-top:8px}
.prior-row{border-left:2px solid var(--accent);padding:2px 0 2px 10px;margin:6px 0}
.rv-req{background:#0f2740;color:#79c0ff;border-color:var(--accent)}
"""


def _review_script(domain: str) -> str:
    # Pure static-file collaboration: drafts autosave to localStorage (per-browser),
    # Export review writes <domain>-review.json for import_engagement_review to read
    # back. No server, no network — guarded so private-mode storage failures no-op.
    key = json.dumps("praetor-review:" + domain)
    dom = json.dumps(domain)
    fname = json.dumps(_slug(domain) + "-review.json")
    return f"""
<script>
(function(){{
  var KEY={key};
  function load(){{ try{{ return JSON.parse(localStorage.getItem(KEY)||"{{}}"); }}catch(e){{ return {{}}; }} }}
  function put(o){{ try{{ localStorage.setItem(KEY, JSON.stringify(o)); }}catch(e){{}} }}
  function collect(){{
    var rv=document.getElementById("rv-reviewer"), nt=document.getElementById("rv-notes");
    var o={{domain:{dom}, reviewer:(rv?rv.value:"")||"", notes:(nt?nt.value:"")||"", reviews:{{}}}};
    document.querySelectorAll(".collab").forEach(function(c){{
      var s=c.querySelector(".rv-status"), m=c.querySelector(".rv-comment");
      var st=s?s.value:"", cm=m?m.value:"";
      if(st||cm) o.reviews[c.dataset.fid]={{status:st, comment:cm}};
    }});
    return o;
  }}
  function save(){{ put(collect()); }}
  function restore(){{
    var o=load();
    var rv=document.getElementById("rv-reviewer"); if(rv&&o.reviewer) rv.value=o.reviewer;
    var nt=document.getElementById("rv-notes"); if(nt&&o.notes) nt.value=o.notes;
    var r=o.reviews||{{}};
    document.querySelectorAll(".collab").forEach(function(c){{
      var e=r[c.dataset.fid]; if(!e) return;
      var s=c.querySelector(".rv-status"); if(s&&e.status) s.value=e.status;
      var m=c.querySelector(".rv-comment"); if(m&&e.comment) m.value=e.comment;
    }});
  }}
  function dl(){{
    save(); var o=collect(); o.generated=new Date().toISOString();
    var blob=new Blob([JSON.stringify(o,null,2)],{{type:"application/json"}});
    var a=document.createElement("a"); a.href=URL.createObjectURL(blob); a.download={fname};
    document.body.appendChild(a); a.click();
    setTimeout(function(){{ URL.revokeObjectURL(a.href); a.remove(); }},0);
  }}
  document.addEventListener("DOMContentLoaded",function(){{
    restore();
    document.addEventListener("input",function(ev){{
      var t=ev.target;
      if((t.closest&&t.closest(".collab"))||t.id==="rv-reviewer"||t.id==="rv-notes") save();
    }});
    var b=document.getElementById("rv-export"); if(b) b.addEventListener("click",dl);
  }});
}})();
</script>
"""
