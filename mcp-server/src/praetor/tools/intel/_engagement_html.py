"""Tabbed engagement view — the self-contained HTML page builder.

`engagement_graph(domain, format='html')` calls `render_engagement_html` here.
The centerpiece is an INTERACTIVE cytoscape.js security graph with a layout
toggle: Flow (dagre left-to-right exploration chain — the dsh-pentest flow look,
default) or Force (fcose Wiz-Security-Graph blob). Both layouts + dagre come from
jsdelivr (the only external resources). OPERATIONS are included: every read_oplog
action becomes an ATT&CK-tagged node edged to the asset it acted on.

The header carries count chips (Intents · Facts · Findings · Assets · Operations).
Tabs: Security Graph (default) · Operations (oplog + loot timeline) · Findings(N) ·
Assets(N) (the asset tree) · Report. Reuses the dark theme + markdown renderer
from report/_html and the graph model / render_report from _engagement. UI is
English-only.

Graph node/edge data is embedded as JSON and rendered on a canvas by cytoscape
(labels are canvas text, not HTML — no injection). The detail panel builds its
rows with textContent, and every value in the HTML tabs is html.escape'd: oplog
commands, finding titles, asset names and targets carry attacker/target strings
and must never execute.

This module is the thin top-level renderer. The helpers live in sibling
`_engagement_*` modules:
  - `_engagement_io.py`       : escape / truncate / severity / prior-review load
  - `_engagement_elements.py` : attack-path walk + graph→cytoscape elements
  - `_engagement_panels.py`   : findings / operations / assets / chip HTML
  - `_engagement_script.py`   : CSS blocks, cytoscape style, inline scripts
"""

from __future__ import annotations

from praetor.tools.intel._checkpoint_logic import load_checkpoint_data
from praetor.tools.redteam._oplog import read_loot, read_oplog
from praetor.tools.report._html import _CSS_DARK, markdown_to_html

from . import _engagement as E
from ._engagement_elements import _build_elements
from ._engagement_io import _esc, _load_prior_reviews
from ._engagement_panels import (
    _assets_panel,
    _count_chips,
    _findings_panel,
    _operations_panel,
)
from ._engagement_script import (
    _REVIEW_CSS,
    _TAB_CSS,
    _legend_html,
    _review_script,
    _script,
)


# Reuse the dark theme palette, minus the now-unused .mermaid selectors — this
# view renders the graph with cytoscape, so those rules would be dead CSS.
_CSS_BASE = "\n".join(
    ln for ln in _CSS_DARK.splitlines() if not ln.lstrip().startswith(".mermaid"))


_TABS = (("graph", "Security Graph"), ("operations", "Operations"),
         ("findings", "Findings"), ("assets", "Assets"), ("report", "Report"))

_CDN = (
    '<script src="https://cdn.jsdelivr.net/npm/cytoscape@3/dist/cytoscape.min.js"></script>\n'
    '<script src="https://cdn.jsdelivr.net/npm/layout-base/layout-base.js"></script>\n'
    '<script src="https://cdn.jsdelivr.net/npm/cose-base/cose-base.js"></script>\n'
    '<script src="https://cdn.jsdelivr.net/npm/cytoscape-fcose@2/cytoscape-fcose.js"></script>\n'
    '<script src="https://cdn.jsdelivr.net/npm/dagre@0.8.5/dist/dagre.min.js"></script>\n'
    '<script src="https://cdn.jsdelivr.net/npm/cytoscape-dagre@2/cytoscape-dagre.js"></script>\n'
)


def render_engagement_html(domain: str, graph: dict) -> str:
    """A complete, self-contained tabbed engagement page (dark Wiz-style).

    Centerpiece: an interactive cytoscape.js security graph (goal → intent →
    fact → asset → finding + ATT&CK operation nodes from read_oplog). Secondary
    tabs: Operations (oplog + loot timeline), Findings, Report. cytoscape +
    cytoscape-fcose from jsdelivr are the only external resources.
    """
    g = graph.get("goal", {})
    oplog = read_oplog(domain)
    loot = read_loot(domain)
    elements = _build_elements(graph, oplog, loot)

    counts = {
        "intent": len(E._nodes_of(graph, "intent")),
        "fact": len(E._nodes_of(graph, "fact")),
        "finding": len(E._nodes_of(graph, "finding")),
        "asset": len(E._nodes_of(graph, "asset")),
        "operation": len(oplog),
    }

    graph_panel = (
        '<div class="graph-wrap">'
        '<div id="cy"></div>'
        + _legend_html()
        + '<div class="gx detail" id="detail"></div>'
        + '<div class="gx controls">'
          '<button class="ctl-btn" data-layout="flow">Flow</button>'
          '<button class="ctl-btn" data-layout="force">Force</button></div>'
        + '<div class="gx hint">Flow = exploration chain · Force = Wiz graph · '
          'drag to pan · scroll to zoom · click a node for detail</div>'
        + "</div>")
    panels = {
        "graph": graph_panel,
        "operations": _operations_panel(oplog, loot),
        "findings": _findings_panel(graph, _load_prior_reviews(domain)),
        "assets": _assets_panel(graph),
        "report": markdown_to_html(E.render_report(graph)),
    }
    # Tab labels carry counts (Findings(1) · Assets(3)); None = no count shown.
    tab_counts = {"operations": counts["operation"] or None,
                  "findings": counts["finding"], "assets": counts["asset"]}
    nav_parts = []
    for key, label in _TABS:
        c = tab_counts.get(key)
        cnt = f' <span class="cnt">({c})</span>' if c is not None else ""
        nav_parts.append(
            f'<button class="tab{" active" if key == "graph" else ""}" '
            f'data-tab="{key}">{label}{cnt}</button>')
    nav = "".join(nav_parts)
    testing_mode = load_checkpoint_data(domain).get("testing_mode") or "—"
    body = [f'<h1>{_esc(g.get("target") or domain)}</h1>',
            f'<div class="meta">Objective: {_esc(g.get("objective") or "—")} · '
            f'Authorization: {_esc(g.get("authorization") or "—")} · '
            f'Testing mode: {_esc(testing_mode)}</div>',
            _count_chips(counts),
            f'<div class="tabs">{nav}</div>']
    for key, _label in _TABS:
        active = " active" if key == "graph" else ""
        body.append(f'<div class="panel{active}" id="panel-{key}">\n{panels[key]}\n</div>')

    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{_esc('Engagement — ' + domain)}</title>\n"
        f"<style>{_CSS_BASE}{_TAB_CSS}{_REVIEW_CSS}</style>\n"
        f"{_CDN}"
        f"{_script(elements)}\n"
        f"{_review_script(domain)}\n"
        '</head>\n<body><div class="report">\n' + "\n".join(body) + "\n</div></body></html>\n"
    )
