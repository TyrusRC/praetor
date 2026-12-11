"""HTML panels for the engagement view: findings, operations, assets, chips.

Each builder returns a self-contained HTML fragment that the top-level renderer
in `_engagement_html.py` drops into its tab layout.
"""

from __future__ import annotations

from praetor.tools.redteam._oplog import attack_for

from . import _engagement as E
from ._engagement_io import _SEV_ORDER, _esc, _sev_badge, _trunc


_RV_OPTIONS = (("", "— no change —"), ("confirmed", "confirm"),
               ("needs_more_evidence", "needs more evidence"),
               ("false_positive", "false positive"), ("wontfix", "won't fix"))


def _prior_reviews_html(entries: list) -> str:
    """Render human-review entries already imported into findings.json (read-only)."""
    rows = []
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        who = _esc(e.get("reviewer") or "operator")
        ts = _esc(e.get("ts") or e.get("imported_at") or "")
        st = e.get("status_requested")
        badge = f' <span class="badge rv-req">{_esc(st)}</span>' if st else ""
        comment = _esc(e.get("comment") or "")
        rows.append(f'<div class="prior-row"><b>{who}</b>{badge} '
                    f'<span class="meta">{ts}</span><div>{comment}</div></div>')
    return f'<div class="prior">{"".join(rows)}</div>' if rows else ""


def _findings_panel(graph: dict, prior: dict | None = None) -> str:
    prior = prior or {}
    intents = {n["id"]: n for n in E._nodes_of(graph, "intent")}
    assets = {n["id"]: n for n in E._nodes_of(graph, "asset")}
    findings = sorted(E._nodes_of(graph, "finding"),
                      key=lambda n: (_SEV_ORDER.get((n.get("severity") or "").lower(), 5), n["id"]))
    if not findings:
        return '<p class="empty">No findings linked to the graph yet — save_finding, then link_finding.</p>'
    # Review toolbar: the agent⇄human collaboration round-trip. The human triages
    # here, clicks Export review, then the agent runs import_engagement_review.
    opts = "".join(f'<option value="{v}">{_esc(lbl)}</option>' for v, lbl in _RV_OPTIONS)
    out = ['<div class="review-bar">'
           '<input id="rv-reviewer" placeholder="Your name">'
           '<button id="rv-export" type="button">Export review</button>'
           '<span class="meta">Triage autosaves in your browser. Export, then the agent '
           'runs <code>import_engagement_review</code> to read it back.</span></div>'
           '<textarea id="rv-notes" placeholder="Engagement notes for the agent (optional)…">'
           '</textarea>']
    for fn in findings:
        fid = fn.get("finding_id") or fn["id"]
        title = fn.get("title") or fid
        out.append('<div class="card">')
        out.append(f'<h3>{_sev_badge(fn.get("severity"))} '
                   f'<code>{_esc(fid)}</code> {_esc(title)}</h3>')
        it = intents.get(fn.get("intent"))
        if it:
            out.append(f'<div class="meta"><b>Proven by</b> {_esc(it["id"])} — {_esc(it["title"])}</div>')
        aff = [assets[a]["name"] for a in fn.get("assets", []) if a in assets]
        out.append(f'<div class="meta"><b>Affects</b> {_esc(", ".join(aff)) if aff else "—"}</div>')
        repro = fn.get("repro") or []
        if repro:
            steps = "".join(f"<li>{_esc(s)}</li>" for s in repro)
            out.append(f'<div class="meta"><b>Steps</b></div><ol>{steps}</ol>')
        out.append(_prior_reviews_html(prior.get(str(fid))))
        out.append(f'<div class="collab" data-fid="{_esc(fid)}">'
                   f'<label>Review <select class="rv-status">{opts}</select></label>'
                   '<textarea class="rv-comment" placeholder="Comment for the agent…"></textarea>'
                   '</div>')
        out.append("</div>")
    return "\n".join(out)


def _operations_panel(oplog: list[dict], loot: list[dict]) -> str:
    loot_by_op: dict[str, list[dict]] = {}
    for row in loot:
        loot_by_op.setdefault(row.get("oplog_id") or "", []).append(row)
    if not oplog and not loot:
        return ('<p class="empty">No operator-log actions recorded — the OPERATIONS timeline '
                'fills as network/AD/post-ex tools run (record_action / run_network_tool).</p>')
    out: list[str] = []
    if oplog:
        out.append('<div class="tbl-wrap"><table class="ops"><thead><tr>'
                   "<th>Time</th><th>ATT&amp;CK</th><th>Tool</th><th>Command</th>"
                   "<th>Target</th><th>RC</th><th>Loot</th></tr></thead><tbody>")
        for e in oplog:
            ts = e.get("start") or e.get("timestamp") or e.get("ts") or e.get("recorded") or ""
            tech = e.get("technique") or ""
            name = e.get("technique_name") or (attack_for(e.get("tool", ""))[2] if tech else "")
            ttp = (f'<span class="badge ttp">{_esc(tech)}{" · " + _esc(name) if name else ""}</span>'
                   if tech else '<span class="meta">—</span>')
            rc = e.get("returncode")
            ops_loot = loot_by_op.get(e.get("id") or "", [])
            loot_cell = (f'<span class="loot-yes">● {len(ops_loot)}</span>' if ops_loot
                         else '<span class="meta">—</span>')
            out.append(
                "<tr>"
                f"<td>{_esc(ts)}</td>"
                f"<td>{ttp}</td>"
                f"<td><code>{_esc(e.get('tool'))}</code></td>"
                f"<td><code>{_esc(_trunc(e.get('command') or ''))}</code></td>"
                f"<td>{_esc(e.get('target') or '—')}</td>"
                f"<td>{_esc(rc) if rc is not None else '—'}</td>"
                f"<td>{loot_cell}</td>"
                "</tr>")
        out.append("</tbody></table></div>")
    out.append("<h2>Loot</h2>")
    if loot:
        out.append('<div class="tbl-wrap"><table class="ops"><thead><tr>'
                   "<th>ID</th><th>Type</th><th>Source</th><th>Via</th><th>From op</th></tr>"
                   "</thead><tbody>")
        for row in loot:
            src = row.get("source_host") or row.get("source") or ""
            out.append(
                "<tr>"
                f"<td><code>{_esc(row.get('id'))}</code></td>"
                f"<td>{_esc(row.get('type') or row.get('loot_type') or '?')}</td>"
                f"<td>{_esc(src or '—')}</td>"
                f"<td>{_esc(row.get('obtained_via') or '—')}</td>"
                f"<td>{_esc(row.get('oplog_id') or '—')}</td>"
                "</tr>")
        out.append("</tbody></table></div>")
    else:
        out.append('<p class="empty">No loot captured.</p>')
    return "\n".join(out)


def _assets_panel(graph: dict) -> str:
    """The asset tree (Assets tab) — roots with nested children, type-tagged."""
    assets = E._nodes_of(graph, "asset")
    if not assets:
        return '<p class="empty">No assets recorded — record_asset(name, atype, parent).</p>'
    amap = {a["id"]: a for a in assets}
    children: dict[str, list[dict]] = {}
    roots: list[dict] = []
    for a in assets:
        p = a.get("parent")
        if p and p in amap:
            children.setdefault(p, []).append(a)
        else:
            roots.append(a)

    def render(a: dict, seen: set) -> str:
        if a["id"] in seen:                      # cycle guard
            return ""
        seen.add(a["id"])
        atype = f'<span class="atype">[{_esc(a.get("atype") or "?")}]</span>'
        inner = f'<span class="adot"></span>{_esc(a.get("name") or a["id"])}{atype}'
        kids = children.get(a["id"], [])
        if kids:
            return f'<li>{inner}<ul>{"".join(render(c, seen) for c in kids)}</ul></li>'
        return f'<li>{inner}</li>'

    seen: set = set()
    items = "".join(render(a, seen) for a in roots)
    return f'<ul class="asset-tree">{items}</ul>'


_CHIP_SPEC = [
    ("intent", "Intents", "#4aa3ff"), ("fact", "Facts", "#586b7d"),
    ("finding", "Findings", "#ff5c6c"), ("asset", "Assets", "#1f9e8f"),
    ("operation", "Operations", "#b48ead"),
]


def _count_chips(counts: dict) -> str:
    """Header summary chips (Intents N · Facts N · Findings N · Assets N)."""
    chips = []
    for key, label, color in _CHIP_SPEC:
        n = counts.get(key, 0)
        if key == "operation" and not n:         # hide ops chip when none
            continue
        chips.append(
            f'<div class="chip"><span class="cdot" style="background:{color}"></span>'
            f'{label} <b>{n}</b></div>')
    return '<div class="chips">' + "".join(chips) + "</div>"
