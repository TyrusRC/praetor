"""Side-panel HTML renderers for the dashboard index page.

Each builder returns a self-contained HTML fragment the index concatenates in.
"""

from __future__ import annotations

import html
from pathlib import Path

from ._dashboard_io import (
    _kb_proposal_files,
    _probed_tools_from_activity,
    _read_json,
)
from ._pipeline import PIPELINE_STAGES, tech_coverage_gaps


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
