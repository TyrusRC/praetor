"""notes findings dedup / id-remap / proof formatting."""

import json
import re
from datetime import datetime, timezone

from praetor import client

from ._findings_io import _safe_findings_path, _load_findings_file, _write_findings_file, _intel_dir


def _find_by_id(findings: list[dict], finding_id: str) -> tuple[int, dict | None]:
    """Linear scan for a finding by its persistent ID. Returns (index, finding)
    or (-1, None) if not found."""
    for i, f in enumerate(findings):
        if f.get("id") == finding_id:
            return i, f
    return -1, None


def _format_proof_for_review(f: dict) -> str:
    """Render a finding's evidence in a compact human-readable block, used when
    the FP-delete tool needs the operator to confirm a borderline-confidence
    deletion. Pulls the fields a triager would care about."""
    lines = [
        f"  ID:          {f.get('id', '?')}",
        f"  Title:       {f.get('title', '')[:120]}",
        f"  Severity:    {f.get('severity', 'INFO')}",
        f"  Confidence:  {f.get('confidence', 0.0):.2f}",
        f"  Status:      {f.get('status', 'suspected')}",
        f"  Vuln class:  {f.get('vuln_type', '')}",
        f"  Endpoint:    {f.get('endpoint', '')}",
        f"  Parameter:   {f.get('parameter', '')}",
    ]
    et = (f.get("evidence_text") or "").strip()
    if et:
        clip = et if len(et) <= 400 else et[:400] + "..."
        lines.append(f"  Evidence:    {clip}")
    ev = f.get("evidence") or {}
    if isinstance(ev, dict):
        for key in ("proxy_history_index", "collaborator_interaction_id"):
            if ev.get(key) is not None:
                lines.append(f"  evidence.{key}: {ev[key]}")
    if f.get("reproductions"):
        lines.append(f"  Reproductions: {len(f['reproductions'])} entries")
    if f.get("chain_with"):
        lines.append(f"  Chain anchors: {', '.join(f['chain_with'])}")
    if f.get("human_verified"):
        lines.append("  Human-verified: yes")
    return "\n".join(lines)


def _compact_and_remap_findings(findings: list[dict]) -> tuple[list[dict], dict[str, str]]:
    """Renumber survivors to contiguous f001..f00N and rewrite chain_with[]
    references in-place. Returns (compacted_list, old_to_new_id_map).

    Survivors are renumbered in their current list order. chain_with entries
    pointing at IDs no longer present (deleted) are dropped — they would
    otherwise become orphan anchors that bypass the dead-anchor gate in
    save_finding (anchor is gone, not 'likely_false_positive'/'stale')."""
    id_map: dict[str, str] = {}
    for i, f in enumerate(findings, start=1):
        old_id = f.get("id", "")
        new_id = f"f{i:03d}"
        if old_id:
            id_map[old_id] = new_id
        f["id"] = new_id
    for f in findings:
        chain = f.get("chain_with") or []
        if chain:
            remapped = [id_map[c] for c in chain if c in id_map]
            f["chain_with"] = remapped
    return findings, id_map


def _prospective_id_map(findings: list[dict]) -> dict[str, str]:
    """The old->new id map that _compact_and_remap_findings WILL produce for
    `findings` in their current order, computed without mutating anything.

    Used by the prune question gate to show the Burp-history impact before the
    operator confirms."""
    m: dict[str, str] = {}
    for i, f in enumerate(findings, start=1):
        old = f.get("id", "")
        if old:
            m[old] = f"f{i:03d}"
    return m


def _annotation_remap_impact(findings: list[dict], id_map: dict[str, str]) -> list[dict]:
    """Findings whose id changes AND that carry Burp proxy-history annotations —
    i.e. the report evidence whose in-Burp comment would otherwise go stale.

    Pure. Returns [{old, new, indices:[...]}], one entry per affected finding."""
    impact: list[dict] = []
    for f in findings:
        old = f.get("id", "")
        new = id_map.get(old, old)
        if not old or old == new:
            continue
        indices = [
            a.get("index")
            for a in (f.get("annotations") or [])
            if isinstance(a, dict) and a.get("index") is not None
        ]
        if indices:
            impact.append({"old": old, "new": new, "indices": indices})
    return impact


async def resync_burp_annotations(findings: list[dict], id_map: dict[str, str]) -> dict:
    """After a renumber, rewrite the Burp proxy-history comments that back the
    report so their finding-id token matches the new id — keeping the evidence
    the client/triager sees in Burp consistent with findings.json.

    Each finding stores its confirmed annotations (index, color, read-back
    comment) via proxy_control._record_annotation_on_finding. This re-POSTs the
    same index with the id token rewritten, then stores Burp's read-back back on
    the record so a following _write_findings_file persists the corrected text.

    Best-effort by design: Burp may be down or its history cleared (indices gone
    after a restart). Those entries are counted `unreachable` and left as-is for
    a later manual re-annotate — this never raises and never blocks the delete.

    Returns {resynced, unreachable, findings_touched}.
    """
    changed = {old: new for old, new in id_map.items() if old != new}
    summary = {"resynced": 0, "unreachable": 0, "findings_touched": 0}
    if not changed:
        return summary

    def _rewrite(text: str) -> str:
        out = text
        for old, new in changed.items():
            out = re.sub(rf"\b{re.escape(old)}\b", new, out)
        return out

    for f in findings:
        touched = False
        for a in f.get("annotations") or []:
            if not isinstance(a, dict):
                continue
            idx = a.get("index")
            old_comment = a.get("comment") or ""
            new_comment = _rewrite(old_comment)
            if idx is None or new_comment == old_comment:
                continue
            try:
                data = await client.post(
                    "/api/annotations/set",
                    json={"index": idx, "color": a.get("color") or "", "comment": new_comment},
                )
            except Exception:
                data = {"error": "unreachable"}
            if isinstance(data, dict) and "error" not in data:
                # Store Burp's read-back, never the requested text (same rule as
                # the annotate tools) — the record must match live history.
                a["comment"] = data.get("notes", new_comment)
                if data.get("color"):
                    a["color"] = data.get("color")
                summary["resynced"] += 1
                touched = True
            else:
                summary["unreachable"] += 1
        if touched:
            summary["findings_touched"] += 1
    return summary


async def _hard_delete_finding(domain: str, finding: dict) -> tuple[bool, str]:
    """Remove a finding from .burp-intel/<domain>/findings.json AND from Burp's
    in-memory store. Remaining findings are compacted (IDs renumbered
    contiguously, chain_with[] rewritten / dead refs dropped).
    Returns (deleted_locally, burp_msg)."""
    findings_path = _safe_findings_path(domain)
    deleted_locally = False
    if findings_path.exists():
        store = _load_findings_file(findings_path)
        all_findings = store.get("findings", [])
        target_id = finding.get("id")
        keep = [f for f in all_findings if f.get("id") != target_id]
        if len(keep) != len(all_findings):
            keep, _id_map = _compact_and_remap_findings(keep)
            # Renumbering desyncs the finding-id cited in Burp proxy-history
            # comments (the report evidence). Rewrite those comments to the new
            # ids before persisting so history and findings.json stay consistent.
            await resync_burp_annotations(keep, _id_map)
            store["findings"] = keep
            store["last_modified"] = datetime.now(timezone.utc).isoformat()
            _write_findings_file(findings_path, store)
            deleted_locally = True
            from ._projection import remove_finding_projection
            remove_finding_projection(domain, target_id)
    burp_msg = ""
    burp_id = (finding.get("burp_id") or "")
    ev = finding.get("evidence") or {}
    if not burp_id and isinstance(ev, dict):
        burp_id = str(ev.get("burp_id") or "")
    if burp_id:
        resp = await client.delete(f"/api/notes/findings/{burp_id}")
        if isinstance(resp, dict) and "error" not in resp:
            burp_msg = f"Burp in-memory: removed (id={burp_id})"
        else:
            burp_msg = f"Burp in-memory: skip ({resp.get('error', 'no response')})"
    else:
        burp_msg = "Burp in-memory: no burp_id recorded — Burp store not touched (will not re-appear after extension reload)"
    return deleted_locally, burp_msg


def _dedupe_finding(existing: list[dict], new: dict) -> tuple[list[dict], str, int]:
    """Merge `new` into `existing` by (endpoint + canonical(vuln_type) + parameter).

    vuln_type is part of the key so two distinct classes (e.g. xss vs csrf)
    that happen to share an endpoint don't silently collapse — that used to
    delete the earlier finding's evidence on the second save.

    `title` is deliberately NOT in the key. It is a mutable, reworded field:
    the same defect on the same endpoint+parameter+class with a rephrased title
    is one finding (systemic-duplicate merge), not two records. Keying on title
    let a reword create a duplicate that a triager pays nothing for.

    Returns (updated_list, action, index) where action is 'created' or 'updated'
    and index points at the finding's position in the returned list.
    """
    from praetor.tools._vuln_class import canonical
    key_ep = new.get("endpoint", "")
    # Canonicalize so two spellings of one class (reflected_xss / xss_reflected)
    # on the same endpoint+param merge instead of creating two records.
    key_vuln = canonical(new.get("vuln_type", "") or "")
    key_param = new.get("parameter", "")

    for i, f in enumerate(existing):
        same_ep = f.get("endpoint", "") == key_ep
        same_vuln = canonical(f.get("vuln_type", "") or "") == key_vuln
        same_param = f.get("parameter", "") == key_param
        if same_ep and same_vuln and same_param:
            if f.get("locked"):
                # Report-integrity: a locked finding's reported verdict is frozen.
                # New evidence/fields still merge (audit value), but status /
                # severity / impact are preserved and any attempted status change
                # is recorded in discrepancy_log, never silently applied. The
                # operator unlocks to change what a shipped report already stated.
                merged = {**f, **new, "id": f.get("id"), "locked": True}
                for frozen in ("status", "severity", "impact",
                               "cvss4_severity", "cvss4_vector"):
                    if frozen in f:
                        merged[frozen] = f[frozen]
                incoming = new.get("status")
                if incoming and incoming != f.get("status"):
                    merged.setdefault("discrepancy_log", []).append({
                        "observed_status": incoming,
                        "kept_status": f.get("status"),
                        "at": new.get("last_updated", ""),
                    })
                    existing[i] = merged
                    return existing, "locked_conflict", i
                existing[i] = merged
                return existing, "updated_locked", i
            merged = {**f, **new, "id": f.get("id")}
            # Reproductions accumulate across re-tests for the audit trail
            # (Rule 10a: blind/timing classes need >=3 entries). A naive
            # {**f, **new} overwrites earlier runs — collapse by evidence key
            # so repeat saves keep the full history without duplicating the
            # same replay.
            old_reps = f.get("reproductions") or []
            new_reps = new.get("reproductions") or []
            if old_reps or new_reps:
                seen = set()
                collapsed = []
                for r in list(old_reps) + list(new_reps):
                    if not isinstance(r, dict):
                        continue
                    key = (r.get("proxy_history_index"),
                           r.get("collaborator_interaction_id"))
                    if key in seen and key != (None, None):
                        continue
                    seen.add(key)
                    collapsed.append(r)
                merged["reproductions"] = collapsed
            existing[i] = merged
            return existing, "updated", i
    existing.append(new)
    return existing, "created", len(existing) - 1
