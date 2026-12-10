"""Analysis of Competing Hypotheses (ACH) scoring for the verify step.

Rule 13b calls for a disconfirmation check before a verdict. ACH formalises
that: list every hypothesis that could explain the observation (including the
boring ones — benign reflection, WAF-side encoding, framework auto-escape),
then weight each piece of evidence by how MUCH it rules a hypothesis OUT,
not how much it supports the favoured one. The verdict is the hypothesis with
the fewest high-diagnostic Inconsistent ratings.

Source: Heuer, "Psychology of Intelligence Analysis" (CIA, 1999), chapter 8,
summarised on Wikipedia. We only use the scoring kernel — the full process
(sensitivity analysis, linchpin-evidence review) stays operator-driven.

Usage pattern a verifier builds before `save_finding`:

    rec = {
        "candidate": "cand-42",
        "hypotheses": [
            {"id": "H1", "claim": "stored XSS executes in victim browser"},
            {"id": "H2", "claim": "benign reflection, inert output"},
            {"id": "H3", "claim": "WAF-side encoding neutralises payload"},
            {"id": "H4", "claim": "JS template-literal context, no HTML parse"},
        ],
        "evidence": [
            {"id": "E1", "obs": "raw < and > in response body",
             "diag": "high", "src": "auto_probe#17",
             "rate": {"H1": "C", "H2": "I", "H3": "I", "H4": "C"}},
            {"id": "E2", "obs": "marker executed in headless DOM check",
             "diag": "high", "src": "browser_iast#3",
             "rate": {"H1": "C", "H2": "I", "H3": "I", "H4": "I"}},
        ],
    }
    best, ranking = ach_rank(rec)
    # best == "H1" when every rival has >=1 high-diagnostic Inconsistent

The helper is a pure function with no I/O so it can live in any verifier,
subagent, or tool call. It never persists state — the caller decides what to
do with the ranking.
"""

from __future__ import annotations

from typing import Any

_WEIGHT = {"low": 1, "med": 2, "high": 4}


def ach_rank(record: dict[str, Any],
             weights: dict[str, int] | None = None) -> tuple[str | None, list[tuple[str, int]]]:
    """Rank hypotheses by weighted-inconsistency count (lowest = most likely).

    Each evidence item's `rate[hid]` is one of "C" (consistent), "I"
    (inconsistent), or "N" (not applicable / neutral). Only "I" scores — the
    ACH insight is that consistency is cheap (many hypotheses fit one
    observation) and inconsistency is what discriminates.

    Returns (best_hid_or_None, [(hid, score), ...]) sorted ascending.
    `best` is None when the record is empty or the top two tie on score.
    """
    w = weights or _WEIGHT
    hyps = {h["id"]: 0 for h in record.get("hypotheses", []) if "id" in h}
    if not hyps:
        return None, []
    seen_sources: dict[str, set[str]] = {hid: set() for hid in hyps}
    for e in record.get("evidence", []):
        if not isinstance(e, dict):
            continue
        src = e.get("src", "") or e.get("id", "")
        diag = e.get("diag", "low")
        weight = w.get(diag, 1)
        for hid, rating in (e.get("rate") or {}).items():
            if hid not in hyps or rating != "I":
                continue
            # one probe twice still counts once (ACH source-distinctness).
            key = f"{src}:{e.get('id','')}"
            if key in seen_sources[hid]:
                continue
            seen_sources[hid].add(key)
            hyps[hid] += weight
    ranked = sorted(hyps.items(), key=lambda kv: (kv[1], kv[0]))
    if len(ranked) < 2:
        return ranked[0][0], ranked
    best, runner = ranked[0], ranked[1]
    best_id: str | None = best[0] if best[1] < runner[1] else None
    return best_id, ranked


def ach_gate(record: dict[str, Any],
             min_rival_margin: int = 4) -> dict[str, Any]:
    """Verdict gate for a verifier before `save_finding`.

    Returns {verdict, best, ranking, blockers}. `verdict` is:
      - "CONFIRMED" when the top hypothesis has score 0 AND every rival has
        at least one high-diagnostic Inconsistent (margin >= min_rival_margin).
      - "INCONCLUSIVE" otherwise, with `blockers` naming each rival hypothesis
        that still lacks a discriminating probe.
    """
    best, ranking = ach_rank(record)
    if not ranking:
        return {"verdict": "INCONCLUSIVE", "best": None, "ranking": ranking,
                "blockers": ["no hypotheses"]}
    top_score = ranking[0][1]
    blockers = [hid for hid, score in ranking[1:]
                if (score - top_score) < min_rival_margin]
    if best and top_score == 0 and not blockers:
        return {"verdict": "CONFIRMED", "best": best, "ranking": ranking,
                "blockers": []}
    return {"verdict": "INCONCLUSIVE", "best": best, "ranking": ranking,
            "blockers": blockers}
