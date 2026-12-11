"""Per-domain Haruspex re-rank budget + cache.

`prioritise_with_haruspex` sends the top `budget` KB entries to Haruspex
(an LLM re-ranker) on every auto_probe call. On a long engagement that is
pure waste: the same (domain, params, tech) shape re-sends the same batch
and pays again for the same ordering. Three guards fix that:

1. SIGNATURE CACHE — we hash (top category names, target parameters, tech
   stack) and persist the resulting order at
   `.burp-intel/<domain>/haruspex.json`. A second call with the same shape
   returns the cached order with zero LLM traffic.

2. PER-DOMAIN CALL CAP — `PRAETOR_HARUSPEX_MAX_PER_DOMAIN` (default 20) is
   the hard ceiling on re-rank calls per engagement. When it is reached the
   deterministic order stands.

3. CONFIDENCE SKIP — when the deterministic sort opens with a wide score
   gap (top entry's class value ≥ 2x the next one's, OR the top entry has
   targeted matching while the next does not), the deterministic answer is
   already strong enough. Skip the LLM round-trip.

All guards fail-open: a corrupt cache file, a missing domain, or a value
error falls through to the normal re-rank path. The budget file is safe to
hand-edit — it is advisory telemetry, not a trust boundary.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path


_DEFAULT_MAX = 20
_SCHEMA = 1


def _domain_path(domain: str) -> Path | None:
    """Resolve .burp-intel/<domain>/haruspex.json or None when domain is empty."""
    if not domain:
        return None
    try:
        from praetor.tools.intel import _intel_path
        return _intel_path(domain) / "haruspex.json"
    except Exception:
        return None


def _max_calls() -> int:
    raw = os.environ.get("PRAETOR_HARUSPEX_MAX_PER_DOMAIN") or ""
    try:
        return max(0, int(raw)) if raw else _DEFAULT_MAX
    except ValueError:
        return _DEFAULT_MAX


def _read(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {}


def _signature(top_keys: list[str], targets: list[dict],
               tech_stack) -> str:
    """Deterministic hash of the inputs that decide the re-rank result.

    Includes the top category names (ordering matters — a different starting
    order yields different Haruspex scoring), the sorted set of target
    parameters (same param set, different request order still hits cache),
    and the sorted tech stack. 16-char hex is enough to make collisions
    astronomically unlikely without bloating the on-disk JSON.
    """
    params = sorted({str(t.get("parameter", "")) for t in (targets or [])
                     if t.get("parameter")})
    tech = sorted({str(x) for x in (tech_stack or []) if x})
    payload = json.dumps({"c": top_keys, "p": params, "t": tech},
                         sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def should_skip_by_confidence(top: list[dict]) -> bool:
    """Deterministic sort already decisive — skip the LLM round-trip.

    Two independent signals decide this:
    - Score gap: the #1 entry carries ≥ 2x the class value of #2. A targeted
      sqli at value 9 dwarfs the unconstrained header-sniff at value 4.
    - Targeting delta: the #1 entry has at least one context with
      `param_match` or `tech_match`, and #2 has neither. A matched entry is
      already the right answer; re-ranking can only tie it or hurt it.
    """
    if len(top) < 2:
        return True
    try:
        from praetor.tools.scan._prioritise import class_value
    except Exception:
        return False
    v1 = class_value(top[0].get("category", "") or "")
    v2 = class_value(top[1].get("category", "") or "")
    if v1 >= 2 * max(v2, 1):
        return True

    def has_target(kb: dict) -> bool:
        for ctx in (kb.get("contexts") or {}).values() if isinstance(kb.get("contexts"), dict) else []:
            if ctx.get("param_match") or ctx.get("tech_match"):
                return True
        return False

    return has_target(top[0]) and not has_target(top[1])


def cached_order(domain: str, top_keys: list[str], targets: list[dict],
                 tech_stack) -> list[str] | None:
    """Return the cached ordering for this signature, or None on miss."""
    p = _domain_path(domain)
    if p is None or not p.exists():
        return None
    data = _read(p)
    if data.get("schema") != _SCHEMA:
        return None
    sig = _signature(top_keys, targets, tech_stack)
    for entry in reversed(data.get("cache") or []):
        if entry.get("sig") == sig and isinstance(entry.get("order"), list):
            return [str(x) for x in entry["order"]]
    return None


def is_budget_exceeded(domain: str) -> bool:
    """True when per-domain call count has reached the configured max."""
    p = _domain_path(domain)
    if p is None or not p.exists():
        return False
    data = _read(p)
    calls = int(data.get("calls") or 0)
    return calls >= _max_calls()


def record_call(domain: str, top_keys: list[str], targets: list[dict],
                tech_stack, order: list[str]) -> None:
    """Persist a successful re-rank to the cache (fail-silently on write errors)."""
    p = _domain_path(domain)
    if p is None:
        return
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        data = _read(p) if p.exists() else {}
        data.setdefault("schema", _SCHEMA)
        data["calls"] = int(data.get("calls") or 0) + 1
        data["updated_at"] = datetime.now(timezone.utc).isoformat()
        cache = data.setdefault("cache", [])
        sig = _signature(top_keys, targets, tech_stack)
        # Replace a prior entry with the same signature; keep the trailing 10.
        cache[:] = [e for e in cache if e.get("sig") != sig]
        cache.append({"sig": sig, "order": list(order)})
        if len(cache) > 10:
            del cache[:-10]
        p.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except OSError:
        pass


def record_skip(domain: str, reason: str) -> None:
    """Increment the skip counter so the operator sees where the budget went.

    Three reasons: 'confidence', 'budget', 'cache'. Cache hits get their own
    counter because a high cache-hit rate means the re-rank budget is being
    well spent (same shape re-tested often).
    """
    p = _domain_path(domain)
    if p is None:
        return
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        data = _read(p) if p.exists() else {}
        data.setdefault("schema", _SCHEMA)
        skips = data.setdefault("skips", {})
        skips[reason] = int(skips.get(reason) or 0) + 1
        data["updated_at"] = datetime.now(timezone.utc).isoformat()
        p.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except OSError:
        pass
