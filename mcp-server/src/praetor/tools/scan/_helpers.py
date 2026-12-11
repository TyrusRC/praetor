"""Shared scan helpers: knowledge loading, parameter classification, target formatting."""

import json
import re
from functools import lru_cache

from ._constants import KNOWLEDGE_DIR, _PARAM_RISK_MAP, _REFERENCE_ONLY


# KB set is static at runtime and has ~138 files; an unbounded cache eliminates
# re-parse thrash on auto_probe's full-load path (maxsize=16 evicted mid-loop).
@lru_cache(maxsize=None)
def _load_knowledge(category: str) -> dict | None:
    """Load and cache a single knowledge base file."""
    f = KNOWLEDGE_DIR / f"{category}.json"
    if not f.exists():
        return None
    try:
        with open(f, encoding="utf-8") as fh:
            return json.load(fh)
    except (json.JSONDecodeError, OSError):
        return None


@lru_cache(maxsize=1)
def _load_kb_index() -> dict[str, dict]:
    """Return `_kb_index.json` keyed by category.

    The index is precomputed by `_generate_index.py` and carries `context_count`
    + `is_reference_only` per class. Using it lets `_load_all_knowledge` skip
    the per-file parse for classes the index already says have no probes.
    Fail-open: if the index is missing or stale, return {} and the loader
    falls back to the directory scan.
    """
    p = KNOWLEDGE_DIR / "_kb_index.json"
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}
    if not isinstance(data, list):
        return {}
    return {e.get("category", ""): e for e in data if isinstance(e, dict)}


def _load_all_knowledge(categories: list[str] | None = None) -> list[dict]:
    """Load all knowledge base files with probes, optionally filtered by category.

    Supports prefix matching: `categories=["ssti"]` loads `ssti.json` AND any
    `ssti_*.json` split files. Filenames starting with `_` (index, metadata)
    are excluded.

    Fast path: consult `_kb_index.json` to skip reference-only and probeless
    categories before touching the per-file JSON.
    """
    if not KNOWLEDGE_DIR.exists():
        return []
    kb_index = _load_kb_index()
    if kb_index:
        # Index-driven listing. `context_count=0` and `is_reference_only=True`
        # categories are dropped before any file is opened.
        available = [
            cat for cat, e in kb_index.items()
            if cat
            and not e.get("is_reference_only")
            and (e.get("context_count") or 0) > 0
            and cat not in _REFERENCE_ONLY
        ]
    else:
        available = [
            f.stem for f in KNOWLEDGE_DIR.glob("*.json")
            if not f.stem.startswith("_") and f.stem not in _REFERENCE_ONLY
        ]
    if categories:
        filtered = []
        cat_set = set(categories)
        for c in available:
            if c in cat_set:
                filtered.append(c)
                continue
            for req in categories:
                if c.startswith(req + "_"):
                    filtered.append(c)
                    break
        available = filtered
    result = []
    for cat in available:
        kb = _load_knowledge(cat)
        if kb and kb.get("contexts"):
            # Skip checklist-only files that have no probeable contexts —
            # they serve list_knowledge/get_knowledge for human guidance
            # but waste serialisation and iteration in auto_probe.
            if _has_probes(kb):
                result.append(kb)
    return result


def _has_probes(kb: dict) -> bool:
    """True when at least one context carries payloads or matchers."""
    for ctx in (kb.get("contexts") or {}).values():
        if not isinstance(ctx, dict):
            continue
        if ctx.get("payloads") or ctx.get("matchers") or ctx.get("probes"):
            return True
    return False


_CAMEL_SPLIT = re.compile(r"[_\-\.]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


@lru_cache(maxsize=4096)
def _param_tokens(name: str) -> tuple[str, ...]:
    """Split a parameter name into lower-case tokens on `_`, `-`, `.`, and
    camelCase boundaries. `userID` → ('user','id'); `OrderItemId` →
    ('order','item','id'); `field.id_schema` → ('field','id','schema')."""
    if not name:
        return ()
    parts = [p for p in _CAMEL_SPLIT.split(name) if p]
    return tuple(p.lower() for p in parts)


def _matches_param(param_lower: str, target: str) -> bool:
    """Token-boundary match for parameter names.

    Fix for the substring rule that let `id` match `videoid`, `oid`,
    `fields_id_schema`: now the parameter is tokenised on `_`, `-`, `.` and
    camelCase, and the target must appear AS a token. Longer (≥4-char) targets
    may still substring-match within a token so legitimate collapses like
    `user → username` keep working, but noisy short-target bleed-through goes
    away.
    """
    if not param_lower or not target:
        return False
    if param_lower == target:
        return True
    tokens = _param_tokens(param_lower)
    if not tokens:
        return False
    # Short targets (≤3 chars) must be a whole token.
    if len(target) <= 3:
        return target in tokens
    # Longer targets allow a within-token substring OR token equality, so
    # `user → userid` / `user → username` still match but a 4+ char target
    # inside noise like `_user_count_total` only matches when a token hosts it.
    if target in tokens:
        return True
    return any(target in tok for tok in tokens)


def _classify_param_risk(param_name: str) -> list[str]:
    """Classify a parameter's vulnerability risk based on its name.

    R14: Returns at minimum ['BASELINE_PROBE'] for unknown params so every
    user-supplied parameter gets at least a baseline test pass.
    """
    if not param_name:
        return []
    name = param_name.lower()
    risks: list[str] = []
    for vuln_type, names in _PARAM_RISK_MAP.items():
        if name in names or any(_matches_param(name, n) for n in names):
            risks.append(vuln_type.replace("_", "/").upper())
    if not risks:
        risks.append("BASELINE_PROBE")
    return risks


def _compact_targets(targets: list[dict]) -> str:
    """Format targets as compact JSON for Claude to copy-paste."""
    items = []
    for t in targets[:15]:
        items.append(json.dumps({
            "method": t.get("method", "GET"),
            "path": t.get("path", ""),
            "parameter": t.get("parameter", ""),
            "baseline_value": t.get("baseline_value", "1"),
            "location": t.get("location", "query"),
        }, separators=(",", ":")))
    result = "[" + ",".join(items) + "]"
    if len(targets) > 15:
        result += f"  # ... and {len(targets) - 15} more"
    return result
