"""Standards-reference lookup for a canonical vuln class.

`save_finding` calls `refs_for_class(vuln_type)` when the caller supplied no
refs, and folds the result into `evidence["refs"]`. The map lives in
`knowledge/compliance_map.json` so operators can add classes without a code
change. IDs must be valid per external catalogs — the security-checklist repo
holds the canonical catalog list.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from praetor.tools._vuln_class import canonical

_KB_PATH = Path(__file__).resolve().parent.parent / "knowledge" / "compliance_map.json"


@lru_cache(maxsize=1)
def _load() -> dict:
    try:
        return json.loads(_KB_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {"classes": {}}


def refs_for_class(vuln_type: str) -> dict[str, list[str]]:
    """Return the refs mapping for one vuln class.

    Looks up the canonical name so aliases ("sqli_blind" vs "blind_sqli") hit the
    same entry. Returns `{}` when the class has no mapping, which keeps the save
    path silent — a missing mapping is not an error.
    """
    if not vuln_type:
        return {}
    kb = _load().get("classes") or {}
    key = canonical(vuln_type)
    row = kb.get(key) or kb.get(vuln_type)
    if not row:
        return {}
    # Copy so a caller mutating evidence["refs"] does not change the KB entry.
    return {k: list(v) for k, v in row.items() if isinstance(v, list) and v}


def classes_covered() -> set[str]:
    return set((_load().get("classes") or {}).keys())
