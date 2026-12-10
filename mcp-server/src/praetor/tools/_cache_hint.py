"""Prompt-cache TTL hint emitter.

Praetor cannot set `cache_control` on the Claude API itself — the host does.
This module emits a HINT (env + log line) so the host or operator can switch
the TTL window to match the dispatch shape:

- 5-minute TTL (default): cache_write premium ~1.25x input price. Pays back
  at >=1 reuse inside the 5-minute window.
- 1-hour TTL: premium ~2x input price. Pays back at >=2 reuses inside
  the hour. Select it for long grow-agent loops and parallel dispatch of
  three or more workers.

The operator can force a specific TTL with ``PRAETOR_CACHE_TTL=1h|5m``.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

VALID_TTL = {"1h", "5m"}
DEFAULT_TTL = "5m"


def pick_cache_ttl(context: dict | None = None) -> str:
    """Pick the TTL window for a dispatch.

    Environment override always wins. Otherwise ``context`` drives the
    choice. Recognised keys:

    - ``max_rounds`` (int) — grow-agent round budget.
    - ``parallel_workers`` (int) — number of subagents dispatched at once.
    - ``long_running`` (bool) — explicit opt-in for the 1-hour window.
    """

    env = os.environ.get("PRAETOR_CACHE_TTL", "").strip().lower()
    if env in VALID_TTL:
        return env

    ctx = context or {}
    try:
        max_rounds = int(ctx.get("max_rounds") or 0)
    except (TypeError, ValueError):
        max_rounds = 0
    try:
        workers = int(ctx.get("parallel_workers") or 0)
    except (TypeError, ValueError):
        workers = 0
    if max_rounds >= 5 or workers >= 3 or bool(ctx.get("long_running")):
        return "1h"
    return DEFAULT_TTL


def _hints_log_path() -> Path:
    base = Path(os.environ.get("BURP_INTEL_DIR", ".burp-intel"))
    return base / "_cache_hints.log"


def emit_cache_hint(ttl: str, reason: str) -> dict:
    """Write one JSONL line to `.burp-intel/_cache_hints.log` and return it.

    The caller receives the dict so a tool can surface it on the chat line
    as well. The log never raises on a write failure — a hint is advisory.
    """

    if ttl not in VALID_TTL:
        ttl = DEFAULT_TTL
    entry = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "ttl": ttl,
        "reason": str(reason)[:200],
    }
    path = _hints_log_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError:
        pass
    return entry


__all__ = ["pick_cache_ttl", "emit_cache_hint", "DEFAULT_TTL", "VALID_TTL"]
