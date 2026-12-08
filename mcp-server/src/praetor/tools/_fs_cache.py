"""Mtime-keyed, process-local cache for small JSON intel files.

fingerprint.json, profile.json and coverage.json are read on every
session-start gate (Rule 20a) and on every `load_target_intel` call.
Each file is a few KB and it rarely changes inside a session, so
re-opening + json.loads on every read is ~95% wasted work.

The cache is a dict keyed on the absolute file path. An entry stores
(mtime_ns, parsed_json). A read returns the cached parsed value when
mtime_ns is unchanged; otherwise it re-reads and replaces the entry.

Any write to one of these files INVALIDATES its cache entry so the
next read sees the new bytes. Writers must call `invalidate(path)`
after `path.write_text(...)`. This is cheap: a single dict.pop().

Thread-safe for the typical Praetor workload (single event loop,
tool calls serialised). Not a concurrent file-system cache — mtime
granularity on WSL can collapse two writes in the same second, so
`invalidate` is the authority, not mtime alone.
"""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_lock = threading.RLock()
_cache: dict[str, tuple[int, Any]] = {}


def _key(path: Path | str) -> str:
    return str(Path(path).resolve())


def read_json(path: Path | str, default: Any | None = None) -> Any:
    """Return the parsed JSON for `path`, cached by mtime.

    Returns `default` (a fresh copy per call if a dict/list) when the
    file does not exist or is unreadable. A JSON decode error is
    logged and the default is returned — matches the best-effort
    posture of the existing readers.
    """
    p = Path(path)
    if not p.exists():
        return _fresh_default(default)
    try:
        mtime_ns = p.stat().st_mtime_ns
    except OSError:
        return _fresh_default(default)
    k = _key(p)
    with _lock:
        entry = _cache.get(k)
        if entry is not None and entry[0] == mtime_ns:
            return entry[1]
    try:
        raw = p.read_text(encoding="utf-8")
        data = json.loads(raw) if raw else _fresh_default(default)
    except (OSError, json.JSONDecodeError) as exc:
        logger.debug("fs_cache read failed for %s: %s", p, exc)
        return _fresh_default(default)
    with _lock:
        _cache[k] = (mtime_ns, data)
    return data


def invalidate(path: Path | str) -> None:
    """Drop the cache entry for `path`. Safe to call on a path never cached."""
    with _lock:
        _cache.pop(_key(path), None)


def clear() -> None:
    """Flush every cached entry — test helper, also safe in production."""
    with _lock:
        _cache.clear()


def _fresh_default(default: Any) -> Any:
    if isinstance(default, (dict, list)):
        return type(default)()
    return default


# ── stats (test / debug only) ──────────────────────────────────────────────

def _size() -> int:
    with _lock:
        return len(_cache)
