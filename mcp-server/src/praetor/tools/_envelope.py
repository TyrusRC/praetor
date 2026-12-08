"""Token-economy helpers used by read/intel/hub tools.

Every lever in here is response-shape only — it does not drop facts, it drops
default values, empty containers, and body tails the caller did not ask for.
When bytes are elided the marker (`truncated`, `body_sha256`, `next_offset`)
makes it visible so the caller can decide whether to re-fetch.

Keep this module pure: no I/O, no logging, no `client` imports.
"""

from __future__ import annotations

import hashlib
from typing import Any, Iterable

# Finite set of "default" scalars that are never worth sending.
# None/"" are universal; 0 and False often ARE load-bearing (status code,
# `has_form`, counts), so we keep them.
_EMPTY_SCALARS = (None, "")


def compact(data: Any) -> Any:
    """Return `data` with None/empty strings and empty containers removed.

    Recursive. Preserves 0, False, and explicit empty markers the caller
    depends on (never strips keys whose value is a non-empty primitive).

    - dict: drops keys whose value, after compacting, is one of
      _EMPTY_SCALARS or an empty list/dict.
    - list: compacts each element; keeps the list even if it empties out
      (list identity is often load-bearing — a `findings` key must stay
      present on an empty page).
    - everything else: returned unchanged.
    """
    if isinstance(data, dict):
        out: dict[str, Any] = {}
        for key, value in data.items():
            reduced = compact(value)
            if reduced in _EMPTY_SCALARS:
                continue
            if isinstance(reduced, (dict, list)) and not reduced:
                # Drop empty containers from nested structures. Top-level
                # callers can re-add a known-empty key if they need it.
                continue
            out[key] = reduced
        return out
    if isinstance(data, list):
        return [compact(v) for v in data]
    return data


def apply_fields(entry: dict, fields: Iterable[str] | None) -> dict:
    """Project `entry` onto the caller's allowlist.

    `fields=None` returns `entry` unchanged. An unknown field is ignored
    (fail-open: callers evolve independently of server schema).
    """
    if not fields:
        return entry
    allow = {f for f in fields if isinstance(f, str)}
    return {k: v for k, v in entry.items() if k in allow}


def truncate_body(
    body: str | bytes | None,
    max_bytes: int = 4096,
) -> tuple[Any, bool, str | None]:
    """Cap a body at `max_bytes` and return (body, truncated, sha256_or_None).

    - `max_bytes <= 0`: return the body untouched; never set `truncated`.
      Use this when the caller explicitly asked for full content.
    - `truncated=True`: `body_sha256` is set to the FULL original body's
      SHA-256 so the caller can re-request / de-duplicate. The returned
      body is the head slice only (tail is never shipped silently).

    Bytes input is decoded as utf-8 with errors='replace' before measuring
    — the cap is measured against the *character* length because that's
    what tokenizers see. Callers that need a byte-exact cap should
    pre-encode and pass bytes with a lower `max_bytes`.
    """
    if body is None:
        return None, False, None
    if isinstance(body, bytes):
        body = body.decode("utf-8", errors="replace")
    if max_bytes is None or max_bytes <= 0:
        return body, False, None
    if len(body) <= max_bytes:
        return body, False, None
    sha = hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()
    return body[:max_bytes], True, sha


def paginate(
    items: list,
    limit: int,
    offset: int = 0,
    cap: int | None = None,
) -> tuple[list, int, int | None]:
    """Stable (limit, offset) pagination.

    Returns (page, offset, next_offset). `next_offset` is None when the
    tail is reached. `cap`, when set, is the hard upper bound for `limit`
    (default pagination caps per CLAUDE.md: findings=25, proxy_history=50,
    endpoints=100, operator_log=50).
    """
    try:
        limit_i = int(limit or 0)
    except (TypeError, ValueError):
        limit_i = 0
    if limit_i <= 0:
        limit_i = 25
    if cap and limit_i > cap:
        limit_i = cap
    try:
        offset_i = int(offset or 0)
    except (TypeError, ValueError):
        offset_i = 0
    if offset_i < 0:
        offset_i = 0

    total = len(items)
    page = items[offset_i:offset_i + limit_i]
    next_offset = offset_i + limit_i if offset_i + limit_i < total else None
    return page, offset_i, next_offset
