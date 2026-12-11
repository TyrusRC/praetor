"""Replay one stored reproduction step against the live target.

The goldfish-reviewer agent gets a candidate finding, not a verdict. Before
it confirms anything it must re-prove the finding's own `reproductions[]`
step against the real target, now — not trust the hunter's recorded bytes.
This module does that single replay and reports any drift.

A reproduction step is one entry of a finding's `reproductions[]` list
(Rule 10a). Each entry carries either:

    {"proxy_history_index": 1234, "status": 200, "response_hash": "<sha256>",
     "body_contains": "owner"}

or, for a direct send with no proxy index:

    {"request": {"url": "...", "method": "GET", "headers": {...}, "body": ""},
     "status": 200, "response_hash": "<sha256>", "body_contains": "owner"}

`replay_reproduction` fires the step again — `resend_with_modification`'s
endpoint (unmodified resend) when `proxy_history_index` is present,
`curl_request`'s endpoint otherwise — and diffs the fresh response against
the stored fingerprint. Drift reasons:

    status_changed     — stored `status` != fresh status_code
    body_hash_changed  — stored `response_hash` != sha256 of the fresh body
    marker_missing     — stored `body_contains` is absent from the fresh body
    index_purged       — the step has no index/request to replay, or the
                          proxy-history index no longer resolves

The function is I/O-bound (it calls Burp through `praetor.client`) but
pure in its comparison logic — no filesystem, no finding persistence. The
MCP wrapper in `replay.py` resolves `finding_id` to a stored step first.
"""

from __future__ import annotations

import hashlib
from typing import Any

from praetor import client

DRIFT_STATUS_CHANGED = "status_changed"
DRIFT_BODY_HASH_CHANGED = "body_hash_changed"
DRIFT_MARKER_MISSING = "marker_missing"
DRIFT_INDEX_PURGED = "index_purged"

TOOL_RESEND = "resend_with_modification"
TOOL_CURL = "curl_request"


def _sha256(body: str) -> str:
    return hashlib.sha256((body or "").encode("utf-8", errors="replace")).hexdigest()


def _no_step_result(tool_used: str = "none") -> dict[str, Any]:
    return {
        "reproduced": False,
        "drift": [DRIFT_INDEX_PURGED],
        "tool_used": tool_used,
        "status_code": None,
        "response_hash": None,
    }


async def _fire_by_index(index: int) -> dict[str, Any]:
    """Resend the captured proxy-history request unmodified."""
    return await client.post("/api/http/resend", json={"index": index})


async def _fire_by_request(request: dict[str, Any]) -> dict[str, Any]:
    """Fire a stored request with no proxy_history_index, curl-style."""
    payload: dict[str, Any] = {
        "method": request.get("method", "GET"),
        "url": request.get("url", ""),
        "follow_redirects": False,
        "max_redirects": 10,
    }
    if request.get("headers"):
        payload["headers"] = request["headers"]
    if request.get("body"):
        payload["body"] = request["body"]
    return await client.post("/api/http/curl", json=payload)


async def replay_reproduction(
    step: dict[str, Any] | None, domain: str = ""
) -> dict[str, Any]:
    """Replay one reproduction step and diff it against the stored fingerprint.

    Args:
        step: a `reproductions[]` entry. Expects `proxy_history_index` OR
            `request`, plus the stored fingerprint: `status`,
            `response_hash` (sha256 of the stored response body), and
            optionally `body_contains` (a marker substring).
        domain: target domain, carried through for logging/evidence only.

    Returns:
        {"reproduced": bool, "drift": [str, ...], "tool_used": str,
         "status_code": int | None, "response_hash": str | None}
    """
    if not step:
        return _no_step_result()

    index = step.get("proxy_history_index")
    request = step.get("request")

    if index is not None:
        tool_used = TOOL_RESEND
        fresh = await _fire_by_index(index)
    elif request:
        tool_used = TOOL_CURL
        fresh = await _fire_by_request(request)
    else:
        return _no_step_result()

    if not isinstance(fresh, dict) or "error" in fresh:
        return {
            "reproduced": False,
            "drift": [DRIFT_INDEX_PURGED],
            "tool_used": tool_used,
            "status_code": None,
            "response_hash": None,
        }

    fresh_status = fresh.get("status_code")
    fresh_body = fresh.get("body") or fresh.get("response_body") or ""
    fresh_hash = _sha256(fresh_body)

    drift: list[str] = []

    stored_status = step.get("status")
    if stored_status is not None and fresh_status is not None and stored_status != fresh_status:
        drift.append(DRIFT_STATUS_CHANGED)

    stored_hash = step.get("response_hash")
    if stored_hash and stored_hash != fresh_hash:
        drift.append(DRIFT_BODY_HASH_CHANGED)

    marker = step.get("body_contains")
    if marker and marker not in fresh_body:
        drift.append(DRIFT_MARKER_MISSING)

    return {
        "reproduced": len(drift) == 0,
        "drift": drift,
        "tool_used": tool_used,
        "status_code": fresh_status,
        "response_hash": fresh_hash,
    }
