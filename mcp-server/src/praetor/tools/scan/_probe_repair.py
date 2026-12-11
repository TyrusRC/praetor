"""_probe_repair.py — LLM repair of HTTP 400 validation-error probe responses.

Inspired by Escape.tech's Cascade engine: when a probe returns 400 with a
validation-error body (missing required field, wrong format), feed the
request + the error back to an LLM to repair the payload and retry ONCE.
Recovers probes that would otherwise read as false negatives — the vuln
class never got a syntactically valid request to prove or disprove it on.

Gated behind resolve_decision() (Haruspex/Jev or a configured LLM). When no
backend is available (tier == "off"), repair_probe_payload returns None and
the caller keeps the original 400 verdict unchanged — no regression.

Repairs are hard-capped at 1 per probe and signature-cached per
(method, url_template, error_signature) in
`.burp-intel/<domain>/probe_repair.json` so the same 400 shape is never
re-paid for twice.
"""

from __future__ import annotations

import hashlib
import json
import re

from praetor.tools import _llm
from praetor.tools._decision import resolve_decision
from praetor.tools.intel import _intel_path
from praetor.tools.intel._internals import _atomic_write_json, _ensure_dir

_VALIDATION_ERROR_FIELDS = ("error", "message", "detail", "validation", "missing_field")

CACHE_FILE = "probe_repair.json"


def _is_validation_error(response_status: int, response_body: str) -> bool:
    """True only for a 400 whose body looks like a validation error (not an
    auth/scope/rate-limit 400, which an LLM cannot "repair" the payload for)."""
    if response_status != 400 or not response_body:
        return False
    try:
        data = json.loads(response_body)
    except ValueError:
        return False
    if not isinstance(data, dict):
        return False
    lowered_keys = {str(k).lower() for k in data}
    return any(field in lowered_keys for field in _VALIDATION_ERROR_FIELDS)


def _url_template(url: str) -> str:
    """Collapse numeric path segments to {id} so the cache keys on the
    endpoint's SHAPE, not one specific resource id."""
    return re.sub(r"/\d+(?=/|$)", "/{id}", url or "")


def _error_signature(response_body: str) -> str:
    """Stable signature for the error SHAPE (the error's field names), not
    its exact wording — two 400s naming the same missing field hash the same."""
    try:
        data = json.loads(response_body)
    except ValueError:
        return hashlib.sha256((response_body or "").encode()).hexdigest()[:16]
    if isinstance(data, dict):
        keys = sorted(str(k).lower() for k in data)
        return hashlib.sha256(json.dumps(keys).encode()).hexdigest()[:16]
    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()[:16]


def signature_key(method: str, url: str, response_body: str) -> str:
    """Stable cache key over (method, url_template, error_signature)."""
    raw = f"{(method or 'GET').upper()}:{_url_template(url)}:{_error_signature(response_body)}"
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


def _cache_path(domain: str):
    return _intel_path(domain) / CACHE_FILE


def _load_cache(domain: str) -> dict:
    path = _cache_path(domain)
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return {}


def _save_cache(domain: str, cache: dict) -> None:
    _ensure_dir(domain)
    _atomic_write_json(_cache_path(domain), cache)


def _parse_repaired_request(raw: str) -> dict | None:
    s = (raw or "").strip()
    if "```" in s:
        m = re.search(r"```(?:json)?\s*(.+?)```", s, re.DOTALL)
        if m:
            s = m.group(1).strip()
    try:
        data = json.loads(s)
    except ValueError:
        return None
    if not isinstance(data, dict) or not data.get("url"):
        return None
    return {
        "method": data.get("method", "GET"),
        "url": data.get("url", ""),
        "headers": data.get("headers") or {},
        "body": data.get("body", ""),
    }


async def repair_probe_payload(request: dict, response_status: int, response_body: str,
                               domain: str = "") -> dict | None:
    """Repair a probe request that failed HTTP 400 input validation, ONCE.

    Args:
        request: {"method", "url", "headers"?, "body"?} — the request that
            drew the 400.
        response_status: HTTP status of the probe response.
        response_body: raw response body (checked for a validation-error shape).
        domain: when given, repaired/failed outcomes are signature-cached under
            `.burp-intel/<domain>/probe_repair.json` so the same 400 is not
            re-paid for in a later probe or session.

    Returns:
        A repaired request dict ({method, url, headers, body}), or None when
        the response isn't a validation error, no LLM backend is available,
        or the LLM could not produce a usable repair.
    """
    if not _is_validation_error(response_status, response_body):
        return None

    cfg = resolve_decision()
    if cfg.tier == "off":
        return None

    method = request.get("method", "GET")
    url = request.get("url", "")
    key = signature_key(method, url, response_body)

    cache = _load_cache(domain) if domain else {}
    if key in cache:
        entry = cache[key]
        return entry.get("repaired_request") if entry.get("repaired") else None

    system = (
        "You repair HTTP requests that failed server-side input validation. "
        "Given the ORIGINAL request and the HTTP 400 validation error it produced, "
        'return ONLY a JSON object {"method":str,"url":str,"headers":{},"body":str} '
        "with the MINIMAL change needed to satisfy validation (add a missing "
        "required field, fix a format/type) while preserving every other value "
        "already in the request, including any attacker-controlled payload. No prose."
    )
    prompt = (
        "ORIGINAL REQUEST:\n" + json.dumps(request, default=str) +
        "\n\nHTTP 400 RESPONSE BODY:\n" + response_body
    )

    try:
        raw = await _llm.complete(prompt, system=system, max_tokens=800, timeout=30)
    except Exception:
        if domain:
            cache[key] = {"repaired": False}
            _save_cache(domain, cache)
        return None

    repaired = _parse_repaired_request(raw)
    if domain:
        cache[key] = {"repaired": repaired is not None, "repaired_request": repaired}
        _save_cache(domain, cache)
    return repaired
