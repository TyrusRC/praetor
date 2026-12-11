"""Response-to-param sourcing (Escape-Cascade style).

Scans captured HTTP responses for values that look like identifiers (id,
uuid, email, token, url, filename), then checks later captured requests on
the same host for the same value in the path, query, a header, or the body.
Each match is a sourcing tuple an agent can walk to build a BOLA/IDOR chain:
one response hands a value to another request.

Pure helpers (`extract_response_fields`, `scan_request_for_value`) take no
network dependency so they stay unit-testable. `build_sourcing_graph` is the
only function that reads `.burp-intel/<domain>/` and calls the Burp REST
bridge.
"""

from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl, urlsplit

from praetor import client

from ._internals import _intel_path

CATEGORIES = ("id", "uuid", "email", "jwt", "bearer_token", "url", "filename")

# JSON keys recognized as carrying a sourceable identifier.
_UUID_KEY = "uuid"
_SECRET_KEYS = {"token", "secret"}
_ID_LIKE_KEYS = {"id", "user_id", "order_id", "account_id", "slug"}
_FILENAME_KEYS = {"filename", "file_name"}

_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+")
_BEARER_RE = re.compile(r"Bearer\s+(\S+)", re.IGNORECASE)
_FILENAME_HEADER_RE = re.compile(r'filename="?([^"\s;]+)"?')


def _classify_keyed_value(key: str, value: str) -> str | None:
    """Map a JSON key/value pair to a sourcing category, or None."""
    key_lower = key.lower()
    if _UUID_RE.fullmatch(value):
        return "uuid"
    if _JWT_RE.fullmatch(value):
        return "jwt"
    if key_lower == _UUID_KEY:
        return "uuid"
    if key_lower in _SECRET_KEYS:
        return "bearer_token"
    if key_lower in _ID_LIKE_KEYS:
        return "id"
    if key_lower in _FILENAME_KEYS:
        return "filename"
    return None


def _walk_json(node, out: dict[str, set[str]]) -> None:
    """Recurse a parsed JSON body, bucketing recognized key/value pairs."""
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value):
                category = _classify_keyed_value(str(key), str(value))
                if category:
                    out[category].add(str(value))
            if isinstance(value, (dict, list)):
                _walk_json(value, out)
    elif isinstance(node, list):
        for item in node:
            _walk_json(item, out)


def extract_response_fields(body: str, headers: dict) -> dict[str, list[str]]:
    """Extract candidate sourcing values from one captured response.

    Walks a JSON body for recognized id/uuid/token/secret/slug keys, and
    scans the raw body plus header values with regex for email, JWT, URL
    and UUID patterns, regardless of key name. Checks the Authorization and
    Content-Disposition headers specifically for bearer tokens and
    filenames.

    Args:
        body: Raw response body text (JSON or plain text).
        headers: Response headers as a flat {name: value} dict.

    Returns:
        dict keyed by category (id, uuid, email, jwt, bearer_token, url,
        filename) -> sorted list of distinct values found. Categories with
        no hits are omitted.
    """
    found: dict[str, set[str]] = {category: set() for category in CATEGORIES}

    body = body or ""
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        parsed = None
    if parsed is not None:
        _walk_json(parsed, found)

    for match in _UUID_RE.findall(body):
        found["uuid"].add(match)
    for match in _EMAIL_RE.findall(body):
        found["email"].add(match)
    for match in _JWT_RE.findall(body):
        found["jwt"].add(match)
    for match in _URL_RE.findall(body):
        found["url"].add(match)

    for header_name, header_value in (headers or {}).items():
        header_value = str(header_value or "")
        header_lower = (header_name or "").lower()

        if header_lower == "authorization":
            bearer_match = _BEARER_RE.match(header_value)
            if bearer_match:
                token = bearer_match.group(1)
                found["jwt" if _JWT_RE.fullmatch(token) else "bearer_token"].add(token)
        if header_lower == "content-disposition":
            filename_match = _FILENAME_HEADER_RE.search(header_value)
            if filename_match:
                found["filename"].add(filename_match.group(1))

        for match in _UUID_RE.findall(header_value):
            found["uuid"].add(match)
        for match in _EMAIL_RE.findall(header_value):
            found["email"].add(match)

    return {category: sorted(values) for category, values in found.items() if values}


def scan_request_for_value(request: dict, value: str) -> list[dict]:
    """Find where a value appears in one captured request.

    Args:
        request: {method, url, headers: dict, body: str}.
        value: The candidate sourced value to search for.

    Returns:
        list of {location, key, value} hits. `location` is one of path,
        query, header, body. Empty list when `value` is falsy or not found.
    """
    if not value:
        return []

    hits: list[dict] = []
    url = request.get("url") or ""
    parsed = urlsplit(url)

    if value in parsed.path:
        hits.append({"location": "path", "key": "path", "value": value})

    for query_key, query_value in parse_qsl(parsed.query):
        if query_value == value:
            hits.append({"location": "query", "key": query_key, "value": value})

    for header_name, header_value in (request.get("headers") or {}).items():
        if value in str(header_value or ""):
            hits.append({"location": "header", "key": header_name, "value": value})

    body = request.get("body") or ""
    if value in body:
        hits.append({"location": "body", "key": "body", "value": value})

    return hits


def _detail_response_headers(detail: dict) -> dict[str, str]:
    return {
        h.get("name"): h.get("value")
        for h in detail.get("response_headers") or []
        if isinstance(h, dict) and h.get("name")
    }


def _detail_request_headers(detail: dict) -> dict[str, str]:
    return {
        h.get("name"): h.get("value")
        for h in detail.get("request_headers") or []
        if isinstance(h, dict) and h.get("name")
    }


def _detail_to_request(detail: dict) -> dict:
    return {
        "method": detail.get("method", ""),
        "url": detail.get("url", ""),
        "headers": _detail_request_headers(detail),
        "body": detail.get("request_body") or "",
    }


async def build_sourcing_graph(domain: str, max_pairs: int = 50) -> list[dict]:
    """Build response -> request sourcing tuples for `domain`.

    Reads captured proxy history for the host, extracts candidate values
    from every response, and checks every later request on the same host
    for the same value. Earliest source first.

    Args:
        domain: Target domain. Requires an existing `.burp-intel/<domain>/`
            workspace (see `scaffold_workspace`); returns [] otherwise.
        max_pairs: Max sourcing tuples to return.

    Returns:
        list of {source_response_index, source_field, source_value,
        dest_request_index, dest_location, dest_key} tuples.
    """
    try:
        intel_dir = _intel_path(domain)
    except ValueError:
        return []
    if not intel_dir.exists():
        return []

    history = await client.get("/api/proxy/history", params={"host": domain, "limit": 200})
    if "error" in history:
        return []

    items = sorted(history.get("items") or [], key=lambda item: item.get("index", 0))
    if not items:
        return []

    details: dict[int, dict] = {}
    for item in items:
        index = item.get("index")
        if index is None:
            continue
        detail = await client.get(f"/api/proxy/history/{index}")
        if "error" in detail:
            continue
        details[index] = detail

    indices = sorted(details)
    pairs: list[dict] = []

    for position, source_index in enumerate(indices):
        if len(pairs) >= max_pairs:
            break
        fields = extract_response_fields(
            details[source_index].get("response_body") or "",
            _detail_response_headers(details[source_index]),
        )
        if not fields:
            continue

        for category, values in fields.items():
            for value in values:
                for dest_index in indices[position + 1 :]:
                    dest_request = _detail_to_request(details[dest_index])
                    for hit in scan_request_for_value(dest_request, value):
                        pairs.append(
                            {
                                "source_response_index": source_index,
                                "source_field": category,
                                "source_value": value,
                                "dest_request_index": dest_index,
                                "dest_location": hit["location"],
                                "dest_key": hit["key"],
                            }
                        )
                        if len(pairs) >= max_pairs:
                            return pairs
                    if len(pairs) >= max_pairs:
                        return pairs
                if len(pairs) >= max_pairs:
                    return pairs
            if len(pairs) >= max_pairs:
                return pairs

    return pairs
