"""Dynamic sensitive-data typing for HTTP response bodies.

Walks a JSON body (or raw text) and tags each value with a data type
(PII, secret, identifier). Samples are masked, so detections are safe to log.
"""

from __future__ import annotations

import json
import re
from typing import Any, Iterator

MAX_VALUE_LENGTH = 4096
MAX_DETECTIONS = 500
KEYWORD_CONFIDENCE_BOOST = 0.05

# (type, compiled pattern, base confidence). First match wins per value, so order matters.
_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), 0.99),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 0.97),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b"), 0.98),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), 0.97),
    ("stripe_key", re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), 0.97),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), 0.97),
    ("twilio_key", re.compile(r"\b(?:SK|AC)[0-9a-f]{32}\b"), 0.9),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*\b"), 0.96),
    ("url_with_credentials", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]+@[^\s/]+", re.I), 0.93),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}", re.I), 0.9),
    ("password_hash_bcrypt", re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}"), 0.98),
    ("ssn", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), 0.95),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,3})?\b"), 0.8),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), 0.9),
    ("uuid", re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), 0.9),
    ("ip", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), 0.85),
    ("phone", re.compile(r"(?<![\w.])\+?\d{1,3}[ .-]?\(?\d{2,4}\)?[ .-]\d{3}[ .-]\d{3,4}\b"), 0.7),
]
_CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_MD5_RE = re.compile(r"^[0-9a-f]{32}$", re.I)
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$|^\d{2}/\d{2}/\d{4}$")
_AWS_SECRET_RE = re.compile(r"^[A-Za-z0-9/+=]{40}$")
_LONG_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/=-]{20,}$")

# Key-name hints: keyword regex -> type. Used when the value shape alone is weak.
_KEY_HINTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bssn\b|social[_-]?security", re.I), "ssn"),
    (re.compile(r"passport", re.I), "passport"),
    (re.compile(r"national[_-]?id|nin|nid|tax[_-]?id", re.I), "national_id"),
    (re.compile(r"\b(dob)\b|birth|date_of_birth", re.I), "date_of_birth"),
    (re.compile(r"aws.*secret|secret.*access", re.I), "aws_secret_key"),
    (re.compile(r"oauth|access[_-]?token|refresh[_-]?token|id[_-]?token", re.I), "oauth_token"),
    (re.compile(r"pass(word|wd)?|secret|api[_-]?key|private[_-]?key|token|credential", re.I), "generic_secret"),
    (re.compile(r"md5|pass(word)?[_-]?hash|pwd[_-]?hash", re.I), "password_hash_md5"),
]


def _luhn_valid(digits: str) -> bool:
    total = 0
    for position, char in enumerate(reversed(digits)):
        digit = int(char)
        if position % 2 == 1:
            digit = digit * 2 - 9 if digit > 4 else digit * 2
        total += digit
    return total % 10 == 0


def mask_value(value: str, value_type: str) -> str:
    """Return a safe sample. Never expose a full sensitive value."""
    if value_type == "ssn":
        return value[:7] + "xxxx"
    if value_type == "credit_card":
        digits = re.sub(r"\D", "", value)
        return "x" * (len(digits) - 4) + digits[-4:]
    if len(value) <= 8:
        return value[:2] + "x" * (len(value) - 2)
    return value[:4] + "..." + "x" * 4


def _key_hint(key: str) -> str | None:
    for pattern, hinted_type in _KEY_HINTS:
        if pattern.search(key):
            return hinted_type
    return None


def _classify_value(value: str, key: str) -> tuple[str, float] | None:
    hint = _key_hint(key)
    for value_type, pattern, confidence in _PATTERNS:
        if pattern.search(value):
            boosted = confidence + KEYWORD_CONFIDENCE_BOOST if hint else confidence
            return value_type, min(boosted, 0.99)
    card = _CARD_RE.search(value)
    if card:
        digits = re.sub(r"\D", "", card.group())
        if 13 <= len(digits) <= 19 and _luhn_valid(digits):
            return "credit_card", 0.95
    if hint is None:
        return None
    if hint == "date_of_birth":
        return (hint, 0.85) if _DATE_RE.match(value) else None
    if hint == "password_hash_md5":
        return (hint, 0.8) if _MD5_RE.match(value) else None
    if hint == "aws_secret_key":
        return (hint, 0.85) if _AWS_SECRET_RE.match(value) else None
    if hint in ("oauth_token", "generic_secret"):
        return (hint, 0.6) if _LONG_TOKEN_RE.match(value) or hint == "generic_secret" and len(value) >= 6 else None
    return (hint, 0.7) if len(value) >= 5 else None


def _walk(node: Any, path: str, key: str) -> Iterator[tuple[str, str, str]]:
    """Yield (path, key, string value) for each scalar leaf."""
    if isinstance(node, dict):
        for child_key, child in node.items():
            child_path = f"{path}.{child_key}" if path else str(child_key)
            yield from _walk(child, child_path, str(child_key))
    elif isinstance(node, list):
        for position, child in enumerate(node):
            yield from _walk(child, f"{path}[{position}]", key)
    elif node is not None and not isinstance(node, bool):
        yield path, key, str(node)


def classify_response_fields(body: str, content_type: str) -> list[dict]:
    """Tag each field of a response body with a sensitive-data type."""
    if not body:
        return []
    leaves: list[tuple[str, str, str]]
    parsed: Any = None
    if "json" in (content_type or "").lower() or body.lstrip()[:1] in "{[":
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None
    if parsed is not None:
        leaves = list(_walk(parsed, "", ""))
    else:
        leaves = [(f"line[{n}]", "", line) for n, line in enumerate(body.splitlines()) if line.strip()]
    detections: list[dict] = []
    for path, key, value in leaves:
        if len(detections) >= MAX_DETECTIONS:
            break
        result = _classify_value(value[:MAX_VALUE_LENGTH], key)
        if result is None:
            continue
        value_type, confidence = result
        detections.append({
            "path": path,
            "type": value_type,
            "value_sample": mask_value(value, value_type),
            "confidence": round(confidence, 2),
        })
    return detections
