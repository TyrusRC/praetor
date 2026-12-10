"""Goldfish fresh-eyes reviewer — pure, I/O-free pre-save gate.

A reviewer with no prior conversation. It receives only the finding dict,
the raw evidence bytes, and the per-class evidence bar. It returns a
verdict and lists every unstated assumption and every missing piece of
evidence that the hunter glossed over.

The goldfish patches a known blind spot of the ACH gate: ACH ranks rival
hypotheses produced by the same agent, so a shared bias stays invisible.
A fresh reviewer that never saw the hunter's reasoning catches claims the
evidence does not justify — the endpoint cites one host, the evidence
shows another; the finding claims "unauthenticated" but the request
carries an Authorization header; the class bar needs an executed marker
and the body shows a bare reflection.

The function is pure. It never reads the filesystem, the network, or the
Burp proxy. The caller supplies `evidence_bytes` (resolved from the
`proxy_history_index` or any equivalent source) and `class_bar` (the
per-class requirements from `verify-finding.md`). The MCP wrapper in
`goldfish_tool.py` does the I/O.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse


Verdict = str  # one of: CONFIRMED | NEEDS_MORE | REJECT


_DANGEROUS_SEVERITIES = {"HIGH", "CRITICAL"}


def _host_path(url_or_host: str) -> tuple[str, str]:
    """Extract (host, path) from a URL or a bare host.

    A bare host returns an empty path. The goldfish compares host+path
    between the finding's `endpoint` and the evidence's captured URL;
    a divergence is a hard REJECT.
    """
    if not url_or_host:
        return ("", "")
    if "://" in url_or_host:
        p = urlparse(url_or_host)
        return ((p.hostname or "").lower(), p.path or "")
    return (url_or_host.lower(), "")


def _header_value(headers: Any, name: str) -> str:
    """Case-insensitive header lookup over list[dict] or dict shapes."""
    if not headers:
        return ""
    target = name.lower()
    if isinstance(headers, dict):
        for k, v in headers.items():
            if isinstance(k, str) and k.lower() == target:
                return str(v)
        return ""
    if isinstance(headers, list):
        for h in headers:
            if isinstance(h, dict):
                hname = h.get("name") or h.get("key") or ""
                if isinstance(hname, str) and hname.lower() == target:
                    return str(h.get("value", ""))
        return ""
    return ""


def goldfish_review_payload(
    finding_dict: dict[str, Any],
    evidence_bytes: dict[str, Any],
    class_bar: dict[str, Any],
) -> dict[str, Any]:
    """Review a finding with no prior context.

    Args:
        finding_dict: the stored finding. Expected keys: endpoint, vuln_type,
            severity, impact, evidence (dict with proxy_history_index).
        evidence_bytes: raw request/response resolved from the evidence index.
            Expected keys: host, path, url, status_code, request_headers,
            response_headers, request_body, response_body.
        class_bar: per-class evidence requirements. Expected keys:
            required_markers (list[str] — substrings that must appear in
            response_body), forbidden_markers (list[str]), must_have_sink
            (bool — fail if no reflection or no injection-point proof),
            unauth_requires_no_auth_header (bool — default True for classes
            where the finding claims unauthenticated access).

    Returns:
        A dict with:
            verdict: CONFIRMED | NEEDS_MORE | REJECT
            unstated_assumptions: list[str] — claims not supported by bytes
            missing_evidence: list[str] — class-bar items not met
            notes: list[str] — neutral observations for the operator
    """
    unstated: list[str] = []
    missing: list[str] = []
    notes: list[str] = []
    reject = False

    endpoint = finding_dict.get("endpoint") or ""
    vuln_type = (finding_dict.get("vuln_type") or "").lower()
    severity = (finding_dict.get("severity") or "").upper()
    impact = (finding_dict.get("impact") or "").strip()
    evidence = finding_dict.get("evidence") or {}
    index = evidence.get("proxy_history_index")

    # Hard gate: evidence must cite a real Burp index.
    if index is None and not evidence.get("collaborator_interaction_id"):
        missing.append("evidence.proxy_history_index")
        reject = True

    # Hard gate: endpoint host+path must match the captured bytes.
    f_host, f_path = _host_path(endpoint)
    e_url = evidence_bytes.get("url") or ""
    e_host = (evidence_bytes.get("host") or "").lower()
    e_path = evidence_bytes.get("path") or ""
    if not e_host and e_url:
        e_host, e_path = _host_path(e_url)

    if f_host and e_host and f_host != e_host:
        unstated.append(
            f"endpoint host {f_host!r} differs from evidence host {e_host!r}"
        )
        reject = True
    if f_path and e_path and f_path != e_path:
        unstated.append(
            f"endpoint path {f_path!r} differs from evidence path {e_path!r}"
        )
        reject = True

    # Class bar — markers required in response body.
    body = evidence_bytes.get("response_body") or ""
    req_markers = class_bar.get("required_markers") or []
    for marker in req_markers:
        if marker and marker not in body:
            missing.append(f"required marker not in response_body: {marker!r}")

    for marker in class_bar.get("forbidden_markers") or []:
        if marker and marker in body:
            unstated.append(f"forbidden marker present in response_body: {marker!r}")

    # Class bar — sink / injection-point proof.
    if class_bar.get("must_have_sink"):
        parameter = finding_dict.get("parameter") or ""
        reached = False
        if parameter:
            if parameter in body:
                reached = True
            req_body = evidence_bytes.get("request_body") or ""
            if parameter in req_body:
                reached = True
        if not reached:
            missing.append("sink / injection-point reach not proven in evidence")

    # Unstated assumption: finding claims unauthenticated but request carries auth.
    unauth_needed = class_bar.get("unauth_requires_no_auth_header", True)
    f_text = (impact + " " + (finding_dict.get("title") or "")).lower()
    claims_unauth = ("unauthenticated" in f_text) or ("no authentication" in f_text)
    if claims_unauth and unauth_needed:
        req_headers = evidence_bytes.get("request_headers")
        if _header_value(req_headers, "authorization") or _header_value(
            req_headers, "cookie"
        ):
            unstated.append(
                "finding claims unauthenticated access but request carries "
                "Authorization or Cookie header"
            )

    # Unstated assumption: HIGH/CRITICAL on a 4xx status without explicit note.
    status = evidence_bytes.get("status_code")
    if (
        severity in _DANGEROUS_SEVERITIES
        and isinstance(status, int)
        and 400 <= status < 500
        and "blocked" not in f_text
        and "waf" not in f_text
    ):
        unstated.append(
            f"severity {severity} on response status {status} — explain why a"
            " 4xx is impactful or downgrade"
        )

    # Missing evidence: severity >= MEDIUM needs an impact statement.
    if severity in {"MEDIUM", "HIGH", "CRITICAL"} and not impact:
        missing.append("impact string empty for MEDIUM+ severity")

    # Weak-evidence note: HIGH/CRITICAL blind classes need multiple reproductions.
    blind_classes = (
        "sqli_time",
        "sqli_blind",
        "race_condition",
        "request_smuggling",
        "ssrf_blind",
        "xxe_blind",
        "cmd_injection_blind",
    )
    if severity in _DANGEROUS_SEVERITIES and vuln_type in blind_classes:
        reps = finding_dict.get("reproductions") or []
        if len(reps) < 3:
            missing.append(
                f"blind class {vuln_type!r} needs >=3 reproductions, got {len(reps)}"
            )

    if reject:
        verdict: Verdict = "REJECT"
    elif missing:
        verdict = "NEEDS_MORE"
    else:
        verdict = "CONFIRMED"

    return {
        "verdict": verdict,
        "unstated_assumptions": unstated,
        "missing_evidence": missing,
        "notes": notes,
    }


# Minimal per-class evidence bar. Callers may override by passing their own
# class_bar dict; this map is the default when `goldfish_review` is called
# without one. Classes not listed here fall back to the generic bar
# (presence of a proxy_history_index + endpoint match).
DEFAULT_CLASS_BAR: dict[str, dict[str, Any]] = {
    "xss": {
        "required_markers": [],
        "must_have_sink": True,
        "unauth_requires_no_auth_header": True,
    },
    "xss_reflected": {
        "required_markers": [],
        "must_have_sink": True,
    },
    "xss_stored": {
        "required_markers": [],
        "must_have_sink": True,
    },
    "sqli": {
        "required_markers": [],
        "must_have_sink": True,
    },
    "sqli_error": {
        "required_markers": [],
        "must_have_sink": True,
    },
    "idor": {
        "required_markers": [],
        "must_have_sink": False,
        "unauth_requires_no_auth_header": False,
    },
    "ssrf": {
        "required_markers": [],
        "must_have_sink": True,
    },
    "rce": {
        "required_markers": [],
        "must_have_sink": True,
    },
}


def default_class_bar(vuln_type: str) -> dict[str, Any]:
    """Return the default class bar for `vuln_type` or an empty bar."""
    key = (vuln_type or "").lower()
    return dict(DEFAULT_CLASS_BAR.get(key, {}))
