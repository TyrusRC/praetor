"""Finding -> replayable regression test export.

A confirmed finding proves a vuln exists once. A regression test proves it
stays fixed. This module turns `reproductions[]` + `poc_request` on a
confirmed finding into a YAML test file: a baseline request and an exploit
request, each with an expected outcome. Re-run the file on a later build —
if the exploit step still expects the fixed outcome, the test fails and the
regression is caught before release.

Output is a plain dict (YAML-serialisable), not a live Burp replay. A later
runner reads the file and fires the requests; this module only builds it.
"""

from __future__ import annotations

import re
import shlex
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from ._helpers import _load_findings_file, _safe_findings_path

try:
    import yaml
except ImportError:  # pragma: no cover - PyYAML is a declared dependency
    yaml = None

_SLUG_RE = re.compile(r"[^a-z0-9]+")
_SKIP_HEADERS = {"host", "content-length", "accept-encoding"}


def _slugify(text: str) -> str:
    slug = _SLUG_RE.sub("-", (text or "").lower()).strip("-")
    return slug or "test"


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_curl(raw: str) -> dict | None:
    """Best-effort parse of a `curl ...` PoC string into a request dict."""
    stripped = raw.strip()
    if not stripped.startswith("curl"):
        return None
    try:
        tokens = shlex.split(stripped.replace("\\\n", " "))
    except ValueError:
        return None

    method = "GET"
    url = ""
    headers: dict[str, str] = {}
    body = ""
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-X", "--request") and i + 1 < len(tokens):
            method = tokens[i + 1].upper()
            i += 2
            continue
        if tok in ("-H", "--header") and i + 1 < len(tokens):
            name, _, value = tokens[i + 1].partition(":")
            if name.strip().lower() not in _SKIP_HEADERS:
                headers[name.strip()] = value.strip()
            i += 2
            continue
        if tok in ("--data-binary", "--data", "-d", "--data-raw") and i + 1 < len(tokens):
            body = tokens[i + 1]
            if method == "GET":
                method = "POST"
            i += 2
            continue
        if tok in ("-i", "-s", "-k", "-sk", "-ik", "-ski"):
            i += 1
            continue
        if not tok.startswith("-"):
            url = tok
        i += 1

    if not url:
        return None
    return {"method": method, "url": url, "headers": headers, "body": body}


def _parse_raw_http(raw: str, fallback_url: str) -> dict | None:
    """Best-effort parse of a raw HTTP request block (request line + headers + body)."""
    lines = raw.strip("\r\n").splitlines()
    if not lines:
        return None
    request_line = lines[0].strip()
    parts = request_line.split()
    if len(parts) < 2 or parts[0].upper() not in (
        "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE",
    ):
        return None

    method, path = parts[0].upper(), parts[1]
    headers: dict[str, str] = {}
    body_lines: list[str] = []
    in_body = False
    host = ""
    for line in lines[1:]:
        if in_body:
            body_lines.append(line)
            continue
        if line.strip() == "":
            in_body = True
            continue
        name, sep, value = line.partition(":")
        if not sep:
            continue
        if name.strip().lower() == "host":
            host = value.strip()
        if name.strip().lower() not in _SKIP_HEADERS:
            headers[name.strip()] = value.strip()

    if path.startswith("http://") or path.startswith("https://"):
        url = path
    elif host:
        scheme = "https" if urlparse(fallback_url).scheme != "http" else "http"
        url = f"{scheme}://{host}{path}"
    else:
        url = fallback_url

    return {"method": method, "url": url, "headers": headers, "body": "\n".join(body_lines)}


def _parse_poc_request(raw: str, fallback_url: str) -> dict:
    """Parse a stored `poc_request` string (curl command or raw HTTP text).

    Falls back to a GET against the finding's endpoint with the raw text
    carried as the body, so no PoC content is ever silently dropped.
    """
    parsed = _parse_curl(raw) or _parse_raw_http(raw, fallback_url)
    if parsed:
        return parsed
    return {"method": "GET", "url": fallback_url, "headers": {}, "body": raw}


def finding_to_regression_yaml(finding: dict, workspace_root: Path) -> dict:
    """Build a YAML-serialisable regression-test dict from a confirmed finding.

    Returns {} when the finding carries no PoC request to replay — the
    caller treats an empty dict as "skip, nothing to export".

    Args:
        finding: a saved-finding dict (as stored in findings.json).
        workspace_root: the domain's `.burp-intel/<domain>/` directory.
            Unused for path resolution here (the caller decides the output
            path) but kept so a future revision can resolve relative
            artifact references against the workspace without a signature
            change.
    """
    evidence = finding.get("evidence") or {}
    poc_request = finding.get("poc_request") or evidence.get("poc_request") or ""
    if not poc_request.strip():
        return {}

    endpoint = finding.get("endpoint") or ""
    fid = finding.get("id") or "unknown"
    slug = _slugify(finding.get("title") or finding.get("vuln_type") or "")

    baseline_request = {"method": "GET", "url": endpoint, "headers": {}, "body": ""}
    exploit_request = _parse_poc_request(poc_request, endpoint)

    reproductions = finding.get("reproductions") or []
    first_repro = reproductions[0] if reproductions and isinstance(reproductions[0], dict) else {}
    expect_status = first_repro.get("status_code") or 200

    exploit_expect: dict = {"status": expect_status}
    marker = (finding.get("evidence_text") or finding.get("impact") or "").strip()
    if marker:
        exploit_expect["body_contains"] = marker[:200]

    return {
        "name": f"{fid}-{slug}",
        "vuln_class": finding.get("vuln_type") or "unknown",
        "severity": finding.get("severity") or "LOW",
        "steps": [
            {"name": "baseline", "request": baseline_request, "expect": {"status": 200}},
            {"name": "exploit", "request": exploit_request, "expect": exploit_expect},
        ],
        "created": finding.get("last_updated") or _utcnow_iso(),
        "finding_ref": {
            "id": fid,
            "endpoint": endpoint,
            "parameter": finding.get("parameter") or "",
            "vuln_type": finding.get("vuln_type") or "",
        },
    }


def _dump(doc: dict) -> str:
    if yaml is not None:
        return yaml.safe_dump(doc, sort_keys=True, default_flow_style=False)
    import json
    return json.dumps(doc, indent=2, sort_keys=True)


def export_regression_tests(domain: str, out_dir: str | None = None) -> dict:
    """Write one regression-test YAML file per confirmed finding for a domain.

    Non-confirmed findings and findings with no PoC request are skipped.
    File names are stable (`<finding_id>.yaml`) and content is sorted-key,
    so a re-export over unchanged findings produces byte-identical output —
    safe to diff in version control.

    Args:
        domain: target domain (same sanitisation as the rest of intel/notes).
        out_dir: override output directory; defaults to
            `.burp-intel/<domain>/regression/`.

    Returns:
        {"written": int, "skipped": int, "out_dir": str}
    """
    findings_path = _safe_findings_path(domain)
    store = _load_findings_file(findings_path)
    findings = store.get("findings", []) or []

    workspace_root = findings_path.parent
    target_dir = Path(out_dir) if out_dir else workspace_root / "regression"
    target_dir.mkdir(parents=True, exist_ok=True)

    written = 0
    skipped = 0
    for finding in findings:
        if str(finding.get("status") or "").lower() != "confirmed":
            skipped += 1
            continue
        doc = finding_to_regression_yaml(finding, workspace_root)
        if not doc:
            skipped += 1
            continue
        fid = finding.get("id") or "unknown"
        file_path = target_dir / f"{fid}.yaml"
        file_path.write_text(_dump(doc), encoding="utf-8")
        written += 1

    return {"written": written, "skipped": skipped, "out_dir": str(target_dir)}
