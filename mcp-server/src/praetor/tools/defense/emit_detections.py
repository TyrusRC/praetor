"""Blue-team detection emitters.

Pure functions that map one offensive finding (as stored in findings.json) to
one candidate blue-team rule. Three rule families:

  - Sigma  (YAML-shaped dict; dump with any YAML writer)
  - Suricata (string: one single-line `alert` rule)
  - Falco  (YAML-shaped dict: `rule`, `condition`, `output`, `priority`)

A finding without enough context (no vuln_type, no endpoint, no payload) returns
None. The emit tool skips a None and keeps going — a partial finding never
breaks the whole pack.

Design rules:
  - no I/O here (the emit tool owns disk)
  - no third-party deps (project rule: stdlib only)
  - the mapper key is the canonical vuln_type string from `_vuln_class`
  - every rule carries the finding_id and the vuln_type for traceback
"""

from __future__ import annotations

import re
from typing import Any, Optional

# ---------------------------------------------------------------- vuln -> regex

# Each entry: payload regex that flags the offensive request/response on the
# wire. Kept short — SOC tooling trips on long alternations. The regex is case
# insensitive on emit.
_PAYLOAD_REGEX: dict[str, str] = {
    "sqli": r"(?i)(union\s+select|sleep\s*\(|benchmark\s*\(|'\s*or\s*'1'\s*=\s*'1|--\s|/\*.*\*/)",
    "sqli_blind": r"(?i)(sleep\s*\(|benchmark\s*\(|waitfor\s+delay)",
    "xss": r"(?i)(<script|javascript:|onerror\s*=|onload\s*=|<svg[^>]*on)",
    "xss_dom": r"(?i)(document\.write|innerHTML\s*=|eval\s*\()",
    "ssrf": r"(127\.0\.0\.1|169\.254\.169\.254|localhost|metadata\.google|0\.0\.0\.0|\[::1\])",
    "path_traversal": r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f)",
    "lfi": r"(\.\./|/etc/passwd|/proc/self|php://filter|file://)",
    "cmd_injection": r"(;|\||&&|\|\||`|\$\(|%0a|%0d).*(id|whoami|uname|cat\s+/etc)",
    "xxe": r"(?i)(<!entity|<!doctype[^>]*system|file://|expect://)",
    "ssti": r"(\{\{.*\}\}|\{%.*%\}|\$\{.*\}|<%=.*%>)",
    "open_redirect": r"(?i)(https?://|//)[^\s/]+",
    "crlf_injection": r"(%0d%0a|\\r\\n)",
}

# vuln_type -> short SOC-ready title fragment (STE short form).
_TITLE: dict[str, str] = {
    "sqli": "SQL injection probe",
    "sqli_blind": "Blind SQL injection probe",
    "xss": "XSS probe",
    "xss_dom": "DOM XSS probe",
    "ssrf": "SSRF probe to internal address",
    "path_traversal": "Path traversal probe",
    "lfi": "Local file inclusion probe",
    "cmd_injection": "Command injection probe",
    "xxe": "XXE external-entity probe",
    "ssti": "Template injection probe",
    "open_redirect": "Open redirect probe",
    "crlf_injection": "CRLF injection probe",
}

# Sigma logsource category per class. `webserver` catches HTTP request
# streams; `dns` catches DNS exfil probes.
_SIGMA_CATEGORY: dict[str, str] = {
    "ssrf": "webserver",
    "sqli": "webserver",
    "sqli_blind": "webserver",
    "xss": "webserver",
    "xss_dom": "webserver",
    "path_traversal": "webserver",
    "lfi": "webserver",
    "cmd_injection": "webserver",
    "xxe": "webserver",
    "ssti": "webserver",
    "open_redirect": "webserver",
    "crlf_injection": "webserver",
}


# ---------------------------------------------------------------- helpers

def _vt(finding: dict[str, Any]) -> str:
    vt = finding.get("vulnerability_type") or finding.get("vuln_type") or ""
    return str(vt).strip().lower()


def _fid(finding: dict[str, Any]) -> str:
    return str(finding.get("id") or finding.get("finding_id") or "fx").strip() or "fx"


def _endpoint_path(finding: dict[str, Any]) -> str:
    ep = finding.get("endpoint") or ""
    if not ep:
        return ""
    m = re.match(r"^https?://[^/]+(/[^\s?#]*)", str(ep))
    if m:
        return m.group(1)
    if str(ep).startswith("/"):
        return str(ep).split("?")[0].split("#")[0]
    return ""


def _payload_regex(vt: str) -> Optional[str]:
    return _PAYLOAD_REGEX.get(vt)


def _title(vt: str) -> str:
    return _TITLE.get(vt, f"{vt or 'unknown'} probe")


# ---------------------------------------------------------------- emitters

def finding_to_sigma(finding: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Return one Sigma rule as a dict, or None on skip.

    The caller writes it with any YAML serializer. Shape follows the Sigma
    Spec v2: `title`, `id` (derived from finding id), `logsource.category`,
    `detection.selection.<field>|re`, `condition: selection`, `level`.
    """
    vt = _vt(finding)
    if not vt:
        return None
    regex = _payload_regex(vt)
    if not regex:
        return None

    fid = _fid(finding)
    path = _endpoint_path(finding)
    category = _SIGMA_CATEGORY.get(vt, "webserver")

    selection: dict[str, Any] = {"c-uri|re": regex}
    if path:
        selection["cs-uri-stem|startswith"] = path

    level = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
             "LOW": "low"}.get(str(finding.get("severity") or "").upper(), "medium")

    return {
        "title": _title(vt),
        "id": f"praetor-{fid}-{vt}",
        "status": "experimental",
        "description": f"Praetor detection candidate from finding {fid} ({vt}).",
        "references": [finding.get("endpoint") or ""],
        "tags": [f"praetor.finding.{fid}", f"praetor.class.{vt}"],
        "logsource": {"category": category, "product": "web"},
        "detection": {"selection": selection, "condition": "selection"},
        "level": level,
        "falsepositives": ["Legitimate scanner traffic", "Security QA"],
    }


# Suricata SID range: use the per-rule hash of (fid, vt) modulo a user range.
# The emit tool is allowed to rewrite the SID; we just pick something stable
# per finding so re-running produces the same number.
_SID_BASE = 2_900_000
_SID_WIDTH = 100_000


def _stable_sid(fid: str, vt: str) -> int:
    h = 0
    for ch in f"{fid}:{vt}":
        h = (h * 131 + ord(ch)) & 0xFFFFFFFF
    return _SID_BASE + (h % _SID_WIDTH)


def finding_to_suricata(finding: dict[str, Any]) -> Optional[str]:
    """Return one Suricata rule line, or None on skip."""
    vt = _vt(finding)
    if not vt:
        return None
    regex = _payload_regex(vt)
    if not regex:
        return None

    fid = _fid(finding)
    sid = _stable_sid(fid, vt)
    msg = f"PRAETOR {vt} candidate ({fid})"

    # For SSRF with internal address we inspect the request body + URI.
    # For injection classes we inspect the URI and the raw request body.
    # Suricata uses PCRE; wrap the regex in /.../i.
    pcre = f'/{regex}/i' if not regex.startswith("(?i)") else f"/{regex[4:]}/i"

    # Keep it on one line; SOC tooling rejects multi-line rules.
    return (
        f'alert http any any -> any any '
        f'(msg:"{msg}"; flow:established,to_server; '
        f'pcre:"{pcre}"; '
        f'classtype:web-application-attack; '
        f'sid:{sid}; rev:1; '
        f'metadata:praetor_finding {fid}, praetor_class {vt};)'
    )


def finding_to_falco(finding: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Return one Falco rule as a dict, or None on skip.

    Falco runs on kernel syscalls — not HTTP. The useful mapping is the
    post-exploit shape of each class:

      - cmd_injection / ssti → unexpected shell spawn under a web server
      - lfi / path_traversal → open of a sensitive file by a web server
      - sqli / sqli_blind    → unusual DB client spawn (skipped here —
        the DB side is covered by Sigma)
      - ssrf                 → outbound connect to a metadata/local address

    Everything else returns None; Sigma + Suricata already cover the
    network/HTTP layer for them.
    """
    vt = _vt(finding)
    if not vt:
        return None

    fid = _fid(finding)
    rule_name = f"praetor_{fid}_{vt}"

    if vt in {"cmd_injection", "ssti"}:
        cond = (
            "spawned_process and proc.pname in (nginx, apache2, httpd, "
            "node, python, python3, java, php-fpm, gunicorn) and "
            "proc.name in (sh, bash, dash, zsh, csh, ksh)"
        )
        output = (
            f"Web-server spawned a shell (finding {fid}) "
            "user=%user.name proc=%proc.name parent=%proc.pname cmd=%proc.cmdline"
        )
    elif vt in {"lfi", "path_traversal"}:
        cond = (
            "open_read and fd.name in (/etc/passwd, /etc/shadow, "
            "/proc/self/environ, /root/.ssh/id_rsa) and "
            "proc.name in (nginx, apache2, httpd, node, python, python3, "
            "java, php-fpm, gunicorn)"
        )
        output = (
            f"Web-server read a sensitive file (finding {fid}) "
            "file=%fd.name proc=%proc.name cmd=%proc.cmdline"
        )
    elif vt == "ssrf":
        cond = (
            "outbound and fd.sip in (169.254.169.254, 127.0.0.1) and "
            "proc.name in (nginx, apache2, httpd, node, python, python3, "
            "java, php-fpm, gunicorn)"
        )
        output = (
            f"Web-server reached metadata/local address (finding {fid}) "
            "dst=%fd.sip proc=%proc.name cmd=%proc.cmdline"
        )
    else:
        return None

    priority = {"CRITICAL": "CRITICAL", "HIGH": "WARNING", "MEDIUM": "NOTICE",
                "LOW": "INFORMATIONAL"}.get(
        str(finding.get("severity") or "").upper(), "WARNING")

    return {
        "rule": rule_name,
        "desc": f"Praetor detection candidate from finding {fid} ({vt}).",
        "condition": cond,
        "output": output,
        "priority": priority,
        "tags": ["praetor", f"finding:{fid}", f"class:{vt}"],
    }


# ---------------------------------------------------------------- oplog -> rule

def oplog_entry_to_sigma(entry: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Map one operator-log entry to a Sigma User-Agent / path-pattern rule.

    The oplog records what the operator SENT. A blue team that wants to catch
    the same attacker reruns the same probe class from the same tool, so
    `tool` + `host` + request method are the useful selector.
    """
    tool = str(entry.get("tool") or "").strip()
    host = str(entry.get("host") or "").strip()
    method = str(entry.get("method") or "").strip().upper()
    if not tool or not host:
        return None

    selection: dict[str, Any] = {"cs-host": host}
    if method:
        selection["cs-method"] = method

    rid = f"{tool}-{host}-{entry.get('seq', 0)}"
    return {
        "title": f"Praetor tool traffic: {tool} against {host}",
        "id": f"praetor-oplog-{rid}",
        "status": "experimental",
        "description": (
            "Praetor operator-log candidate. Flags traffic that matches the "
            "target host + method observed in the engagement ledger."
        ),
        "logsource": {"category": "webserver", "product": "web"},
        "detection": {"selection": selection, "condition": "selection"},
        "level": "low",
        "tags": [f"praetor.tool.{tool}", f"praetor.host.{host}"],
        "falsepositives": ["Legitimate test traffic from the same tool"],
    }
