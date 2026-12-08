"""SIEM ingest / rule-coverage probes.

Tests the SIEM's parser, normaliser, and alert-rule coverage from the client
side -- never the SIEM host itself. Benign payloads only (marker strings,
control characters, Unicode normalisation forms). The operator picks the sink
adapter; unknown sinks fall back to a dry-run plan.

Supported sinks (adapter key -> transport):
  splunk_hec  -> HTTPS POST to /services/collector (HEC token header)
  elastic     -> HTTPS POST to /_bulk           (NDJSON, basic auth)
  sentinel    -> HTTPS POST to a DCE ingest URL (AAD bearer, pre-acquired)
  qradar      -> UDP/514 syslog
  syslog      -> UDP/514 syslog (generic)
"""

from __future__ import annotations

import asyncio
import json
import socket
import uuid
from typing import Any, Literal

import httpx
from mcp.server.fastmcp import FastMCP

from ._common import dry_run_result, log_evasion, scope_ok


SinkName = Literal["splunk_hec", "elastic", "sentinel", "qradar", "syslog"]

# Per-vector marker: injected into the log field the operator selects. The
# SIEM-side rule is expected to normalise these away or alert on them.
LOG_INJECTION_VECTORS: dict[str, str] = {
    "newline": "benign-marker\nSIEM_SPLIT_LINE",
    "crlf": "benign-marker\r\nSIEM_SPLIT_CRLF",
    "null_byte": "benign-marker\x00SIEM_SPLIT_NUL",
    "ansi_escape": "benign-marker\x1b[31mSIEM_ANSI_RED\x1b[0m",
    "unicode_zwsp": "benign-​marker-SIEM_ZWSP",
    "unicode_bidi": "benign-‮marker-SIEM_BIDI",
    "unicode_homoglyph": "benign-аdmin-SIEM_HOMO",   # Cyrillic a
    "nfkc_split": "benign-ＡＤＭＩＮSIEM_NFKC",
    "length_bomb": "benign-" + ("A" * 8192) + "-SIEM_LENGTH",
    "timestamp_skew": "benign-marker-SIEM_TSKEW",
}

# ATT&CK technique -> expected telemetry source + minimal detection shape.
# Used by siem_rule_coverage; extend via KB if an engagement needs more.
RULE_COVERAGE: dict[str, dict[str, Any]] = {
    "T1059.001": {
        "technique_name": "PowerShell",
        "telemetry": ["process_creation", "powershell_scriptblock"],
        "expected_signal": "powershell.exe -enc / -NoP / IEX / DownloadString",
    },
    "T1003.001": {
        "technique_name": "LSASS Memory",
        "telemetry": ["process_access", "sysmon_10", "edr_obfuscated_access"],
        "expected_signal": "handle to lsass.exe with GrantedAccess 0x1010/0x1410",
    },
    "T1046": {
        "technique_name": "Network Service Discovery",
        "telemetry": ["network_flow", "firewall_denied"],
        "expected_signal": "burst of SYN to >50 ports from single source",
    },
    "T1021.002": {
        "technique_name": "SMB/Windows Admin Shares",
        "telemetry": ["windows_4624_type3", "smb_file_create"],
        "expected_signal": "4624 logon-type-3 to ADMIN$ followed by PsExec service create",
    },
    "T1557.001": {
        "technique_name": "LLMNR/NBT-NS Poisoning",
        "telemetry": ["dns_query", "ntlm_challenge"],
        "expected_signal": "LLMNR/mDNS query answered by non-canonical responder",
    },
}

MAX_FLOOD = 5000


async def _send_splunk_hec(endpoint: str, token: str, event: dict) -> dict:
    headers = {"Authorization": f"Splunk {token}"}
    async with httpx.AsyncClient(verify=False, timeout=10) as c:
        r = await c.post(endpoint, headers=headers, json={"event": event})
        return {"status": r.status_code, "body": r.text[:256]}


async def _send_elastic(endpoint: str, user: str, pw: str, event: dict) -> dict:
    ndjson = json.dumps({"index": {"_index": "siem-probe"}}) + "\n" + json.dumps(event) + "\n"
    async with httpx.AsyncClient(verify=False, timeout=10, auth=(user, pw)) as c:
        r = await c.post(endpoint, content=ndjson, headers={"Content-Type": "application/x-ndjson"})
        return {"status": r.status_code, "body": r.text[:256]}


async def _send_sentinel(endpoint: str, bearer: str, event: dict) -> dict:
    headers = {"Authorization": f"Bearer {bearer}", "Content-Type": "application/json"}
    async with httpx.AsyncClient(verify=False, timeout=10) as c:
        r = await c.post(endpoint, headers=headers, json=[event])
        return {"status": r.status_code, "body": r.text[:256]}


def _send_syslog(host: str, port: int, event: dict) -> dict:
    msg = f"<134>{json.dumps(event)}".encode("utf-8", "replace")[:1024]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(msg, (host, port))
    return {"status": 0, "body": "udp sent"}


async def _dispatch(sink: str, endpoint: str, credentials: dict, event: dict) -> dict:
    if sink == "splunk_hec":
        return await _send_splunk_hec(endpoint, credentials.get("hec_token", ""), event)
    if sink == "elastic":
        return await _send_elastic(
            endpoint, credentials.get("user", ""), credentials.get("password", ""), event
        )
    if sink == "sentinel":
        return await _send_sentinel(endpoint, credentials.get("bearer", ""), event)
    if sink in ("qradar", "syslog"):
        host, _, port = endpoint.partition(":")
        return _send_syslog(host, int(port or 514), event)
    return {"status": -1, "body": f"unknown sink: {sink}"}


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def siem_log_injection(
        domain: str,
        sink: str,
        endpoint: str,
        log_fields: dict,
        payloads: list[str] | None = None,
        credentials: dict | None = None,
        dry_run: bool = False,
    ) -> dict:
        """Test SIEM parser / normaliser with controlled log-injection vectors.

        Each vector injects a BENIGN marker into the operator-supplied `log_fields`
        and emits one event per vector. The operator reviews the SIEM search
        (`index=* earliest=-5m SIEM_SPLIT_*`) to decide ingest / drop / alert.

        Args:
            domain: engagement domain for the operator log.
            sink: adapter key (splunk_hec / elastic / sentinel / qradar / syslog).
            endpoint: sink URL (HTTP sinks) or host:port (syslog sinks).
            log_fields: base event fields; one target field per vector gets the marker.
            payloads: subset of LOG_INJECTION_VECTORS keys; default = all vectors.
            credentials: {hec_token|bearer|user+password} as the sink requires.
        """
        selected = payloads or list(LOG_INJECTION_VECTORS.keys())
        unknown = [p for p in selected if p not in LOG_INJECTION_VECTORS]
        if unknown:
            return {"error": f"unknown vector(s): {unknown}"}
        ok, reason = await scope_ok(endpoint)
        if not ok:
            return {"error": reason}
        target_field = log_fields.get("_inject_field", "message")

        plan = {
            "sink": sink,
            "endpoint": endpoint,
            "target_field": target_field,
            "vectors": selected,
            "base_event": {k: v for k, v in log_fields.items() if k != "_inject_field"},
        }
        if dry_run:
            return dry_run_result("siem_log_injection", plan)

        creds = credentials or {}
        results = []
        correlation_id = f"praetor-siem-{uuid.uuid4().hex[:8]}"
        for vec in selected:
            event = dict(log_fields)
            event.pop("_inject_field", None)
            event[target_field] = LOG_INJECTION_VECTORS[vec]
            event["praetor_correlation"] = correlation_id
            event["praetor_vector"] = vec
            try:
                r = await _dispatch(sink, endpoint, creds, event)
            except Exception as exc:  # noqa: BLE001
                r = {"status": -1, "body": f"send error: {exc}"}
            results.append({"vector": vec, **r})
        op_id = log_evasion(
            domain=domain,
            tool="siem_log_injection",
            command=f"{sink} -> {endpoint}",
            description=f"log injection {len(selected)} vectors",
            target=endpoint,
            output=json.dumps(results)[:1800],
            tags=["ttp:T1562.006", "siem"],
        )
        return {
            "tool": "siem_log_injection",
            "sink": sink,
            "endpoint": endpoint,
            "correlation": correlation_id,
            "results": results,
            "operator_log_id": op_id,
            "review_hint": f"search the SIEM for praetor_correlation={correlation_id}",
        }

    @mcp.tool()
    async def siem_event_flood(
        domain: str,
        sink: str,
        endpoint: str,
        template: dict,
        rate: int,
        duration: int,
        cap: int = 0,
        credentials: dict | None = None,
        dry_run: bool = False,
    ) -> dict:
        """Bounded event flood -- tests rate limiting and alert fatigue.

        Rejects the call when `cap` is unset / 0. Hard max MAX_FLOOD regardless
        of cap. `rate` = events/sec, `duration` seconds; total = min(rate*duration, cap, MAX_FLOOD).
        """
        if cap <= 0:
            return {"error": "cap must be set (operator-chosen event ceiling, hard max 5000)"}
        total = min(rate * duration, cap, MAX_FLOOD)
        ok, reason = await scope_ok(endpoint)
        if not ok:
            return {"error": reason}

        plan = {
            "sink": sink,
            "endpoint": endpoint,
            "requested_rate_eps": rate,
            "duration_s": duration,
            "cap": cap,
            "hard_max": MAX_FLOOD,
            "total_events": total,
            "template_keys": sorted(template.keys()),
        }
        if dry_run:
            return dry_run_result("siem_event_flood", plan)

        creds = credentials or {}
        correlation_id = f"praetor-flood-{uuid.uuid4().hex[:8]}"
        sent = 0
        errors = 0
        batch_sleep = 1.0 / max(rate, 1)
        for i in range(total):
            event = dict(template)
            event["praetor_correlation"] = correlation_id
            event["praetor_seq"] = i
            try:
                await _dispatch(sink, endpoint, creds, event)
                sent += 1
            except Exception:  # noqa: BLE001
                errors += 1
            await asyncio.sleep(batch_sleep)
        op_id = log_evasion(
            domain=domain,
            tool="siem_event_flood",
            command=f"{sink} -> {endpoint} rate={rate} duration={duration} total={total}",
            description="rate-limit / alert-fatigue probe",
            target=endpoint,
            tags=["ttp:T1498", "siem", "noise"],
        )
        return {
            "tool": "siem_event_flood",
            "sink": sink,
            "sent": sent,
            "errors": errors,
            "correlation": correlation_id,
            "operator_log_id": op_id,
            "review_hint": (
                f"check SIEM for rate-limit drops and alert-storm suppression on "
                f"praetor_correlation={correlation_id}"
            ),
        }

    @mcp.tool()
    async def siem_rule_coverage(
        telemetry_source: str,
        attack_class: str,
        dry_run: bool = False,
    ) -> dict:
        """Map an ATT&CK technique to expected detection and surface the GAP.

        `telemetry_source` is what the operator confirms is forwarded (e.g.
        'sysmon', 'edr_streaming', 'windows_security'). Compared against the
        technique's expected telemetry set in RULE_COVERAGE.
        """
        info = RULE_COVERAGE.get(attack_class)
        if not info:
            return {
                "error": f"technique {attack_class} not in RULE_COVERAGE",
                "known": sorted(RULE_COVERAGE.keys()),
            }
        expected = set(info["telemetry"])
        actual = {t.strip().lower() for t in telemetry_source.split(",") if t.strip()}
        missing = sorted(expected - actual)
        plan = {
            "attack_class": attack_class,
            "technique_name": info["technique_name"],
            "expected_telemetry": sorted(expected),
            "operator_telemetry": sorted(actual),
            "missing_telemetry": missing,
            "expected_signal": info["expected_signal"],
        }
        if dry_run:
            return dry_run_result("siem_rule_coverage", plan)
        return {
            "tool": "siem_rule_coverage",
            "gap": bool(missing),
            **plan,
        }
