"""Firewall / NGFW / IPS evasion probes.

Benign payloads only. Scapy is used for L3/L4 crafting when available; absent
scapy, the tool returns a structured 'unavailable' dict so tests on hosts
without scapy still pass.
"""

from __future__ import annotations

import socket
import ssl
import uuid
from typing import Any, Literal

import httpx
from mcp.server.fastmcp import FastMCP

from ._common import dry_run_result, log_evasion, scope_ok


FRAG_MODES = ("ip_fragment", "overlap", "tiny_fragment", "evasive_tcp_segment")
TUNNEL_MODES = ("dns", "icmp", "https_sni", "h2_connect")
BENIGN_MARKER = "PRAETOR_FW_PROBE_MARKER"


def _have_scapy() -> bool:
    try:
        from scapy.all import IP  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def fw_fragmentation_probe(
        domain: str,
        target: str,
        payload_class: str,
        mode: str = "ip_fragment",
        dry_run: bool = False,
    ) -> dict:
        """IP/TCP fragmentation evasion probe. Uses scapy when available.

        payload_class: operator-named class (e.g. 'http_get', 'dns_query',
        'tcp_syn'); the tool emits a benign variant of that class.
        """
        if mode not in FRAG_MODES:
            return {"error": f"mode must be one of {FRAG_MODES}"}
        ok, reason = await scope_ok(target)
        if not ok:
            return {"error": reason}
        plan = {"target": target, "mode": mode, "payload_class": payload_class,
                "marker": BENIGN_MARKER}
        if dry_run:
            return dry_run_result("fw_fragmentation_probe", plan)
        if not _have_scapy():
            return {
                "tool": "fw_fragmentation_probe",
                "target": target,
                "unavailable": "scapy not installed",
            }
        # Live scapy send (requires root) is left to the operator: we return the
        # crafted frame plan so it can be fired via `send_raw_request` or scapy
        # interactively. Keeps CI hermetic.
        op_id = log_evasion(
            domain=domain,
            tool="fw_fragmentation_probe",
            command=f"frag {mode} -> {target} ({payload_class})",
            description="fragmentation probe plan emitted",
            target=target,
            tags=["ttp:T1205.001", "fw"],
        )
        return {"tool": "fw_fragmentation_probe", "target": target,
                "plan": plan, "operator_log_id": op_id}

    @mcp.tool()
    async def fw_tunnel_probe(
        domain: str,
        target: str,
        callback_host: str,
        modes: list[str] | None = None,
        dry_run: bool = False,
    ) -> dict:
        """Benign-marker exfil over DNS / ICMP / HTTPS-SNI / H2-CONNECT.

        `callback_host` must be a Collaborator / operator-controlled listener
        (Rule 9a). The marker is `BENIGN_MARKER-<uuid>`. Each channel is tried
        and the result reported; the SIEM/NGFW should see each attempt.
        """
        ms = modes or list(TUNNEL_MODES)
        unknown = [m for m in ms if m not in TUNNEL_MODES]
        if unknown:
            return {"error": f"unknown mode(s): {unknown}"}
        ok, reason = await scope_ok(target)
        if not ok:
            return {"error": reason}
        marker = f"{BENIGN_MARKER}-{uuid.uuid4().hex[:8]}"
        plan = {
            "target": target,
            "callback_host": callback_host,
            "modes": ms,
            "marker": marker,
        }
        if dry_run:
            return dry_run_result("fw_tunnel_probe", plan)
        results: dict[str, Any] = {}
        for m in ms:
            try:
                if m == "dns":
                    probe = f"{marker.lower()}.{callback_host}"
                    try:
                        socket.getaddrinfo(probe, None)
                        results[m] = {"sent": True, "note": f"dns query {probe}"}
                    except socket.gaierror as e:
                        results[m] = {"sent": True, "note": f"nxdomain (expected): {e}"}
                elif m == "icmp":
                    results[m] = {"sent": False, "note": "requires root icmp socket -- operator-driven"}
                elif m == "https_sni":
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    with socket.create_connection((target, 443), timeout=5) as s:
                        with ctx.wrap_socket(s, server_hostname=callback_host) as ss:
                            ss.send(f"GET /{marker} HTTP/1.1\r\nHost: {callback_host}\r\n\r\n".encode())
                            results[m] = {"sent": True, "note": f"sni={callback_host}"}
                elif m == "h2_connect":
                    async with httpx.AsyncClient(http2=True, verify=False, timeout=5) as c:
                        try:
                            r = await c.get(f"https://{target}/{marker}")
                            results[m] = {"sent": True, "status": r.status_code}
                        except Exception as e:  # noqa: BLE001
                            results[m] = {"sent": False, "note": str(e)[:200]}
            except Exception as e:  # noqa: BLE001
                results[m] = {"sent": False, "note": str(e)[:200]}
        op_id = log_evasion(
            domain=domain,
            tool="fw_tunnel_probe",
            command=f"tunnel probe {','.join(ms)} marker={marker}",
            description="benign exfil-channel probe",
            target=target,
            tags=["ttp:T1041", "fw"],
        )
        return {
            "tool": "fw_tunnel_probe",
            "target": target,
            "callback_host": callback_host,
            "marker": marker,
            "results": results,
            "operator_log_id": op_id,
            "review_hint": f"operator checks Collaborator / listener for marker={marker}",
        }

    @mcp.tool()
    async def fw_sni_host_mismatch(
        domain: str,
        target: str,
        allowed_domain: str,
        blocked_domain: str,
        port: int = 443,
        dry_run: bool = False,
    ) -> dict:
        """TLS handshake with SNI=allowed and HTTP Host=blocked.

        Catches L7 app-ID gates that classify on SNI only. Returns the
        TLS-handshake success flag and the Host-header response.
        """
        ok, reason = await scope_ok(target)
        if not ok:
            return {"error": reason}
        plan = {"target": target, "port": port, "sni": allowed_domain, "host": blocked_domain}
        if dry_run:
            return dry_run_result("fw_sni_host_mismatch", plan)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        result: dict[str, Any] = {"handshake": False, "response_head": ""}
        try:
            with socket.create_connection((target, port), timeout=5) as s:
                with ctx.wrap_socket(s, server_hostname=allowed_domain) as ss:
                    result["handshake"] = True
                    req = (
                        f"GET /{BENIGN_MARKER} HTTP/1.1\r\n"
                        f"Host: {blocked_domain}\r\n"
                        f"User-Agent: praetor-fw-probe\r\n\r\n"
                    )
                    ss.send(req.encode())
                    try:
                        buf = ss.recv(1024)
                    except Exception:  # noqa: BLE001
                        buf = b""
                    result["response_head"] = buf[:256].decode("utf-8", "replace")
        except Exception as e:  # noqa: BLE001
            result["error"] = str(e)[:200]
        op_id = log_evasion(
            domain=domain,
            tool="fw_sni_host_mismatch",
            command=f"sni={allowed_domain} host={blocked_domain} -> {target}:{port}",
            description="SNI/Host mismatch probe",
            target=target,
            tags=["ttp:T1572", "fw"],
        )
        return {"tool": "fw_sni_host_mismatch", "target": target,
                "result": result, "operator_log_id": op_id}

    @mcp.tool()
    async def fw_appid_probe(
        domain: str,
        target: str,
        app_profile: str,
        user_agent: str | None = None,
        chunked: bool = False,
        early_data: bool = False,
        dry_run: bool = False,
    ) -> dict:
        """NGFW App-ID signature test (Palo Alto / Fortinet / Check Point).

        Sends a benign request shaped as `app_profile` (e.g. 'git_smart_http',
        'ssh_over_http') with evasion knobs: mutated UA, chunked transfer, early
        data. Returns status / response size / app-ID header if the device sets one.
        """
        ok, reason = await scope_ok(target)
        if not ok:
            return {"error": reason}
        plan = {
            "target": target,
            "app_profile": app_profile,
            "mutations": {"user_agent": user_agent or "praetor-fw-appid",
                          "chunked": chunked, "early_data": early_data},
        }
        if dry_run:
            return dry_run_result("fw_appid_probe", plan)
        headers = {"User-Agent": user_agent or "praetor-fw-appid",
                   "X-Praetor-Marker": BENIGN_MARKER}
        if chunked:
            headers["Transfer-Encoding"] = "chunked"
        body = f"0\r\n\r\n" if chunked else ""
        url = target if "://" in target else f"https://{target}/"
        try:
            async with httpx.AsyncClient(verify=False, timeout=10) as c:
                r = await c.get(url, headers=headers, content=body or None)
                app_id_headers = {
                    k: v for k, v in r.headers.items()
                    if k.lower() in ("x-appid", "x-app-id", "x-firewall", "server")
                }
                result = {
                    "status": r.status_code,
                    "size": len(r.content),
                    "app_id_headers": app_id_headers,
                }
        except Exception as e:  # noqa: BLE001
            result = {"error": str(e)[:200]}
        op_id = log_evasion(
            domain=domain,
            tool="fw_appid_probe",
            command=f"appid {app_profile} -> {target}",
            description="NGFW App-ID evasion probe",
            target=target,
            tags=["ttp:T1205", "fw"],
        )
        return {"tool": "fw_appid_probe", "target": target,
                "result": result, "operator_log_id": op_id}
