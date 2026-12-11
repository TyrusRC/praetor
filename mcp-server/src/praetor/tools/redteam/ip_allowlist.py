"""Vendor-agnostic IP-allowlist enforcement auditor.

Verifies whether a service enforces its IP allowlist CONSISTENTLY across all of
its surfaces (web UI, REST/GraphQL API, git, Pages, LFS, package registry, raw,
webhooks — whatever the operator lists) and reports the GAPS for remediation.

Benign by construction — read-only recon of the ORG'S OWN control:
  * ONE request per surface per vantage; identity/whoami/refs/HEAD/GET only.
  * No writes, no brute-force, no credential guessing, no data exfiltration —
    the response body is kept only as a small status-marker snippet.
  * The operator-supplied auth credential is REDACTED everywhere (output, logs,
    operator log): shape only (`ghp_...4f2a`), never the value.
  * No IP spoofing (it does not work against a TCP allowlist). Reaching an
    on-list source is done by the operator routing a probe through an in-scope
    allowlisted egress (`baseline_proxy` / `proxy`) — the pivot, built with
    Praetor's already-sanctioned tunnelling tools.

RoE: the operator owns authorization for the service under audit (SoW names it).

Enforcement model (per surface):
  off_list  = probe via `proxy` (or direct) — the vantage under audit, presumed
              NOT on the allowlist.
  on_list   = probe via `baseline_proxy` — a known-allowlisted positive control
              (optional; enables the differential).

  single (no baseline):  off BLOCKED -> ENFORCED | off ALLOWED -> GAP | else INCONCLUSIVE
  differential:          off BLOCKED + on ALLOWED -> ENFORCED
                         off ALLOWED (either on) -> GAP
                         off BLOCKED + on BLOCKED -> INCONCLUSIVE (surface down / bad pivot)

Module layout: helpers (constants, parsing, verdict, probe builders, network
pre-flights) live in `_ip_allowlist_core.py`; this module is just the register()
entry point and the `ip_allowlist_coverage` MCP tool.
"""

from __future__ import annotations

import os
from typing import Any

import httpx
from mcp.server.fastmcp import FastMCP

from ._ip_allowlist_core import (
    DEFAULT_BLOCK_PHRASES,
    STANDARD_SPOOF_HEADERS,
    _FMT_CAP,
    _IP_FORMAT_HEADERS,
    _MATCH_WINDOW,
    _SNIPPET,
    _SPOOF_CAP,
    _SPOOF_DECOY_IP,
    _check_source_bind,
    _coerce_surface,
    _ip_format_header_set,
    _ip_format_probes,
    _ip_format_variants,
    _parse_blocked_status,
    _parse_surfaces,
    _presets,
    _probe,
    _probe_verdict,
    _redact,
    _shape_secret,
    _socks_available,
    _spoof_header_value,
    _spoof_probes,
    _surface_verdict,
)
from ._oplog import record_action


async def _probe_spoofed(client: httpx.AsyncClient, surface: dict, auth_value: str,
                         timeout: int, header: str, value: str
                         ) -> tuple[int | None, str, str]:
    """One READ-ONLY probe with a single client-IP header injected.

    Lives in this module (not _ip_allowlist_core) so test-level
    `mock.patch.object(ipa, "_probe", ...)` catches the inner _probe call.
    The spoof header is added on top of the surface's own headers so the app
    sees the trusted value.
    """
    spoofed = dict(surface)
    merged = dict(surface.get("headers") or {})
    merged[header] = value
    spoofed["headers"] = merged
    return await _probe(client, spoofed, auth_value, timeout)


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def ip_allowlist_coverage(
        surfaces: Any = "",
        auth_header: str = "",
        auth_env: str = "",
        proxy: str = "",
        baseline_proxy: str = "",
        blocked_status: str = "403,451",
        blocked_regex: str = "",
        spoof_headers: str = "",
        spoof_value: str = "127.0.0.1",
        source_bind: str = "",
        preset: str = "",
        domain: str = "",
        timeout: int = 20,
    ) -> dict:
        """Audit whether a service enforces its IP allowlist across ALL surfaces.

        Vendor-agnostic. Read-only recon of the org's OWN control (RoE names the
        service). ONE request per surface per vantage; the auth credential is
        REDACTED in every returned/logged string.

        Args:
            surfaces: the endpoints to test. Accepts (a) a JSON array of
                {label,url,method?,headers?,body?} objects, or (b) a
                newline/semicolon-delimited list where each line is
                `label|url|method`, `label url method`, or a bare url.
                method defaults to GET.
            auth_header: Authorization header VALUE sent on every probe
                (e.g. 'Bearer ghp_...', 'token ...', 'SSWS ...'). REDACTED.
            auth_env: name of an env var to read the auth value from when
                auth_header is empty (inline auth_header wins).
            proxy: egress for the off_list probe — the vantage under audit,
                presumed NOT allowlisted. socks5://host:port or http://host:port.
                Empty = direct/current source. (SOCKS needs the httpx[socks]
                extra; if absent the run returns a clear error.)
            baseline_proxy: egress for the on_list probe — a KNOWN-allowlisted
                positive control (the pivot through an in-scope foothold).
                Given -> each surface is probed through BOTH vantages and a
                differential is computed.
            blocked_status: comma list of statuses that mean allowlist-block
                (default '403,451').
            blocked_regex: if set, a blocked status is only a block when the
                body matches this regex; if unset, default allowlist phrases are
                used as the corroboration heuristic.
            spoof_headers: header-trust probe mode (distinct from a network
                allowlist — tests whether the APP trusts a client-IP header as
                its ACL source). Empty = off. 'auto' = the standard set
                (X-Forwarded-For, X-Real-IP, X-Client-IP, True-Client-IP,
                CF-Connecting-IP, X-Originating-IP, X-Forwarded-Host, Forwarded).
                Or a comma list of header names. When set, each surface whose
                BASELINE probe was BLOCKED gets one extra READ-ONLY probe per
                header injecting spoof_value; X-Forwarded-For and Forwarded also
                get leftmost/rightmost parser-differential variants. A spoof
                probe that returns 2xx = HEADER_TRUST_BYPASS. Capped at
                ~12 extra probes/surface. When set, the IP-BEARING headers
                (X-Forwarded-For, X-Real-IP, X-Client-IP, True-Client-IP,
                CF-Connecting-IP, X-Originating-IP — NOT X-Forwarded-Host /
                Forwarded) ALSO get one probe per ALTERNATE ENCODING of
                spoof_value (dotless-decimal, octal, hex-octet, hex-dword,
                short form, IPv6-mapped, trailing dot). A format probe that
                returns 2xx = IP_FORMAT_BYPASS (partial-match / prefix-allowlist
                class, n8n CVE-2025-68949). Capped at ~24 extra probes/surface,
                separate from the header-trust budget.
            spoof_value: the trusted/loopback IP injected into the spoof headers,
                and the IP whose alternate encodings are generated for the
                IP-format probes (default '127.0.0.1').
            source_bind: OPTIONAL local source IP to bind outgoing connections
                to (httpx local_address). This is the HONEST way to test a real
                source-IP prefix/near-IP acceptance flaw: source the probe from
                an IP you CONTROL (adjacent to a trusted entry) — NOT spoofing,
                which is impossible for TCP. Requires an operator-owned address
                assigned to a local interface; if the host cannot bind it the run
                returns a clear error instead of proceeding.
            preset: optional convenience expansion of benign identity probes —
                'github' | 'gitlab' | 'okta' | 'generic'. Merged with `surfaces`.
                gitlab/okta self-managed hosts read $PRAETOR_ALLOWLIST_BASE.
            domain: engagement key for the operator log (recon evidence).
            timeout: per-request seconds (default 20).

        Returns a matrix dict: {source, baseline, source_bind, auth,
        results:[{label,url,method, off_list:{status,verdict},
        on_list?:{status,verdict}, verdict, evidence,
        header_trust?:[{header,position,status,verdict}],
        ip_format?:[{header,format,value,status,verdict}]}], gaps:[labels],
        header_bypasses:[{label,header,position}],
        ip_format_bypasses:[{label,header,format,value}], summary}. verdict is
        ENFORCED / GAP / INCONCLUSIVE; header_trust / ip_format and their
        top-level bypass lists appear only when spoof mode is on.
        """
        auth_value = auth_header.strip() or (os.environ.get(auth_env, "").strip() if auth_env else "")
        auth_shape = _shape_secret(auth_value)

        base = os.environ.get("PRAETOR_ALLOWLIST_BASE", "").strip()
        surface_list = _presets(preset, base) if preset else []
        surface_list += _parse_surfaces(surfaces)
        if not surface_list:
            return {"error": "No surfaces to test. Supply `surfaces` (JSON array or "
                             "newline/semicolon list) and/or a `preset`."}

        blocked_statuses = _parse_blocked_status(blocked_status)

        # SOCKS proxies need the httpx[socks] extra — degrade with a clear error.
        for p in (proxy, baseline_proxy):
            if p.strip().lower().startswith("socks") and not _socks_available():
                return {"error": "SOCKS proxy requested but the httpx[socks] extra "
                                 "(socksio) is not installed. Use an http:// proxy, "
                                 "or `uv pip install httpx[socks]`.",
                        "proxy": proxy, "baseline_proxy": baseline_proxy}

        # Optional real-source-IP binding — honest prefix/near-IP test, no spoof.
        bind = source_bind.strip()
        if bind:
            bind_err = _check_source_bind(bind)
            if bind_err:
                return {"error": bind_err, "source_bind": bind}

        source = proxy.strip() or "direct"
        differential = bool(baseline_proxy.strip())
        spoof_probe_list = _spoof_probes(spoof_headers, spoof_value)
        ip_format_probe_list = _ip_format_probes(spoof_headers, spoof_value)

        common = dict(follow_redirects=False,
                      headers={"User-Agent": "praetor-allowlist-audit"})

        def _mk_client(proxy_url: str | None) -> httpx.AsyncClient:
            # local_address binding needs an explicit transport (also carries the
            # proxy); without it, the plain client keeps the existing behaviour.
            if bind:
                transport = httpx.AsyncHTTPTransport(
                    local_address=bind, proxy=proxy_url, verify=True)
                return httpx.AsyncClient(transport=transport, **common)
            return httpx.AsyncClient(proxy=proxy_url, verify=True, **common)

        off_client = _mk_client(proxy.strip() or None)
        on_client = _mk_client(baseline_proxy.strip()) if differential else None

        results: list[dict] = []
        header_bypasses: list[dict] = []
        ip_format_bypasses: list[dict] = []
        try:
            for surf in surface_list:
                off_status, off_body, off_err = await _probe(off_client, surf, auth_value, timeout)
                off_raw, off_note = _probe_verdict(off_status, off_body, blocked_statuses, blocked_regex)

                on_raw: str | None = None
                on_entry = None
                on_note = ""
                if on_client is not None:
                    on_status, on_body, on_err = await _probe(on_client, surf, auth_value, timeout)
                    on_raw, on_note = _probe_verdict(on_status, on_body, blocked_statuses, blocked_regex)
                    on_entry = {"status": on_status, "verdict": on_raw}

                verdict = _surface_verdict(off_raw, on_raw)
                # Evidence: bounded snippet, auth redacted.
                snippet = _redact((off_err or off_body or "").strip(), auth_value, auth_env)[:_SNIPPET]
                evidence = f"off:{off_note}"
                if on_raw is not None:
                    evidence += f" | on:{on_note}"
                if snippet:
                    evidence += f" | body:{snippet}"

                row = {
                    "label": surf["label"],
                    "url": surf["url"],
                    "method": surf.get("method", "GET"),
                    "off_list": {"status": off_status, "verdict": off_raw},
                    "verdict": verdict,
                    "evidence": _redact(evidence, auth_value)[:400],
                }
                if on_entry is not None:
                    row["on_list"] = on_entry

                # Header-trust probes (additive; does NOT change the verdict above).
                # Only when baseline (off_list) was BLOCKED — an already-ALLOWED
                # surface is a GAP already; probing it would double-count (N/A).
                if spoof_probe_list:
                    header_trust: list[dict] = []
                    if off_raw == "BLOCKED":
                        for sp in spoof_probe_list:
                            s_status, s_body, _ = await _probe_spoofed(
                                off_client, surf, auth_value, timeout,
                                sp["header"], sp["value"])
                            s_raw, _ = _probe_verdict(s_status, s_body,
                                                      blocked_statuses, blocked_regex)
                            ht = "HEADER_TRUST_BYPASS" if s_raw == "ALLOWED" else s_raw
                            header_trust.append({
                                "header": sp["header"], "position": sp["position"],
                                "status": s_status, "verdict": ht,
                            })
                            if ht == "HEADER_TRUST_BYPASS":
                                header_bypasses.append({
                                    "label": surf["label"],
                                    "header": sp["header"],
                                    "position": sp["position"],
                                })
                    row["header_trust"] = header_trust

                # IP-format normalisation probes (additive; verdict unchanged).
                # Same gate as header-trust: only a BLOCKED baseline surface is
                # worth re-probing with an alternate encoding of the trusted IP.
                if ip_format_probe_list:
                    ip_format: list[dict] = []
                    if off_raw == "BLOCKED":
                        for fp in ip_format_probe_list:
                            f_status, f_body, _ = await _probe_spoofed(
                                off_client, surf, auth_value, timeout,
                                fp["header"], fp["value"])
                            f_raw, _ = _probe_verdict(f_status, f_body,
                                                      blocked_statuses, blocked_regex)
                            fv = "IP_FORMAT_BYPASS" if f_raw == "ALLOWED" else f_raw
                            ip_format.append({
                                "header": fp["header"], "format": fp["label"],
                                "value": fp["value"], "status": f_status,
                                "verdict": fv,
                            })
                            if fv == "IP_FORMAT_BYPASS":
                                ip_format_bypasses.append({
                                    "label": surf["label"],
                                    "header": fp["header"],
                                    "format": fp["label"],
                                    "value": fp["value"],
                                })
                    row["ip_format"] = ip_format
                results.append(row)
        finally:
            await off_client.aclose()
            if on_client is not None:
                await on_client.aclose()

        gaps = [r["label"] for r in results if r["verdict"] == "GAP"]
        enforced = sum(1 for r in results if r["verdict"] == "ENFORCED")
        inconc = sum(1 for r in results if r["verdict"] == "INCONCLUSIVE")
        summary = (f"{len(results)} surface(s): {enforced} ENFORCED, {len(gaps)} GAP, "
                   f"{inconc} INCONCLUSIVE"
                   + (f". GAPS: {', '.join(gaps)}" if gaps else ""))
        if spoof_probe_list:
            summary += (f". HEADER-TRUST BYPASSES: {len(header_bypasses)}"
                        + (" (" + ", ".join(sorted({b["label"] for b in header_bypasses}))
                           + ")" if header_bypasses else ""))
        if ip_format_probe_list:
            summary += (f". IP-FORMAT BYPASSES: {len(ip_format_bypasses)}"
                        + (" (" + ", ".join(sorted({b["label"] for b in ip_format_bypasses}))
                           + ")" if ip_format_bypasses else ""))

        # Operator log — benign recon of the control. Auth REDACTED in command.
        if domain:
            spoof_note = (f"{spoof_headers.strip()}({len(spoof_probe_list)}/surface,{spoof_value.strip()})"
                          if spoof_probe_list else "off")
            fmt_note = (f"{len(ip_format_probe_list)}/surface,{spoof_value.strip()}"
                        if ip_format_probe_list else "off")
            cmd = (f"ip_allowlist_coverage surfaces={len(surface_list)} source={source} "
                   f"baseline={baseline_proxy.strip() or 'none'} "
                   f"bind={bind or 'none'} "
                   f"auth={auth_shape or 'none'} blocked_status={sorted(blocked_statuses)} "
                   f"spoof={spoof_note} ip_format={fmt_note}")
            record_action(
                domain, "ip_allowlist_coverage", _redact(cmd, auth_value),
                description=f"IP-allowlist coverage audit: {summary}",
                source=source, target=f"{len(surface_list)} surface(s)",
                output=summary, tactic="Reconnaissance", technique="T1590",
                tags=["ip-allowlist", "control-audit", "read-only"],
            )

        return {
            "source": source,
            "baseline": baseline_proxy.strip() or None,
            "source_bind": bind or None,
            "auth": auth_shape or None,
            "results": results,
            "gaps": gaps,
            "header_bypasses": header_bypasses,
            "ip_format_bypasses": ip_format_bypasses,
            "summary": summary,
        }
