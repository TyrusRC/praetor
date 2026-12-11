"""save_finding — the gated write path for a pentest finding (Rule 10c).

Thin orchestration: validation gates live in _gates.py (pure, error-or-None);
the Burp submit + local persist + Organizer hook live in _persist.py.
"""

from mcp.server.fastmcp import FastMCP

from praetor.tools.report.severity import cvss4_for_finding

from .._helpers import _domain_from_endpoint
from . import _gates
from ._persist import handle_false_positive, submit_and_persist


def register(mcp: FastMCP):
    @mcp.tool()
    async def save_finding(
        title: str,
        description: str,
        evidence: dict,
        severity: str = "INFO",
        endpoint: str = "",
        evidence_text: str = "",
        reproductions: list[dict] | None = None,
        chain_with: list[str] | None = None,
        status: str = "suspected",
        domain: str = "",
        parameter: str = "",
        vuln_type: str = "",
        confidence: float = 0.5,
        impact: str = "",
        remediation: str = "",
        poc_request: str = "",
        reproduction_steps: list[str] | None = None,
        cwe: str = "",
        cvss_vector: str = "",
        network_exposure: str = "",
        exploit_demonstrated: bool = False,
        force_recon_gate: bool = False,
        human_verified: bool = False,
        overrides: list[str] | None = None,
    ) -> str:
        """Save a pentest finding. Requires prior assess_finding(). Burp hard-rejects missing evidence.

        The report renders only what is stored here. A field left empty is a
        section the deliverable omits — it is never filled in later from
        recollection, which is how reports end up describing a PoC nobody ran.

        Args:
            title: Short finding title.
            description: Detailed vulnerability description.
            evidence: Dict with proxy_history_index or collaborator_interaction_id.
            severity: CRITICAL/HIGH/MEDIUM/LOW/INFO. Operator-locked — wins over advisor's inferred severity.
            endpoint: Affected URL/endpoint.
            evidence_text: Freeform proof string for the report.
            reproductions: Required for timing/blind vuln_types (>=3 dicts with proxy_history_index/elapsed_ms/status_code, per Rule 10a).
            chain_with: Required for NEVER-SUBMIT vuln_types — list of finding IDs for the chain.
            status: suspected/confirmed/stale/likely_false_positive.
            domain: Target domain for persistent .burp-intel storage.
            parameter: Parameter name (dedup key).
            vuln_type: Vuln class (e.g. sqli, xss, sqli_blind).
            confidence: 0.0-1.0 score.
            impact: What an attacker GAINS — whose data, which action, what they
                obtain that they could not get legitimately. Required for
                MEDIUM and above: a finding that cannot state this is what
                programs close as Informative.
            remediation: The fix, specific to this endpoint/parameter.
            poc_request: Raw HTTP request that demonstrates the issue.
            reproduction_steps: Cold-start steps a triager can follow.
            cwe: CWE id (e.g. 'CWE-89'). Blank falls back to the class map.
            cvss_vector: Explicit CVSS 4.0 vector. Blank derives one from
                vuln_type + evidence shape flags; the derived band is
                cross-checked against `severity`.
            network_exposure: Reachability of the affected surface — internet
                (default) / internal / ip_allowlist / vpn_only / adjacent /
                local / physical. Anything but internet sets CVSS Modified
                Attack Vector, dropping the band (e.g. an IP-allowlisted backend
                scores its true internal risk instead of a raw CRITICAL).
            exploit_demonstrated: True when a working exploit was actually run
                (not theory) → CVSS Exploit Maturity E:A.
            force_recon_gate: Bypass session-start recon gate (Rule 20a); only if recon is in flight and not yet persisted.
            human_verified: Operator confirmed visually in Burp/DevTools. Logged in metadata.
            overrides: Audit-trailed gate bypasses (R20), each "<gate>:<reason>".
        """
        # Severity is operator-locked. Validate but don't auto-adjust.
        valid_severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
        severity_upper = (severity or "INFO").upper()
        if severity_upper not in valid_severities:
            return (
                f"Error: invalid severity '{severity}'. Must be one of: "
                f"{', '.join(sorted(valid_severities))}. Operator owns severity choice; "
                f"see user-override skill for guidance."
            )
        severity = severity_upper

        try:
            confidence = max(0.0, min(1.0, float(confidence)))
        except (TypeError, ValueError):
            confidence = 0.5

        # Tool-call format guard (malformed parameter block → empty fields).
        leak_err = _gates.evidence_leak_gate(evidence_text)
        if leak_err is not None:
            return leak_err

        resolved_domain = domain or _domain_from_endpoint(endpoint)

        # ── Status='likely_false_positive' shortcut ────────────────────
        if (status or "").lower() == "likely_false_positive":
            return await handle_false_positive(
                resolved_domain, endpoint, vuln_type, title, parameter
            )

        override_set = {(o.split(":", 1)[0] if ":" in o else o).strip().lower()
                        for o in (overrides or [])}

        # ── Pre-persist validation gates (error string aborts the save) ──
        never_err = _gates.never_submit_gate(
            vuln_type, chain_with, override_set, endpoint, evidence_text)
        if never_err is not None:
            return never_err

        info_err = _gates.info_gate(severity, title, override_set)
        if info_err is not None:
            return info_err

        impact_err = _gates.impact_gate(severity, impact, override_set)
        if impact_err is not None:
            return impact_err

        scanner_err = _gates.scanner_proof_gate(
            evidence_text, evidence, reproductions, human_verified,
            impact, description, override_set
        )
        if scanner_err is not None:
            return scanner_err

        eq_err = _gates.evidence_quality_gate(
            severity, poc_request, impact, evidence_text, override_set
        )
        if eq_err is not None:
            return eq_err

        control_probe_err = _gates.control_probe_gate(vuln_type, evidence, override_set)
        if control_probe_err is not None:
            return control_probe_err

        # Reachability + real-exploit facts drive the CVSS environmental/threat
        # metrics (MAV / E) so an internal-only or IP-allowlisted finding scores
        # its true band instead of the internet-facing default. Stored on the
        # finding's evidence so the vector is reproducible (Rule 14d).
        if isinstance(evidence, dict):
            if network_exposure:
                evidence.setdefault("network_exposure", network_exposure)
            if exploit_demonstrated:
                evidence.setdefault("exploit_demonstrated", True)
            # Compliance-mapping: fold standards IDs (WSTG/ASVS/CWE/CAPEC/PCI/NIST)
            # for this vuln class into evidence["refs"] when the caller gave none.
            # Lets reports render compliance tables without the operator hand-typing
            # every mapping. See knowledge/compliance_map.json.
            if not evidence.get("refs"):
                try:
                    from praetor.tools._compliance import refs_for_class
                    _refs = refs_for_class(vuln_type)
                    if _refs:
                        evidence["refs"] = _refs
                except Exception:
                    pass
        cvss4_vector, cvss4_severity = cvss4_for_finding(
            vuln_type, evidence=evidence if isinstance(evidence, dict) else {},
            explicit_vector=cvss_vector,
        )
        cvss_err = _gates.severity_cvss_gate(
            severity, cvss4_vector, cvss4_severity, vuln_type, title, override_set
        )
        if cvss_err is not None:
            return cvss_err

        systemic_err = await _gates.systemic_gate(
            resolved_domain, status, vuln_type, endpoint, parameter, title, override_set
        )
        if systemic_err is not None:
            return systemic_err

        recon_err = _gates.recon_gate(resolved_domain, force_recon_gate, override_set)
        if recon_err is not None:
            return recon_err

        chain_err = _gates.chain_with_gate(chain_with, resolved_domain)
        if chain_err is not None:
            return chain_err

        # ── Zero-noise submit to Burp, then local persist + Organizer hook ──
        result = await submit_and_persist(
            title=title,
            description=description,
            severity=severity,
            endpoint=endpoint,
            evidence_text=evidence_text,
            evidence=evidence,
            vuln_type=vuln_type,
            status=status,
            reproductions=reproductions,
            chain_with=chain_with,
            human_verified=human_verified,
            overrides=overrides,
            parameter=parameter,
            confidence=confidence,
            impact=impact,
            remediation=remediation,
            poc_request=poc_request,
            reproduction_steps=reproduction_steps,
            cwe=cwe,
            cvss4_vector=cvss4_vector,
            cvss4_severity=cvss4_severity,
            resolved_domain=resolved_domain,
        )
        # Non-blocking notices: surface quality gaps visible on save, not at report time.
        repro_notice = _gates.repro_steps_notice(severity, reproduction_steps, override_set)
        if repro_notice:
            result = f"{result}\n\n{repro_notice}"
        eq_notice = _gates.evidence_quality_notice(
            severity, poc_request, impact, evidence_text, override_set
        )
        if eq_notice:
            result = f"{result}\n\n{eq_notice}"
        control_probe_notice = _gates.control_probe_notice(vuln_type, evidence, override_set)
        if control_probe_notice:
            result = f"{result}\n\n{control_probe_notice}"

        # Post-save hooks: incremental graph + chain detection (G1 + G2).
        if resolved_domain:
            finding_dict = {
                "id": "",
                "vuln_type": vuln_type, "endpoint": endpoint,
                "parameter": parameter, "severity": severity,
                "status": status, "chain_with": chain_with or [],
                "title": title,
            }
            # G1: incremental graph append (one node + edges, no full re-scan).
            try:
                import asyncio
                from praetor.tools.intel.findings_graph import append_finding_to_graph
                new_edges = await asyncio.to_thread(
                    append_finding_to_graph, resolved_domain, finding_dict)
                if new_edges:
                    result = f"{result}\n\nGraph: {new_edges} new edge(s) added."
            except Exception:
                pass  # fail-open: graph is advisory

            # G2: auto-detect escalation chains.
            try:
                from praetor.tools.exploit._chain_detector import detect_chains_for_finding
                chains = detect_chains_for_finding(resolved_domain, finding_dict)
                if chains:
                    names = [c.get("pattern", "?") for c in chains[:3]]
                    result = (
                        f"{result}\n\nCHAIN CANDIDATES DETECTED: {', '.join(names)}. "
                        f"Run detect_chains('{resolved_domain}') for details."
                    )
            except Exception:
                pass  # fail-open: chain detection is advisory
        return result
