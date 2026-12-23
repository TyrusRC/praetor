"""Professional pentest report generation.

Submodules:
  - lifecycle  : load_intel, purge_false_positives, status sets
  - severity   : honest_severity, cvss_v4_vector, severity_sort_key
  - builders   : executive summary, finding section, methodology, coverage
  - platforms  : HackerOne / Bugcrowd / Intigriti / Immunefi templates
"""

from datetime import datetime, timezone

from mcp.server.fastmcp import FastMCP

from praetor import client
from praetor.tools.report.builders import (
    build_coverage_section,
    build_disclaimer,
    build_executive_summary,
    build_finding_section,
    build_glossary,
    build_killchain_section,
    build_limitations_section,
    build_methodology_section,
    build_standards_mapping,
    build_compliance_matrix,
    build_coverage_attestation,
)
from praetor.tools.report.lifecycle import (
    HARD_DELETE_STATUSES,
    REPORTABLE_STATUSES,
    load_intel,
    purge_false_positives,
)
from praetor.tools.report.platforms import format_platform_finding
from praetor.tools.report.severity import severity_sort_key
from praetor.tools.report import completion_judge  # noqa: F401 — W37-B: binds submodule for server.register
from praetor.tools.report._attack_map import build_attack_map_section
from praetor.tools.report._html import markdown_to_html, wrap_html
from praetor.tools.workspace import ensure_workspace


def register(mcp: FastMCP):

    @mcp.tool()
    async def generate_report(
        domain: str,
        format: str = "pentest",
        platform: str = "",
        include_coverage: bool = False,
        include_suspected: bool = False,
        audience: str = "client",
    ) -> str:
        """Generate a professional pentest report from saved findings. True-positives only; hard-deletes false positives.

        Args:
            domain: Target domain
            format: 'pentest' (CVSS findings report), 'executive', 'findings',
                or 'redteam' (kill-chain / ATT&CK narrative + objective impact,
                from the operator log — the adversarial deliverable for a
                red-team engagement, per the Phase-0 objective).
            platform: '' or 'hackerone', 'bugcrowd', 'intigriti', 'immunefi'
            include_coverage: Append the internal test-coverage matrix
                (parameters/categories tested). Default False — Rule 16a: the
                client report carries confirmed findings and impact, not
                activity counts. Enable only for an internal coverage artifact.
            include_suspected: Include suspected/stale findings (default False)
            audience: 'client' (default) strips operator bookkeeping — Burp
                logger/proxy indices, .burp-intel paths, replay tables, FP-purge
                counts. 'internal' keeps them for your own verification pass.
                A client report that cites Burp indices cannot be acted on by
                the reader and reads as raw tool output. 'blue' appends a
                detection pack (Sigma / Suricata / Falco rule candidates
                sourced from the confirmed findings) for the defender to tune
                their SIEM / IDS / runtime policy against — emitted by
                `emit_detection_pack`.
        """
        audience_norm = (audience or "client").strip().lower()
        internal = audience_norm == "internal"
        blue = audience_norm == "blue"
        compliance = audience_norm == "compliance"
        # 1) Hard-delete false positives BEFORE loading.
        _kept, deleted_count = await purge_false_positives(domain)

        findings_data = load_intel(domain, "findings")
        profile = load_intel(domain, "profile")
        coverage = load_intel(domain, "coverage") if include_coverage else {}

        findings = findings_data.get("findings", [])

        # Merge Burp's in-memory findings, applying same FP filter. Burp's
        # store is per-instance, not per-engagement: scope the merge to this
        # domain only, or a prior engagement still in Burp's memory could
        # leak its findings into THIS client report (same class of bug fixed
        # in notes/save/_systemic.py's duplicate gate — fixed here too).
        from praetor.tools.notes._helpers import _domain_from_endpoint
        domain_lc = (domain or "").lower()
        burp_data = await client.get("/api/notes/findings")
        if "error" not in burp_data:
            for jf in burp_data.get("findings", []):
                if jf.get("status") in HARD_DELETE_STATUSES:
                    continue
                if domain_lc and _domain_from_endpoint(jf.get("endpoint", "")).lower() != domain_lc:
                    continue
                if not any(
                    f.get("endpoint") == jf.get("endpoint") and
                    (f.get("title") == jf.get("title") or f.get("vulnerability_type") == jf.get("title"))
                    for f in findings
                ):
                    findings.append(jf)

        # 2) True-positives-only gate.
        total_before_filter = len(findings)
        if not include_suspected:
            findings = [f for f in findings if f.get("status") in REPORTABLE_STATUSES]
        excluded_non_confirmed = total_before_filter - len(findings)

        if not findings:
            msg_parts = [f"No reportable (status='confirmed') findings for {domain}."]
            if deleted_count:
                msg_parts.append(f"Hard-deleted {deleted_count} likely_false_positive entries.")
            if excluded_non_confirmed:
                msg_parts.append(
                    f"Excluded {excluded_non_confirmed} suspected/stale findings — "
                    "verify them via the verify-finding skill, or pass include_suspected=True for a draft."
                )
            return " ".join(msg_parts)

        findings.sort(key=lambda f: severity_sort_key(f.get("severity", "INFO")))
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        # Single-finding platform shortcut.
        if platform and len(findings) == 1:
            return format_platform_finding(findings[0], platform, domain)

        # Full report assembly.
        sections = []
        if format in ("pentest", "executive"):
            sections.append(f"# Security Assessment Report: {domain}")
            sections.append(f"**Date:** {now}")
            # Purge/exclusion tallies are engagement bookkeeping. They tell the
            # reader how the sausage was made and invite "what were the other
            # 12?" — operator-only.
            if internal and deleted_count:
                sections.append(f"_Pre-flight: hard-deleted {deleted_count} likely_false_positive findings._")
            if internal and excluded_non_confirmed and not include_suspected:
                sections.append(
                    f"_Excluded {excluded_non_confirmed} suspected/stale findings (true-positives-only gate)._"
                )
            sections.append("")
            sections.append(build_executive_summary(findings, domain, profile, internal=internal))

        if format == "executive":
            return "\n".join(sections)

        if compliance:
            # Compliance deliverable: executive summary + per-standard matrix,
            # then one condensed finding block per entry. Strips killchain /
            # methodology / detection pack sections to keep the audit artifact
            # focused on standards coverage.
            sections.append("")
            sections.append(build_compliance_matrix(findings))
            sections.append("")
            sections.append("## Findings")
            sections.append("")
            for i, finding in enumerate(findings, 1):
                sections.append(build_finding_section(finding, i, internal=False))
            sections.append("")
            sections.append(build_coverage_attestation(domain))
            sections.append("")
            sections.append(build_limitations_section())
            return "\n".join(sections)

        if format == "redteam":
            # Adversarial deliverable: kill-chain narrative + ATT&CK + objective
            # impact, not a CVSS-sorted finding list (that's the pentest format).
            sections.append(f"# Red Team Assessment: {domain}")
            sections.append(f"**Date:** {now}")
            sections.append("")
            sections.append(build_executive_summary(findings, domain, profile, internal=internal))
            sections.append("")
            sections.append(build_killchain_section(domain, findings, internal=internal))
            attack_map = await build_attack_map_section(domain)
            if attack_map:
                sections.append("")
                sections.append(attack_map)
            if include_coverage and coverage:
                sections.append("")
                sections.append(build_coverage_section(coverage, internal=internal))
            return "\n".join(sections)

        if format == "pentest":
            sections.append("")
            sections.append(build_methodology_section())

        sections.append("")
        sections.append("## Findings")
        sections.append("")
        for i, finding in enumerate(findings, 1):
            sections.append(build_finding_section(finding, i, internal=internal))

        attack_map = await build_attack_map_section(domain)
        if attack_map:
            sections.append("")
            sections.append(attack_map)

        if include_coverage and coverage:
            sections.append(build_coverage_section(coverage, internal=internal))

        if blue:
            from praetor.tools.defense.emit_tool import build_detection_pack
            pack = build_detection_pack(domain, format="all")
            sections.append("")
            sections.append("## Blue-Team Detection Pack")
            sections.append("")
            sections.append(
                f"Sigma: {len(pack.get('sigma', []))} rules. "
                f"Suricata: {len(pack.get('suricata', []))} rules. "
                f"Falco: {len(pack.get('falco', []))} rules."
            )
            if pack.get("suricata"):
                sections.append("")
                sections.append("### Suricata")
                sections.append("```")
                sections.extend(pack["suricata"])
                sections.append("```")
            if pack.get("sigma"):
                sections.append("")
                sections.append("### Sigma (first 5 rules)")
                sections.append("```json")
                import json as _json
                sections.append(_json.dumps(pack["sigma"][:5], indent=2))
                sections.append("```")

        if format == "pentest":
            sections.append("")
            sections.append(build_standards_mapping(findings))
            sections.append("")
            sections.append(build_limitations_section())
            sections.append("")
            sections.append("## Recommendations")
            sections.append("")
            sections.append("1. Address CRITICAL and HIGH findings immediately")
            sections.append("2. Schedule MEDIUM findings for the next development sprint")
            sections.append("3. Review LOW/INFO findings during regular security reviews")
            sections.append("4. Re-test after remediation to verify fixes")
            sections.append("")
            sections.append(build_glossary())
            sections.append("")
            sections.append(build_disclaimer())

        return "\n".join(sections)

    @mcp.tool()
    async def export_report_html(
        domain: str,
        format: str = "pentest",
        audience: str = "client",
        include_coverage: bool = False,
        include_suspected: bool = False,
    ) -> str:
        """Render the report to a self-contained HTML file with a live attack-path map.

        Runs generate_report, converts the markdown to HTML, and renders the
        embedded Mermaid **Attack Path Map & Next Steps** via mermaid.js (CDN) —
        so a pentester / red-teamer opens it in a browser and sees, visually, how
        the confirmed findings chain to impact and the single next proof that
        unlocks each objective still out of reach. Written to
        `.burp-intel/<domain>/reports/<domain>-report.html`.

        Args:
            domain: Target domain.
            format: pentest (default) / redteam / executive / findings.
            audience: client (default, strips operator bookkeeping) / internal.
            include_coverage: append the internal coverage matrix.
            include_suspected: include suspected/stale findings.
        """
        md = await generate_report(
            domain, format=format, platform="",
            include_coverage=include_coverage,
            include_suspected=include_suspected, audience=audience,
        )
        if md.startswith("No reportable") or md.startswith("Finding "):
            return md
        title = (f"{'Red Team' if format == 'redteam' else 'Security'} "
                 f"Assessment — {domain}")
        html_doc = wrap_html(title, markdown_to_html(md))
        safe = "".join(c if c.isalnum() or c in ".-_" else "_" for c in domain) or "target"
        out = ensure_workspace(domain)["reports"] / f"{safe}-report.html"
        try:
            out.write_text(html_doc, encoding="utf-8")
        except OSError as exc:
            return f"Error writing HTML report: {exc}"
        return (f"Wrote {out} ({len(html_doc)} bytes). Open in a browser — the "
                "Attack Path Map & Next Steps renders via mermaid.js.")

    @mcp.tool()
    async def format_finding_for_platform(
        domain: str,
        finding_id: str,
        platform: str,
    ) -> str:
        """Format a specific saved finding for a bug-bounty platform.

        Args:
            domain: Target domain
            finding_id: Finding ID (e.g. 'f001') from save_target_intel
            platform: 'hackerone' | 'bugcrowd' | 'intigriti' | 'immunefi'
        """
        findings_data = load_intel(domain, "findings")
        findings = findings_data.get("findings", [])

        for f in findings:
            if f.get("id") == finding_id:
                return format_platform_finding(f, platform, domain)

        return f"Finding {finding_id} not found for {domain}. Available: {[f.get('id') for f in findings[:10]]}"
