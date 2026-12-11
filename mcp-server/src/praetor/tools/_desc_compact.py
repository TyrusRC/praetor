"""Compact description tier for tool-listing tools.

`describe_tools`, `pick_tool`, and `list_tier1_tools` return docstrings for
hundreds of tools in a single call. Full docstrings average ~400 token each —
the listing cost dwarfs the task. A compact one-liner (≤80 char) replaces the
description when `detail='short'`. `detail='full'` keeps the old docstring,
so callers who need the full schema still get it.

The compact text is sourced in three tiers:
1. Hard-coded dict `COMPACT_DESCRIPTIONS` — hand-written one-liners for
   high-frequency tools. These are stable and accurate.
2. First line of the docstring, truncated to 80 characters — the automatic
   fallback for any tool not in the dict.
3. Empty string — if neither source is available.
"""

from __future__ import annotations

MAX_COMPACT_LEN = 80

COMPACT_DESCRIPTIONS: dict[str, str] = {
    # Scanning + probing
    "auto_probe": "Knowledge-driven vuln sweep across captured endpoints.",
    "list_knowledge": "List KB categories; filter by tech, chains_from, min_severity.",
    "search_knowledge": "BM25 search across KB descriptions and craft guidance.",
    "get_knowledge": "Fetch a KB category's full contexts and payloads.",
    "run_vigil": "Full-coverage web DAST + WSTG checks — default first call.",
    "run_groma": "Network port scan + CVE check — default first call.",
    "scan_url": "Burp Pro active scan on a single URL.",
    "quick_scan": "Fast active scan with small profile.",
    "fuzz_parameter": "Smart param fuzz with anomaly detection.",
    "fuzz_api_schema": "Schema-aware API fuzzer.",
    "concurrent_requests": "Parallel HTTP replays through Burp.",
    "batch_probe": "Multi-target probe batch.",
    # Recon / surface
    "discover_attack_surface": "Map endpoints + tech + hidden params.",
    "full_recon": "End-to-end surface recon pipeline.",
    "discover_common_files": "Probe .git, .env, backups, exposed paths.",
    "discover_hidden_parameters": "Find undocumented request parameters.",
    "detect_tech_stack": "Fingerprint framework and server stack.",
    "crawl_target": "Burp crawler on a target root.",
    "browser_crawl": "Headless-browser crawl for SPA / JS routes.",
    # Burp surface
    "get_proxy_history": "List Burp Proxy history entries (paginated).",
    "get_sitemap": "Return Burp sitemap for a host.",
    "get_request_detail": "Fetch raw bytes + headers for one Burp index.",
    "search_history": "Query Burp history by URL / method / status.",
    "annotate_request": "Tag + colour one Burp request.",
    "annotate_bulk": "Tag + colour many Burp requests in one call.",
    "send_to_repeater": "Open a Burp request in Repeater.",
    "send_to_intruder": "Load a Burp request into Intruder.",
    "send_raw_request": "Send a raw HTTP request (bare headers).",
    "curl_request": "cURL-style HTTP request through Burp.",
    "session_request": "Request with a saved session (cookies / token).",
    "repeater_resend": "Resend an existing Repeater tab.",
    "resend_with_modification": "Replay captured request with field edits.",
    "probe_with_diff": "Replay + auto-diff vs baseline.",
    # Findings + reporting
    "save_finding": "Persist a verified finding (7-gate pipeline).",
    "assess_finding": "Gate check before save (7 Q + verdict).",
    "get_findings": "Return saved findings (paginated / filtered).",
    "get_findings_for_endpoint": "Findings scoped to one endpoint.",
    "generate_report": "Render a pentest / red-team report.",
    "lock_findings": "Freeze findings as shipped.",
    "unlock_finding": "Revert a frozen finding to editable.",
    "mark_finding_false_positive": "Delete a FP (hard-delete, no tombstone).",
    "format_finding_for_platform": "Format a finding for HackerOne / Bugcrowd.",
    "goldfish_review": "Fresh-eyes reviewer for HIGH / CRITICAL candidates.",
    # Intel + memory
    "load_target_intel": "Load per-domain memory (summary_only + since_ts delta).",
    "save_target_intel": "Persist per-domain memory.",
    "coverage_summary": "Coverage matrix summary per domain.",
    "check_target_freshness": "Check whether prior intel is stale.",
    "load_checkpoint": "Load last checkpoint.",
    "write_checkpoint": "Persist a phase-boundary checkpoint.",
    "sync_workspace": "Regenerate derived files and surface drift.",
    "check_scope": "Check a URL against configured scope.",
    "configure_scope": "Set in-scope / out-of-scope rules.",
    "get_scope": "Return current scope config.",
    # Auth + session
    "test_auth_matrix": "Probe authz across saved auth states.",
    "test_login_bypass": "Login-bypass probe set.",
    "test_rate_limit": "Rate-limit / lockout probe.",
    "compare_auth_states": "Diff responses across auth states for IDOR.",
    "create_session": "Save a new auth state.",
    "list_sessions": "List saved auth states.",
    "delete_session": "Delete a saved auth state.",
    # Vulns (confirm / escalate)
    "confirm_sqli": "Confirm SQL injection on a parameter.",
    "confirm_xss": "Confirm reflected / stored / DOM XSS.",
    "confirm_ssrf": "Confirm SSRF (OAST-backed).",
    "confirm_rce": "Confirm RCE with a benign marker.",
    "confirm_idor": "Confirm IDOR with cross-user access.",
    "confirm_ssti": "Confirm SSTI expression execution.",
    "confirm_xxe": "Confirm XXE (OAST-backed).",
    "confirm_xpath": "Confirm XPath injection.",
    "confirm_ldap": "Confirm LDAP injection.",
    "confirm_nosql": "Confirm NoSQL injection.",
    "confirm_padding_oracle": "Confirm padding-oracle flaw.",
    "confirm_race_condition": "Confirm a race-condition impact.",
    "confirm_second_order": "Confirm a second-order injection.",
    "confirm_email_injection": "Confirm email-header injection.",
    "confirm_cache_deception": "Confirm web-cache deception.",
    "escalate_lfi": "Escalate LFI to code exec / sensitive read.",
    "escalate_ssrf": "Escalate SSRF (metadata / internal reach).",
    "escalate_sqli": "Escalate SQLi (dump / write / RCE).",
    "escalate_idor": "Escalate IDOR (write / privilege).",
    "escalate_open_redirect": "Escalate open redirect (token / OAuth).",
    "escalate_prototype_pollution": "Escalate prototype-pollution.",
    # Defense / posture (new)
    "emit_detection_pack": "Build Sigma + Suricata + Falco pack per finding.",
    "profile_av_evasion": "Static AV / Defender signature scorer.",
    "detect_mdm_posture": "Identify Intune / JAMF / WS1 from host dump.",
    "mdm_evasion_hints": "Public evasion notes per MDM family.",
    "inventory_m365_defender": "Classify M365 Defender tier + blind spots.",
    "identify_edr_stack": "Identify EDR family from processes + drivers.",
    "scan_target_response_for_operator_exfil": "Scan target reply for exfil-prompt pattern.",
    "inspect_for_prompt_injection": "Scan payload / reply for prompt-injection shape.",
    # Dashboard + graph
    "serve_dashboard": "Open localhost dashboard view.",
    "stop_dashboard": "Stop the dashboard server.",
    "engagement_graph": "Render findings + kill-chain graph (HTML).",
    "get_integration_urls": "Return dashboard / report / log URLs.",
    # KB + intel upkeep
    "propose_kb_patterns": "Suggest KB matcher updates from confirmed findings.",
    "verify_skill_integrity": "Verify skill / KB file checksum.",
    "rebuild_skill_manifest": "Rebuild the skill checksum manifest.",
    # OOB
    "start_local_oob": "Start local OOB HTTP logger.",
    "stop_local_oob": "Stop the local OOB server.",
    "get_local_oob_interactions": "Return captured OOB interactions.",
    "generate_collaborator_payload": "Return a Burp Collaborator subdomain.",
    "get_collaborator_interactions": "Poll Collaborator for hits.",
    # Vuln diff
    "snapshot_host_inventory": "Save per-host SBOM + CVE snapshot.",
    "diff_host_inventory": "Diff two snapshots for new CVE / KEV.",
    # Tool discovery (these three themselves)
    "pick_tool": "Pick the best tool for a task.",
    "list_tier1_tools": "Tier-1 hunt-loop entry points.",
    "describe_tools": "Return schemas for named tools (batch).",
    "search_tools": "Keyword-search the tool catalog.",
}


def get_compact(name: str, docstring: str | None = None) -> str:
    """Return the compact one-liner for a tool.

    Picks hardcoded text first, else first line of ``docstring`` truncated
    to :data:`MAX_COMPACT_LEN`, else an empty string.
    """
    hard = COMPACT_DESCRIPTIONS.get(name)
    if hard:
        return hard[:MAX_COMPACT_LEN]
    if not docstring:
        return ""
    first = docstring.strip().splitlines()[0].strip() if docstring.strip() else ""
    if len(first) <= MAX_COMPACT_LEN:
        return first
    return first[: MAX_COMPACT_LEN - 1].rstrip() + "…"


def apply_compact(tool_dict: dict, detail: str = "short") -> dict:
    """Return a copy of ``tool_dict`` with ``description`` compacted.

    ``detail='full'`` returns the dict unchanged (backward-compat). Any
    other value triggers compaction.
    """
    if detail == "full":
        return dict(tool_dict)
    out = dict(tool_dict)
    name = out.get("tool") or out.get("name") or ""
    doc = out.get("description") or out.get("doc") or ""
    out["description"] = get_compact(name, doc)
    return out


__all__ = [
    "COMPACT_DESCRIPTIONS",
    "MAX_COMPACT_LEN",
    "apply_compact",
    "get_compact",
]
