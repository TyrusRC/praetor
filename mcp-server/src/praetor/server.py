"""Praetor MCP Server - Claude Code as pentesting brain."""

from mcp.server.fastmcp import FastMCP

from praetor._schema_slim import slim_descriptions, slim_tool_schemas
from praetor._tool_rag import filter_tools_by_relevance as _rag_filter
from praetor.tools import (
    read, analyze, send, correlate, collaborate, notes,
    scanner, utility, testing, export, resources, dom, scope, session, payloads, scan, edge,
    intel, cve, report, recon, recon_extended, transform, repeater, macro, scanner_control,
    proxy_control, extract, browser, advisor, testing_extended, burp_tools, dom_probe,
    prompts, resources_mcp, mutate, exploit, auth, vuln, research, harvest, dom_xss_executed,
    xss_impact, decision_tools,
    bucket_urls, scope_extra, wordlist, secrets, analysis, security,
    shadow_repeater, easm, recon_pd, waf_bypass,
    sca, llm_redteam, k8s_audit, vulnwalker, httpql,
    cloud_audit, iac_scan, ci_audit, visual_easm,
    source_aware, mantis_audit, mobile, cua_probe, sast_handoff, pyexploit,
    http3_probe, h2_probe, local_llm, mcptox, expedition,
    web_llm_sweep, grpc_probe, saml_xsw_probe, dns_rebind_probe,
    postmessage_probe, csp_analyzer, sse_probe, scan_llm_infra,
    auth_negotiate, mcp_jsonrpc_probe,
    cve_variant_probe,
    version_delta,
    smart_js_analyze,
    smart_request_triage,
    extract_batch,
    extract_structured,
    sveltekit_probe,
    nuxt_island_probe,
    graphql_csrf_probe,
    struts2_ognl_probe,
    mcp_enumerate,
    predict_paths,
    grpc_path_canonicalization_probe,
    fastmcp_openapi_ssrf_probe,
    apollo_federation_probe,
    graphql_entities_injection_probe,
    spring_grpc_thread_leak_probe,
    claude_code_hook_scanner,
    mcp_stdio_shell_meta_probe,
    mcp_schema_drift,
    rre_chain_finder,
    unicode_normalize_split_probe,
    bopla_probe,
    clean_room_confirm,
    burp_ui,
    gallery,
    gcp_key_audit,
    secret_audit,
    nmap_report,
    owasp_asi_top10,
    a2a_agent_card_probe,
    mcp_invisible_unicode,
    adhoc_probe,
    webrtc_probe,
    workspace,
    oplog,
    ocr_read,
    prune_tool_output,
    redteam,
    evasion,
    network,
    offline,
    router,
    evidence,
    assurance,
    hub,
    fuzzing,
    burp_settings,
    noise_governor_tool,
    evasion_tool,
    pipeline_tool,
    skills_access,
    agents_access,
    host_bootstrap,
    prompts_access,
    knowledge_access,
    lane_control,
    decide,
    code_owners,
    llm_config,
    threat_intel,
)
from praetor.tools.defense import emit_tool as defense_emit_tool

mcp = FastMCP(
    "praetor",
    instructions="""You are connected to Burp Suite via the Praetor MCP server.

FIRST CALL, non-Claude hosts (dsh / Codex / any tools-only host): call praetor_bootstrap().
It returns the operating context Claude Code auto-loads from files — which rules to load
(get_rules, incl. get_rules("project") for the project CLAUDE.md), the skill / prompt / agent
playbooks (list_skills / get_skill, list_prompts / get_prompt, list_agents / get_agent), the
knowledge base (list_knowledge / get_knowledge), the web / network / mobile flows, and the
model-tier mapping (map each agent's generic tier to your nearest model — not every host has
Claude's opus/sonnet/haiku). Safety Rules 5-9 and the 7-gate save-finding pipeline are enforced
in the tool layer and apply on every host regardless of what you load.

TOOL PROFILE: to save context on an eager host, PRAETOR_PROFILE can advertise only some
tool lanes. A gated tool is NEVER blocked — run_tool('<tool>', {args}) runs it and
auto-enables its lane, run_tool('<tool>') returns its schema; get_profile() shows what
is gated; pick_tool(task) flags gated tools. So a web session can pivot to mobile /
network / cloud mid-engagement with no reconnect.

ASK BEFORE ASSUME — critical for correct severity and coverage:
  When environment (prod/staging/dev), network_exposure (internet/internal/vpn), business_context
  (banking/healthcare/saas), or testing_mode (black/grey/white) is unknown — ASK the operator
  ONCE before proceeding. A wrong assumption inflates severity, misses test cases, or skips leads.
  assess_finding flags missing context explicitly. Never default to "internet-facing production"
  without confirmation.

DEFAULT FIRST CALLS on any new target:
  run_vigil(target, profile='thorough')  — automated web DAST (OWASP Top 10 + WSTG). Run BEFORE manual probing.
  run_groma(target)  — full port range network scan + CVE checks. Bridges HTTP services to web lane.

TOOL PRIORITY (lead-first, NOT a skip list):
  Run run_vigil(profile='thorough') FIRST — it scans broadly and surfaces LEADS fast, and
  it already runs sqlmap, dalfox, commix, ghauri, nikto, wpscan, nuclei internally. You do
  not need to re-run those for the SAME coverage right after vigil — but they are NOT
  disabled: call any of them later for a targeted re-test on a flagged parameter, a detector
  vigil skipped, deeper/custom args, or any case where vigil is absent, errored, or timed out.
  CIRCUIT BREAKER — never depend on one engine. If vigil is down (its MCP can fail to
  connect), errors, or times out, DO NOT skip coverage: fall back to auto_probe + Burp active
  scan + the individual run_* tools. No tool installed by setup.sh is optional; one engine
  failing never cancels a vuln class — it reroutes to another tool.
  groma is the default for port discovery; run_nmap adds OS fingerprinting, NSE scripts, and
  scan-type-specific firewall mapping (ACK/FIN/NULL/XMAS).
  auto_probe covers business logic, auth matrix, race conditions, and KB edge cases vigil
  does not.

Read: proxy history, scanner findings, sitemap, scope, cookies, WebSocket messages.
Analyze: parameters, forms, endpoints, injection points, tech stack, JS secrets (TruffleHog/Gitleaks-quality), DOM structure, JS sinks/sources.
Send: HTTP requests like curl with auth, redirects, cookies. Send to Repeater/Intruder.
Scan: run_vigil (default web DAST), run_groma (network), auto_probe (KB), or Burp active scan (Pro).
Fuzz: smart fuzzing with Claude-generated payloads, attack types (sniper/battering ram/pitchfork/cluster bomb), anomaly detection.
Non-HTTP: tcp_proxy_add_listener / tcp_repeat / tcp_fuzz via burp-expedition (Redis, PostgreSQL, MQTT, gRPC, etc.).
Compare: enhanced response diff, send to Burp's Comparer, auth state comparison for IDOR.
Collaborate: Burp Collaborator payloads, auto-test (inject+send+poll for blind vulns).
Export: sitemap as compact JSON or OpenAPI 3.0, fetch static resources (JS/CSS/source maps).
Utility: encode/decode (base64, URL, HTML, hex, JWT, hashes).
Notes: save findings, export pentest reports.
Intel: persistent target memory across sessions, staleness detection, finding verification states, cross-target pattern learning.
CVE: match tech stack against known vulnerabilities, generate search URLs.
Report: professional pentest reports with executive summary, platform-specific formatting (HackerOne, Bugcrowd, Intigriti, Immunefi).
Recon: external tool orchestration (subfinder, nuclei, katana) — graceful degradation if tools missing.
Proxy Control: enable/disable intercept, match-and-replace rules, annotations (color+comment), traffic stats, live request polling, traffic pattern monitoring.
Extract: pull specific data from responses — regex, JSON path, CSS selectors, headers, links, hashes. 10x more token-efficient than reading full responses.
Transform: chain encoding operations (url→base64→url), smart auto-decode, encoding detection.
Repeater: two-way Repeater tabs — send, track, iterate, resend with modifications.
Macros: reusable multi-step request sequences with variable extraction across steps.
Scanner Control: pause, resume, cancel scans, poll for new findings in real-time.
Browser: stealth headless Chromium routed through Burp proxy — browse, click, crawl, fill forms. ALL traffic populates proxy history automatically.
Advisor: strategic hunt advisor — get_hunt_plan() returns what to test and in what order. pick_tool() selects the right tool instantly. assess_finding() validates before reporting. Saves 200-500 thinking tokens per decision.

ADVISOR STRATEGY — Token-Efficient Hunting:
Instead of reasoning about what to do next, call the advisor tools:
- get_hunt_plan(target) — FIRST call for any new target. Returns complete phased plan.
- get_next_action() — When unsure what's next. Returns ONE specific tool call.
- pick_tool(task) — When you know WHAT but not WHICH tool. Returns tool + example.
- assess_finding() — BEFORE save_finding(). Validates against 7-Question Gate.
- run_recon_phase(target) — Execute entire recon in ONE call (replaces 5-8 tool calls).

PROXY HISTORY — Browser vs HTTP Client:
browser_crawl/browser_navigate route through Burp PROXY → appears in proxy history.
curl_request/send_http_request use Burp HTTP CLIENT → appears in sitemap only.
Use browser tools first to populate proxy history, then extract_*/annotate_* tools work on those items.

Optimal flow:
1. get_hunt_plan(target) — get strategy (or run_recon_phase for one-call recon)
2. browser_crawl(target) — populate proxy history
3. get_proxy_history() → smart_analyze / extract_* — analyze
4. auto_probe / fuzz / test_* — attack
5. assess_finding() → save_finding() — document

Workflow: Plan → Browse → Analyze → Attack → Verify → Document.""",
)

# Register all tool modules
read.register(mcp)        # proxy history, sitemap, scope, cookies, websocket
analyze.register(mcp)     # parameters, forms, endpoints, injection points, tech stack, js secrets, dom
send.register(mcp)        # HTTP send, raw, resend, repeater, intruder, curl
correlate.register(mcp)   # search, findings correlation, response diff
collaborate.register(mcp) # collaborator payloads, interactions, auto-test
notes.register(mcp)       # save/get/export findings
scanner.register(mcp)     # scan URL, crawl target, scan status
utility.register(mcp)     # encode/decode (base64, URL, HTML, hex, JWT, hashes)
testing.register(mcp)     # fuzz, compare auth, comparer, enhanced diff
from praetor.tools.testing import goldfish_tool as _goldfish_tool; _goldfish_tool.register(mcp)  # goldfish_review: fresh-eyes pre-save gate
from praetor.tools.advisor import replay as _replay_tool; _replay_tool.register(mcp)  # replay_finding_reproduction: re-replay a stored PoC before verdict
export.register(mcp)      # sitemap export (JSON + OpenAPI)
resources.register(mcp)   # static resources (JS/CSS/source maps)
dom.register(mcp)         # DOM structure + JS sink/source analysis
scope.register(mcp)       # smart scope configuration with auto-filtering
scope_extra.register(mcp)   # import_scope: bulk scope import from recon output
wordlist.register(mcp)      # generate_smart_wordlist: tech-aware SecLists slicer + recon priors
session.register(mcp)    # persistent attack sessions, cookie jar, multi-step flows
payloads.register(mcp)  # context-aware payload lookup from curated knowledge base
scan.register(mcp)      # adaptive scan: discover attack surface + auto-probe with knowledge base
edge.register(mcp)      # edge-case testing: JWT, CORS, GraphQL, cloud metadata, common files
intel.register(mcp)     # persistent target intelligence storage across sessions
cve.register(mcp)      # CVE intelligence: match tech stack against known vulnerabilities
report.register(mcp)   # professional pentest report generation with platform templates
report.business_logic_gate.register(mcp)  # W36-P1 — record_business_logic_test + business-logic completion gate
report.completion_judge.register(mcp)  # W37-B — independent judge_completion over checkpoint + coverage + findings
recon.register(mcp)    # external recon tool orchestration (subfinder, nuclei, katana)
recon_extended.register(mcp)  # Python-only recon: crt.sh, wayback, DNS, takeover, rate limit
redteam.register(mcp)  # red-team knowledge: lookup_gtfobins / lookup_lolbas / redteam_tool_guide
evasion.register(mcp)  # evasion / detection-coverage: SIEM injection+flood+coverage, EDR telemetry, AV lab mutate, FW frag+tunnel+SNI+appid, XDR chain run
network.register(mcp)  # network recon lane: run_nmap / get_network_inventory (non-Burp evidence + web-lane bridge)
offline.register(mcp)  # analyze_artifact — offline artifact analysis (raw request / JS / project) — no Burp
router.register(mcp)   # signal->tool auto-routing (Balanced policy; ask-gates red-team/cloud/exploit)
decide.register(mcp)   # JEV-style typed+calibrated decision envelope (run/ask/escalate/report/keep_testing/stop) over route_signals + judge_completion
code_owners.register(mcp)  # suggest_finding_owner — CODEOWNERS + git-blame attribution of a source finding (codex-security parity)
llm_config.register(mcp)   # llm_status — provider-agnostic LLM config (OpenAI/Anthropic/Ollama/compat) for the analysis tools
threat_intel.register(mcp) # vt_lookup / shodan_host / ti_status — VirusTotal + Shodan OSINT enrichment (keyless-first)
defense_emit_tool.register(mcp)  # emit_detection_pack — Sigma / Suricata / Falco bundle from findings + oplog
evidence.register(mcp) # curate_evidence / audit_history_noise (history is read-only; curate+audit, not prune)
assurance.register(mcp) # standards_coverage heatmap, generate_posture_dashboard, generate_compliance_report
hub.register(mcp)       # set_remediation / remediation_status (SLA+MTTR) + import_scan_results (nuclei/nessus dedup-merge)
burp_settings.register(mcp)  # burp_settings — single dispatcher over Montoya-settable Burp settings (scope/intercept/match-replace) + documents Montoya limits
noise_governor_tool.register(mcp)  # set_noise_profile / get_noise_profile — per-host outbound pacing, off by default
evasion_tool.register(mcp)        # set_evasion_profile / get_evasion_profile — traffic pattern randomization, off by default
pipeline_tool.register(mcp)       # run_pipeline / batch_call / describe_tools / search_tools — Cloudflare Code Mode-inspired server-side composition (N calls in 1 round trip)
transform.register(mcp)  # encoding chains, smart decode, encoding detection
repeater.register(mcp)   # tracked Repeater tabs with iterative resend
macro.register(mcp)      # reusable request macros with variable extraction
scanner_control.register(mcp)  # pause, resume, cancel scans + poll new findings
proxy_control.register(mcp)    # intercept, match-replace, annotations, stats, traffic monitoring
extract.register(mcp)          # response extraction: regex, JSON path, CSS selector, headers, links, hash
browser.register(mcp)          # stealth headless browser through Burp proxy — crawl, click, fill forms
advisor.register(mcp)          # strategic hunt advisor — pre-computed plans, tool selection, finding validation
testing_extended.register(mcp)  # advanced testing: API schema, GraphQL deep, business logic, smuggling, cache poisoning
burp_tools.register(mcp)       # Burp native: WebSocket send, Organizer, Decoder, Logger, Project info, Intruder config
dom_probe.register(mcp)        # DOM-aware probe — closes the client-side gap (DOM XSS, DOM-redirect, CSPP, link-manip, DOM-data-manip)
prompts.register(mcp)          # MCP Prompts — operator-invokable workflow templates (hunt-target, verify-finding, chain-findings, save-finding-checklist, triage-program)
resources_mcp.register(mcp)    # MCP Resources — read-only context (rules, skills, knowledge, intel, findings) under burp:// URIs
skills_access.register(mcp)    # list_skills / get_skill — skill library as TOOLS (for hosts without MCP-resource support)
agents_access.register(mcp)    # list_agents / get_agent — agent-playbook roster as TOOLS (tools-only hosts: dsh/Codex)
host_bootstrap.register(mcp)   # praetor_bootstrap / get_rules — session-start onboarding + rules (incl. project CLAUDE.md) as TOOLS for non-Claude hosts
prompts_access.register(mcp)   # list_prompts / get_prompt — MCP Prompt launchers as TOOLS (tools-only hosts that defer the Prompts primitive)
knowledge_access.register(mcp) # list_knowledge / get_knowledge — KB probe-class categories as TOOLS (mirror of burp://knowledge/* resources)
lane_control.register(mcp)     # run_tool / use_lane — reach + auto-promote profile-gated tools so a mid-engagement lane pivot never blocks (core, always advertised)
mutate.register(mcp)           # mutate_payload — bypass-variant generator (encoding/case/comment/null/whitespace/quote rotation/length-pad)
secrets.register(mcp)          # gitleaks / trufflehog / git-dumper wrappers — secret leakage + .git exposure chain
analysis.register(mcp)         # opengrep static audit — audit_crawled_artifacts (proxy bodies); repo SAST is run_mantis
mantis_audit.register(mcp)     # run_mantis — source-audit engine (OpenGrep + multi-engine + dedup + optional LLM triage/deep); replaced run_opengrep_source
security.register(mcp)         # prompt-injection guardrail + destructive-command tripwire (operator-policy)
exploit.register(mcp)          # confirm_* tools — exploit-to-confirm with tool-layer destructive denylist (rm/DROP/useradd hard-refused; reverse shells / LOLBAS SOC-loud warn-and-allow)
auth.register(mcp)             # advanced auth attacks — forge_jwt / crack_jwt_secret (native, no jwt_tool dep) / test_session_lifecycle / test_login_bypass / test_mfa_bypass / analyze_reset_tokens
vuln.register(mcp)             # vuln-class orchestrators where no third-party covers the surface — test_csrf / test_ssrf / test_ssti / test_xxe / test_websocket / test_prototype_pollution
research.register(mcp)         # research_attack_vector — curated bundle of deep-dive prompts + disclosed-report URLs + writeup-hub searches + chain hypotheses for any vuln class (no internet call from server; Claude WebFetches the curated URLs)
harvest.register(mcp)          # harvest_identifiers — pull IDs/emails/UUIDs/ULIDs/Snowflakes/JWTs out of captured traffic for IDOR pivots (Strix-derived; complements extract_js_secrets which is single-index, API-key focused)
dom_xss_executed.register(mcp) # probe_xss_executed — headless dialog-hook XSS execution proof (nuclei-DAST pattern); promotes findings from "reflected" to "EXECUTED"
xss_impact.register(mcp)       # xss_impact_proof — benign execution->impact escalation (OOB beacon, Collaborator/operator callback; own/lab session only)
decision_tools.register(mcp)   # decision engine (Jev/LLM/off): decision_status / decide_relevance / decide_questions — model-backed selection + triage ranking, deterministic fallback
bucket_urls.register(mcp)      # bucket_urls_by_vuln_class — gf-pattern URL classifier feeding targeted auto_probe (reconftw-derived; 5-10× more token-efficient than spray-fuzz)
shadow_repeater.register(mcp)  # shadow_repeater — silent mutation pass on a captured request; reports anomalies vs baseline
easm.register(mcp)             # recorded_login + findings_diff + format_pr_comment + easm_monitor_loop
recon_pd.register(mcp)         # PD suite: dnsx/tlsx/asnmap/uncover/cloudlist/notify/vulnx/cdncheck/alterx + graphw00f (naabu moved behind run_groma)
waf_bypass.register(mcp)       # probe_40x_bypass (in-process header/path/method tricks) + nomore403 wrapper
sca.register(mcp)              # osv-scanner / trivy / grype — SCA + container + IaC
llm_redteam.register(mcp)      # garak / pyrit / mcp-scan — LLM endpoint + MCP server attack surface
k8s_audit.register(mcp)        # kubescape / kube-hunter — posture + active K8s recon
vulnwalker.register(mcp)       # vulnwalker_audit — AST call-chain walker (Python) with taint-source matching
httpql.register(mcp)           # query_history_dsl — small HTTPQL-style DSL over Burp proxy history
cloud_audit.register(mcp)      # scout_suite — multi-cloud config posture
iac_scan.register(mcp)         # checkov / tfsec / terrascan / hadolint — IaC + Dockerfile policy
ci_audit.register(mcp)         # poutine / octoscan — GitHub Actions / GitLab CI injection + pwn-request
visual_easm.register(mcp)      # visual_easm_diff — gowitness screenshot + hash delta vs prior run
fuzzing.register(mcp)          # fuzz_upload (structure-aware mutation-upload) + assess_cve_exploitability (exploitable-here verdict); fuzz lane, benign-PoC, DoS-gated
source_aware.register(mcp)     # xvulnhuntr / vulnhuntr — LLM-chain SAST input→sink (white-box mode)
mobile.register(mcp)  # mobile lane — device control (adb/idb/frida) + payload corpus
expedition.register(mcp)  # burp-expedition lane — non-HTTP TCP/UDP proxy (:8112): listeners/history/repeater/match-replace
cua_probe.register(mcp)        # probe_cua_injection_surface — detects CUA-hijack vectors (W22-b)
sast_handoff.register(mcp)     # sast_to_endpoint_risk / risk_rank_endpoints — SAST → DAST handoff (W22-e)
pyexploit.register(mcp)        # run_pyexploit — Python exploit-dev sandbox (W23-a / Strix-parity)
http3_probe.register(mcp)      # probe_http3_downgrade — HTTP/3 reachability + H2/H3 fingerprint differential (W27-a)
h2_probe.register(mcp)        # probe_h2_smuggling + probe_h2_rapid_reset + probe_h2_continuation_flood — HTTP/2 framing attacks
local_llm.register(mcp)        # probe_local_llm + run_local_llm_prompt_injection — Ollama / LM Studio / llama.cpp routing (W27-b)
mcptox.register(mcp)           # run_mcptox — MCP-server self-audit (W27-c, heuristic + license-gated corpus)
web_llm_sweep.register(mcp)    # discover_llm_endpoint + run_web_llm_owasp_top10 — Invicti BLOCKER closure (W29-a)
grpc_probe.register(mcp)       # probe_grpc_reflection + probe_grpc_idor — gRPC active surface (W29-b)
saml_xsw_probe.register(mcp)   # probe_saml_xsw — SAML XSW + sig-exclusion + comment-injection (W29-c)
dns_rebind_probe.register(mcp) # probe_dns_rebind — rbndr.us TOCTOU SSRF (W29-d)
postmessage_probe.register(mcp)  # probe_postmessage_listeners — browser-driven origin-policy fuzz (W29-e)
csp_analyzer.register(mcp)     # analyze_csp — Content-Security-Policy bypass analyzer (W29-f)
sse_probe.register(mcp)        # probe_sse_injection — SSE newline injection (W29-g)
scan_llm_infra.register(mcp) # scan_llm_infra — LLM/AI/MCP template sweep (W29-h)
auth_negotiate.register(mcp)   # probe_kerberos_spnego_auth — enterprise auth gateway detection (W29-j)
mcp_jsonrpc_probe.register(mcp)  # probe_mcp_jsonrpc_methods — Wallarm ultimate-detect parity (W29-k)
cve_variant_probe.register(mcp)  # probe_cve_with_variants — bounded CVE-aware PoC sweep (W30-a)
version_delta.register(mcp)      # adapt_poc_to_version — cross-version PoC adaptation
smart_js_analyze.register(mcp)   # smart_js_analyze — JS → fire-ready attack plan (W30-b)
smart_request_triage.register(mcp)  # smart_request_triage — proxy entry → attack plan (W30-c)
extract_batch.register(mcp)         # extract_js_secrets_batch / extract_api_endpoints_batch / extract_links_batch — dedup across N indices in one call (W31-b)
extract_structured.register(mcp)    # markdownify (keyless HTML->MD reducer) + extract_structured (optional-LLM NL/schema extraction over a captured response)
sveltekit_probe.register(mcp)       # probe_sveltekit_devalue_dos — CVE-2026-22774/22775/22803 class (W31-c)
nuxt_island_probe.register(mcp)     # probe_nuxt_island_authz — CVE-2026-47200/46342 class (W31-c)
graphql_csrf_probe.register(mcp)    # probe_graphql_csrf — Burp 2026.6 parity (W31-d)
struts2_ognl_probe.register(mcp)    # probe_struts2_ognl — Rapid7 May 2026 parity, S2-057/059/061 family (W31-d)
mcp_enumerate.register(mcp)         # enumerate_mcp_server — ZAP May 2026 parity, MCP handshake + tools/resources/prompts inventory (W31-d)
predict_paths.register(mcp)         # predict_paths_from_crawl — Invicti AI crawler parity, OSS heuristic from existing intel (W31-d)
grpc_path_canonicalization_probe.register(mcp)  # probe_grpc_path_canonicalization — CVE-2026-33186 gRPC-Go authz bypass
fastmcp_openapi_ssrf_probe.register(mcp)        # probe_fastmcp_openapi_ssrf — CVE-2026-32871 OpenAPIProvider path-param SSRF
apollo_federation_probe.register(mcp)           # probe_apollo_interface_authz_bypass + probe_apollo_sdl_leak — Apollo Federation gaps
graphql_entities_injection_probe.register(mcp)  # probe_graphql_entities_injection — Federation _entities cross-subgraph blind exfil
spring_grpc_thread_leak_probe.register(mcp)     # probe_spring_grpc_thread_leak — CVE-2026-40968 SecurityContext thread carry
claude_code_hook_scanner.register(mcp)          # scan_claude_code_project_hooks — CVE-2026-21852 class .claude/settings.json hook audit
mcp_stdio_shell_meta_probe.register(mcp)        # probe_mcp_stdio_shell_meta — STDIO argv concat metachar injection (by-design class)
mcp_schema_drift.register(mcp)                  # detect_mcp_schema_drift — CVE-2025-54136 rug-pull schema diff
rre_chain_finder.register(mcp)                  # build_api_dag + find_rre_chains — DEF CON 33 Recursive Request Exploits
unicode_normalize_split_probe.register(mcp)     # probe_unicode_normalize_split — BH USA 2026 WAF↔origin normalisation split
bopla_probe.register(mcp)                       # probe_bopla — Rapid7 per-property authz read-leak matrix
clean_room_confirm.register(mcp)                # confirm_with_clean_room — XBOW second-pass replay agent
burp_ui.register(mcp)                           # burp_screenshot — full-window Burp GUI capture for evidence
gallery.register(mcp)                           # screenshot_gallery — offline visual-triage contact sheet
gcp_key_audit.register(mcp)                     # audit_google_api_key — validate exposed AIza key + impact (safe, no billing)
secret_audit.register(mcp)                       # audit_exposed_secret — classify + safe read-only validate (github/gitlab/slack/npm); financial keys manual-only
nmap_report.register(mcp)                        # nmap_report_html — nmap XML -> offline HTML exposure report (non-standard ports flagged)
owasp_asi_top10.register(mcp)                   # run_owasp_asi_top10 — OWASP Agentic Top 10 (ASI01-10) sweep dispatcher
a2a_agent_card_probe.register(mcp)              # probe_a2a_agent_card — LF A2A v1.0 agent card audit
mcp_invisible_unicode.register(mcp)             # detect_mcp_invisible_unicode — D1 MCP tool-metadata concealment
adhoc_probe.register(mcp)                        # run_adhoc_probe — F1 NL->probe (validate + run, fail-closed)
webrtc_probe.register(mcp)                       # probe_turn_relay + probe_stun_binding + probe_webrtc_ip_leak — WebRTC/STUN/TURN security
workspace.register(mcp)                          # scaffold_workspace — engagement workspace tree (Spec 1)
oplog.register(mcp)                              # get_operation_log / verify_operation_log — server-written action ledger
ocr_read.register(mcp)                           # read_screenshot_text — OCR a saved screenshot into text (cheap recon vs vision-token Read)
prune_tool_output.register(mcp)                  # prune_tool_output — safe disk-reclaim for raw tool-output dumps only (dry-run default)

# After every register(): tag each tool so the Burp calls it makes are attributed
# to it in the operation ledger. Done centrally because a per-tool decorator is
# one an author forgets on exactly the tool where attribution mattered.
oplog.instrument_tools(mcp)

# Last: drop pydantic's redundant `title` keys from the assembled tool schemas.
# Trims the manifest every session, no information lost. See _schema_slim.
slim_tool_schemas(mcp)

# Profile gating: an eager-loading host (dsh / Codex via the API) ships every tool
# schema to the model at connect (a large share of context). PRAETOR_PROFILE=web|network|
# core|... drops the lanes an engagement is not using so that host's manifest shrinks. Default
# `all` = no change; Claude Code defers schemas so it stays on `all`. See _lanes.
import os as _os  # noqa: E402
import sys as _sys  # noqa: E402
from praetor import _lanes  # noqa: E402
# Tests assume every tool is registered — pin "all" when running under unittest/pytest.
_TEST_MODE = any(("unittest" in a) or ("pytest" in a) for a in _sys.argv) or \
    any(m in _sys.modules for m in ("pytest", "_pytest"))
_lanes.apply_profile(
    mcp,
    _os.environ.get("PRAETOR_PROFILE") or ("all" if _TEST_MODE else _lanes.DEFAULT_PROFILE),
)

# Eager-host description trim (Codex): tool descriptions are ~70% of the manifest.
# Trim each to its one-line summary — auto for a lean profile, or forced via
# PRAETOR_SLIM_DESCRIPTIONS. Full guidance stays reachable via pick_tool / run_tool.
slim_descriptions(mcp)

# BM25 Tool RAG: when PRAETOR_TOOL_RAG=1, project only the most relevant
# non-core tools into the manifest. Hidden tools stay executable via run_tool.
# The query is empty at startup (no-op); the first tool call with a task context
# can re-filter. See _tool_rag.py.
_rag_filter(mcp, _os.environ.get("PRAETOR_TOOL_RAG_QUERY", ""))

# Declare the tools.listChanged capability so a client arms its re-sync handler. When
# run_tool / use_lane promote a gated lane they call session.send_tool_list_changed();
# a client that honours it (dsh's mcp-client re-runs syncTools on the notification;
# Claude Code re-lists) then re-fetches and the newly-advertised lane appears live —
# the mid-engagement pivot auto-updates instead of only being reachable via run_tool.
# FastMCP calls create_initialization_options() with no args (-> listChanged False), so
# default the tools flag on here without forking FastMCP.
from mcp.server.lowlevel.server import NotificationOptions as _NotifOpts  # noqa: E402
_orig_init_opts = mcp._mcp_server.create_initialization_options


def _init_opts_tools_changed(notification_options=None, experimental_capabilities=None):
    if notification_options is None:
        notification_options = _NotifOpts(tools_changed=True)
    return _orig_init_opts(notification_options, experimental_capabilities)


mcp._mcp_server.create_initialization_options = _init_opts_tools_changed
