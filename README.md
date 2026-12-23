# Praetor

*Agentic pentest & red-team harness — web (Burp) + network/AD, one operator log.*

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Java](https://img.shields.io/badge/java-21%2B-blue)](https://adoptium.net/temurin/releases/?version=21)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![MCP](https://img.shields.io/badge/MCP-stdio-blue)](https://modelcontextprotocol.io/)

Praetor is an MCP server that turns Claude Code (or any MCP client) into an agentic pentester and red-teamer. Two co-equal lanes share one evidence model, one save-finding pipeline, and one operator log:

- **Web lane** — Burp Suite as the execution engine. Knowledge-driven probe engine, native vuln-class orchestrators, an exploit confirm→escalate pipeline, browser automation, and [vigil](https://github.com/TyrusRC/vigil) as the default DAST scanner. Every request routes through Burp.
- **Network lane** — nmap, impacket, netexec, responder, bloodhound-python (CLI-only; ingested via `ingest_bloodhound`), certipy, and offline cracking. MITRE ATT&CK–tagged operator log with loot chain-of-custody.

Supporter lanes (mobile, cloud, LLM/MCP security) plug into the same model. Evidence lands in `.burp-intel/<domain>/` and is read back through `serve_dashboard(domain='<target>')` (live HTTP view) or `engagement_graph(format='html')` (static export).

## Quick Start

```sh
git clone https://github.com/TyrusRC/praetor.git && cd praetor
./setup.sh                # builds extension, installs server, writes .mcp.json
./doctor.sh               # verify
```

Load `target/praetor-burp-ext-*.jar` in Burp (*Extensions → Add → Java*), reload your MCP client, and run `check_pro_features()` to confirm the link.

Start a run and view evidence live:

```
serve_dashboard(domain='<target>')   # http://127.0.0.1:9090/graph — Cytoscape attack graph
engagement_graph(format='html')       # static HTML snapshot for handoff / archive
```

Discover tools: `list_tier1_tools()`, `pick_tool(task)`, or the [`skill.json`](skill.json) manifest. The tool set evolves per release; no hard-count is kept here because it would go stale within a week.

## Architecture

```
                                    ┌─ web lane ──────> Java Burp extension (127.0.0.1:8111)
LLM client <- stdio MCP -> server ─┤─ non-HTTP lane ─> burp-expedition extension (:18112)
                                    └─ network lane ──> nmap / impacket / netexec / ...
                        all lanes ─> .burp-intel/<domain>/ · serve_dashboard (:9090/graph) · Haruspex (optional)
```

- **Web lane:** REST API on `:8111`, HTTP tunneled through Burp's proxy (`:8080`). Every probe appears in Proxy history with a Logger index.
- **Non-HTTP lane:** [burp-expedition](https://github.com/TyrusRC/burp-expedition) — TCP/UDP proxy with per-protocol dissectors (Redis, PostgreSQL, MySQL, MongoDB, MQTT, Modbus, DNP3, DNS, WebSocket, Protobuf, HTTP/2, STUN, QUIC). Intercept, replay, fuzz, match-replace on raw wire protocols. Its Control API (`:18112`) is opt-in — start Burp with `EXPEDITION_API_ENABLE=1` in its environment so the `tcp_*` tools can reach it (`EXPEDITION_API_DISABLE=1` force-disables; `EXPEDITION_API_PORT` overrides the port).
- **Network lane:** tools run directly; each action is ATT&CK-tagged in the operator log.
- **[Haruspex](https://github.com/TyrusRC/haruspex):** optional local decision model for probe ranking and finding enrichment. **Disabled by default** — a local engine requires explicit opt-in (`PRAETOR_DECISION_PROVIDER=jev`) because it needs GPU/CPU resources. A remote API key auto-enables without local overhead. Falls back to deterministic ordering when off.

## Features

**Scan & Probe**
- Adaptive scan engine driven by a JSON knowledge base mapped to OWASP Top 10, WSTG, API Top 10, HackTricks, PayloadsAllTheThings, and Nuclei template categories
- Lead-first scan pipeline: [vigil](https://github.com/TyrusRC/vigil) (web DAST, bundles sqlmap/dalfox/commix/nikto/wpscan/nuclei) + [groma](https://github.com/TyrusRC/groma) (network port discovery) run **first** to surface leads fast; every other tool then confirms and deepens those leads
- Lead-first is a priority, **not** a skip list. vigil bundling sqlmap/dalfox/etc. means you need not re-run them for the *same* coverage — but they stay fully available for a targeted re-test, a detector vigil skipped, or whenever vigil is absent/down. No tool installed by setup.sh is optional
- **Circuit-breaker design**: the flow never depends on one engine. If vigil (its MCP can fail to connect), groma, or any single tool errors, hangs, or times out, coverage reroutes to the fallback tools (`auto_probe` + Burp active scan + the individual `run_*` tools) — one tool failing never cancels a vuln class
- Native vuln-class orchestrators: CSRF, SSRF, SSTI (multi-phase), XXE, WebSocket (upgrade + message injection), prototype pollution, padding oracle, CRLF, cache poisoning, clickjacking, DOM sinks
- API schema auto-fuzz: walk every OpenAPI/Swagger endpoint with type-aware injection payloads
- Passive proxy analysis: scan captured traffic for info leaks without sending requests
- CDN proxy bypass techniques: Cache-Control CSP stripping, SVG namespace injection (sanitizer bypass), image proxy SSRF via presigned URL header overrides
- WebLogic CVE-2020-14882 path traversal probes, Prometheus/actuator metrics exposure, JWT payload sensitive data detection (password hashes, TOTP secrets, role fields), debug data in auth responses
- Impact-first severity: confirmed exploit + real attack path + environment context drives the rating, not just the vuln class name. Missing context is flagged — the agent asks instead of assuming

**Exploit Pipeline (detect → confirm → escalate)**
- `confirm_*` tools prove injection exists (SQLi, RCE, SSRF, SSTI, XXE, XSS, NoSQL, LDAP, XPath, XSLT, SSI, expression injection, email injection, second-order, cache deception, IDOR, race condition)
- `escalate_*` tools prove attacker capability (SSTI→RCE, SQLi→file read/OS cmd, SSRF→IMDS creds, XXE→OOB exfil, LFI→sensitive files, IDOR→cross-account, prototype pollution→gadget RCE, open redirect→token theft)
- **Automatic chain detection**: 10 endpoint-context patterns (credential→SQLi, info-disclosure→SSRF, redirect→OAuth, IDOR→data-leak, XSS→CSRF, SSTI→RCE, race→business-logic, SQLi→data-exfil, SSRF→cloud-metadata, auth-bypass→privesc) auto-fire after every `save_finding` and surface escalation candidates
- OOB blind SQLi extraction via Collaborator DNS exfil (MSSQL xp_dirtree, MySQL LOAD_FILE, Oracle UTL_HTTP, PostgreSQL COPY TO PROGRAM)
- Stacked query detection across all 5 DBMS with timing-based verification
- Upload polyglot generation: GIFAR+PHP, GIFAR+JSP, PNG+PHP, SVG+JS, PDF+JS
- `probe_supabase_rls`: automated BaaS Row Level Security probe — extracts Supabase/Firebase keys from JS bundles, enumerates tables, flags missing RLS with PII column detection

**Auth & Session**
- Login bypass: SQLi on login forms, verb tampering, OTP cross-account binding, reset-token Referer leak
- OAuth: redirect_uri bypass, device code phishing, consent grant persistence, PKCE downgrade
- SAML: signature wrapping, encrypted assertion bypass (CVE-2026-41005), XML injection
- MFA bypass: AiTM session theft, prompt bombing, step skip, code reuse, response manipulation
- JWT forge (8 modes) + secret cracking, session lifecycle, reset-token entropy
- Auth matrix testing across roles, passkey/WebAuthn attacks

**Network & Red Team**
- Default scan pipeline: groma (full port range + CVE checks) → nmap (NSE/OS fingerprint only) → auto-loot → web-lane bridge
- Auto-bridge: groma discovers non-HTTP services → expedition listeners auto-created for Redis, MySQL, PostgreSQL, MongoDB, MQTT, Memcached
- Protocol probes: `probe_redis_unauth`, `probe_mysql_unauth`, `probe_mongodb_unauth`, `probe_mqtt_unauth`, `probe_memcached_unauth` — test auth on discovered services
- Sanctioned runner for impacket, netexec, responder, bloodhound-python (CLI-only; `ingest_bloodhound` merges the JSON into the operator log), certipy, kerbrute, evil-winrm, dnscat2
- Named host-hardening checks over that same sanctioned runner: `check_linux_hardening` (PAM, auditd, package-manager policy — 29 checks via `netexec ssh -x`) and `check_windows_hardening` (LSA protection, Credential Guard, WDigest, cached logons, AppLocker, PowerShell logging, AlwaysInstallElevated, UAC — 9 checks via `netexec smb -x reg query`)
- **Pass-the-hash**: automatic NT hash sourcing from loot store — `run_network_recon(auto_pth=True)` pulls dumped hashes and runs `-H` variants for SMB, LDAP, MSSQL, WinRM, RDP, WMI
- **Protocol-aware outcome parsing**: nxc `Pwn3d!` output is classified by protocol — SMB local admin, WinRM code exec, MSSQL sysadmin, RDP admin, SSH root — each with specific next-step guidance
- **Service plans for 13 protocols**: SMB, LDAP, Kerberos, MSRPC, MSSQL, SNMP, NFS, SMTP, WinRM, RDP, FTP, VNC, WMI
- **Jitter/throttle**: `run_network_recon(jitter='1-3')` appends `--jitter` to all nxc commands
- **Module introspection**: `nxc_module_options(protocol, module)` queries `nxc -M <mod> --options` to discover module parameters before use
- Credential capture → offline crack → store → reuse loop
- bloodhound-python / certipy JSON ingestion (`ingest_bloodhound`) into the ATT&CK-tagged operator log
- Non-HTTP protocol testing via burp-expedition: relay, intercept, fuzz, repeat, search, annotate, session export for TCP/UDP services

**Browser & Recon**
- Two browser lanes, both routed through Burp, picked by task: CloakBrowser (stealth headless) for automated surface discovery — crawl, click everything, enumerate links; chrome-devtools-mcp (visible real Chrome the operator watches) for observed testing and every OAuth/SSO/login/account flow. The visible lane runs a persistent real profile so logins survive runs — launch it with `scripts/launch-test-chrome.sh` (persistent profile + Burp proxy + remote-debugging :9222)
- Third-party tool wrappers: subfinder, httpx, katana, amass, ffuf, sqlmap, dalfox, nikto, and more
- `tool_coverage_gaps(domain)` reports lead-generating recon/scan tools that never ran against a target, per active lane — so no lane is silently skipped
- JS secret extraction, DOM sink analysis, tech stack fingerprinting
- OSINT: leaked credential search, paste site monitoring, email breach checks, exposed config/API/backup discovery
- Threat intel: Shodan, VirusTotal, HIBP, OTX, GreyNoise, AbuseIPDB, URLScan (free-tier, keyless-first)

**Traffic Evasion**
- Request evasion layer randomizes outbound traffic patterns to avoid blue-team detection (WAF, IDS, SIEM correlation, bot fingerprinting). Four profiles: `off` (default), `light` (fingerprint rotation + Accept-Language variation), `moderate` (+ header order shuffling + decoy injection + Sec-Fetch variation), `full` (+ Referer injection + cache-control randomization). Caller-supplied headers always win. Opt-in via `set_evasion_profile` or `PRAETOR_EVASION` env var
- Per-host noise governor (`set_noise_profile`) paces request rate with token-bucket + jitter — stays under WAF per-minute thresholds across the whole session

**Server-Side Composition** *(inspired by [Cloudflare Code Mode](https://blog.cloudflare.com/code-mode-mcp/))*
- `run_pipeline` executes a sequence of tool calls in one MCP round trip — N calls compressed to 1. Only the final result enters model context; intermediate results stay server-side. Max 30 steps per pipeline. Features:
  - **Result forwarding** with JSON-path extraction: `$prev`, `$step.N`, `$prev:$.key.path`, `$step.0:$.items[*].id`
  - **Parallel groups**: `{"parallel": [{"tool": "a"}, {"tool": "b"}]}` runs tools concurrently within a step (bounded semaphore, max 15)
  - **Conditional steps**: `{"tool": "x", "if": "$prev contains 'error'"}` — skip/run steps based on prior results, server-side
  - **For-each loops**: `{"for_each": "$prev:$.endpoints[*].url", "tool": "probe_endpoint", "args": {"url": "$item"}}` — iterate over arrays without N round trips
- `batch_call` runs independent tool calls in parallel — one round trip, no chaining. Max 15 calls per batch
- **Chain policy (MCP07)**: denylist of dangerous tool-pair sequences blocks data-exfiltration pipelines before execution
- **Per-step audit logging (MCP10)**: every inner tool dispatch writes a JSONL entry to `~/.burp-intel/_pipeline_audit/steps.jsonl`
- **Call-budget governor (MCP16)**: session-wide call cap (`PRAETOR_CALL_CAP`, default 3000) + per-tool rate limit (`PRAETOR_TOOL_RPM`, default 60/min) prevents runaway token burn
- `search_tools` searches the full tool catalog (including hidden/gated tools) by keyword using BM25 scoring — returns names, descriptions, and input schemas in one call
- `describe_tools` returns full input schemas for multiple tools in one call — batch lazy-loading for hosts that defer schema resolution

**Reporting & Evidence**
- 7-question save-finding gate with per-program policy overrides
- **Evidence quality gates**: programmatic checks block MEDIUM+ findings with malformed PoC requests or terse impact statements; advisory notices on LOW findings with weak evidence
- CVSS 4.0 scoring (environment-aware, exposure-adjusted)
- GUI screenshot capture with render-time secret redaction — the extension strips cookies, `Authorization`, API keys, tokens, JWTs, and secret query/body fields BEFORE the capture (deterministic, unlike OCR-on-image which can misread and leak), with header-hiding, pretty/raw view, page-size presets, and reusable redaction templates (`screenshot_template`); OCR-based post-capture redaction remains for full-window shots
- Reports: pentest, red-team, executive, blue-team. `audience='compliance'` renders a focused per-standard matrix (WSTG / ASVS / CWE / CAPEC / OWASP Top 10 / PCI DSS / NIST SP 800-53) sourced from `knowledge/compliance_map.json`
- Export: SARIF, JUnit XML, HTML engagement graph, platform-specific (HackerOne, Bugcrowd)
- Import: `import_scan_results` merges findings from 8 formats — vigil, groma, nuclei (JSONL), nessus, sarif, burp (issues XML), openvas, zap — into the save-finding pipeline with dedup
- **Incremental findings graph**: `save_finding` automatically appends the new node and its edges (shares_vuln_class, same_endpoint, chain) to `_graph/graph.json` — no full re-scan needed. `build_findings_graph` still available for a complete rebuild
- Engagement narrative graph (goal→intent→fact→finding→asset) with interactive HTML viewer

**Semantic API Exploration** *(inspired by [Escape Cascade](https://escape.tech/))*
- **Response-to-param sourcing graph** (`build_response_sourcing_graph`) — extracts ids/uuids/emails/tokens/slugs from captured response bodies and links each value to a later request that uses it in path/query/header/body, producing the (source_response, source_field, dest_request, dest_location) chain an agent walks to craft BOLA/IDOR sequences
- **Multi-session concurrent BOLA/BFLA tester** (`test_multi_session_bola`) — holds N operator-supplied identities in parallel, fires every endpoint under every identity in one round, and surfaces `CROSS_TENANT_READ` / `BOLA` / `AUTH_BYPASS` from the response-hash matrix
- **Control-probe gate** on `save_finding` for business-logic classes — hard-rejects a finding when attacker and control baseline share the same status + body hash (no observable differential), with a non-blocking warning when the control-probe is missing; `overrides=['control_probe:<reason>']` bypass
- **Dynamic PII and secret typing** (`scan_response_for_pii`) — classifies 25 types per response field: SSN, credit card (Luhn-checked), IBAN, email, phone, IP, AWS/GitHub/Google/Slack/Stripe/Twilio keys, JWT, bearer token, private key, bcrypt/md5 hash, passport, national ID, OAuth token, URL-with-credentials, date-of-birth — with path, confidence, and masked sample
- **Finding → regression test export** (`export_regression_tests`) — serialises every `confirmed` finding's `reproductions[]` into a replayable YAML (`.burp-intel/<domain>/regression/<fid>.yaml`) with baseline + exploit steps; stable byte-identical output across runs so re-exports show a clean diff
- **LLM repair of HTTP 400 validation probes** (`PRAETOR_PROBE_REPAIR=1`) — a probe that hits a 400 with a `{error, message, detail, validation, missing_field}` body goes through one LLM call per signature (sha256 of method + URL template + error shape, cached per-domain) to repair the payload so the probe actually reaches the sink
- **Testing-mode tag on checkpoints + reports** — `write_checkpoint(..., testing_mode='grey_box')` (black_box / grey_box / white_box / hybrid). Default `hybrid`. The executive summary and engagement HTML render the mode banner, so the deliverable states the vantage point tested from
- **Coverage attestation in compliance report** — the compliance audience now prints the per-class coverage matrix (tested vs skipped) from `endpoints.json` + `coverage.json` beneath the findings table, so a passing audit shows what was actually tested, not just what was found
- **Goldfish-reviewer replays before verdict** — the fresh-eyes reviewer calls `replay_finding_reproduction(finding_id, domain)` first, hashes the replayed body, diffs against the stored `status`/`response_hash`/marker, and downgrades to `NEEDS_MORE_EVIDENCE` on any drift (`status_changed`, `body_hash_changed`, `marker_missing`, `index_purged`)
- **Per-domain Haruspex re-rank budget** — LLM re-ranking of the probe ordering is capped at 20 calls per domain (env `PRAETOR_HARUSPEX_MAX_PER_DOMAIN`), signature-cached on (top_keys, targets, tech_stack), and skipped when class confidence is already decisive (≥2×) — so the LLM is only used where it actually shifts the order

**Protocol & Transport**
- HTTP/2 attacks: CL desync smuggling, HPACK bomb, rapid reset (CVE-2023-44487), CONTINUATION flood (CVE-2024-27983), h2c upgrade bypass
- WebRTC/STUN/TURN: open relay detection, STUN binding, ICE candidate IP leak from SDP
- QUIC: version probe and Initial packet fingerprinting (SNI/ALPN extraction)
- Built-in OOB callback server for blind testing without Burp Collaborator
- Reverse proxy bypass: Nginx off-by-slash, X-Original-URL, path normalization, DAV heap overflow

**Additional Lanes**
- **Mobile:** Frida + adb dynamic testing, APK decompile, deep-link and WebView abuse. Full MASTG via [centurion](https://github.com/TyrusRC/centurion)
- **Cloud:** config-posture audit (ScoutSuite), active collectors (pacu, azurehound, gcp_scanner), anonymous public-bucket enumeration, IaC scanning, container/K8s security
- **LLM/MCP:** prompt injection, tool poisoning, system-prompt leakage, OWASP LLM/AI Top 10, LLM fingerprinting (model/provider identification via behavioral probes), LLM tool-abuse testing (function call injection, excessive agency, tool parameter injection). Inspired by [Anticells Red MCP](https://github.com/nicholasgcoles/anticells-red-mcp) template catalogs. **MCP Top 10 checklist** (19 test cases covering MCP01–MCP30: tool access control, input validation, description injection, rug pull, chain policy, audit logging, rate limits, schema drift) available via `/checklist mcp_top10`
- **Network protocol checklist**: 32 test cases across 13 protocols (SMB, LDAP, Kerberos, MSSQL, WinRM, RDP, SSH, FTP, SNMP, NFS, SMTP, VNC, WMI) mapped to Praetor tools, available via `/checklist network_protocols`
- **Fuzzing:** structure-aware file upload fuzzing, AFL integration, crash triage, TCP/UDP protocol fuzzing via expedition
- **Supply chain:** `scan_model_artifacts` (pickle/safetensors opcode scan — flags RCE-on-load without executing the file), `check_binary_hardening` (NX/PIE/RELRO/canary via checksec), `check_dependency_typosquat` (name-distance check for typosquat/slopsquat dependencies), `audit_github_org_settings`/`audit_github_repo_settings` (branch protection, 2FA enforcement, environment approval gates, secrets/deploy-key inventory via the GitHub REST API)

**Vibe-Code / SPA Backend Probing**
- JS bundle secret extraction (Supabase anon keys, Firebase configs, API tokens) via `extract_js_secrets`
- Direct Supabase/Firebase REST API probing for missing Row Level Security (RLS)
- SPA catch-all detection: identifies universal 200 responses that fool DAST scanners
- Complements vigil's DAST: vigil tests the CDN shell, Praetor probes the actual backend API

**Safety**
- HARD tool-layer blocks on destructive payloads (non-overridable)
- Confirm-before-dangerous on state-changing actions
- Engagement modes: operator (audit-log + proceed) or strict (hard block)
- Benign-PoC standard: reaching the sink proves impact without causing harm

## Installation

### One-line (no clone)

Pinned to a commit so every install runs the same reviewed code instead of
whatever `main` happens to be that day. Bump the `@<sha>` after reviewing
what changed, don't drop it.

```sh
# Claude Code
claude mcp add praetor -- uvx --from \
  "git+https://github.com/TyrusRC/praetor.git@20bc5c3c8fdd#subdirectory=mcp-server" praetor-mcp
```

### Full local checkout

```sh
./setup.sh        # Linux / macOS
./setup.ps1       # Windows
```

The script builds the Burp extension, installs the MCP server, clones burp-expedition, and writes `.mcp.json`.

### Manual

```sh
cd burp-extension && mvn package          # build extension jar
cd ../mcp-server && uv venv && uv sync    # install MCP server
```

### MCP client config

```json
{
  "mcpServers": {
    "praetor": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/TyrusRC/praetor.git@20bc5c3c8fdd#subdirectory=mcp-server", "praetor-mcp"],
      "env": { "BURP_API_HOST": "127.0.0.1", "BURP_API_PORT": "8111" }
    }
  }
}
```

Works with Claude Code, Codex, Gemini CLI, Cursor, Windsurf, Antigravity, DeepSeek Harness, Dust (see [`docs/DUST.md`](docs/DUST.md)), and any MCP-aware client. Per-host config examples in [`examples/mcp-clients/`](examples/mcp-clients/).

The project `.mcp.json` also registers [vigil](https://github.com/TyrusRC/vigil) as an MCP server (`vigil mcp`), so the agent can drive scans directly over MCP — `scan_start`, `scan_status`, `scan_findings`, `scan_report`, `compliance_assess`, `target_scan` and more — in addition to the `run_vigil` CLI tool. Point its `--state-file` at the same path a running `vigil web` uses to share scan state between them. The `run_vigil` tool passes the full vigil scan surface, including the two-identity IDOR probe (`auth_a_header`/`auth_b_header`/`idor_url`), parameter focus (`param`), Nuclei filters (`nuclei_tags`/`nuclei_severity`) and crawl tuning (`submit_forms`/`crawl_depth`/`crawl_max_pages`).

## Usage

### Commands (Claude Code)

- **`/checklist <domain>`** — coverage-driven pentest (OWASP/WSTG checklist → hunt → report)
- **`/exploit <target> [objective]`** — objective-driven red-team (quick wins → exploit → attack-path map)

### Default scan flow (single target)

A complete scan of one URL uses three engines — vigil (DAST + nuclei templates), Burp Pro active scanner, and the knowledge-base probe engine — then merges findings into one pipeline:

```
1. configure_scope(include=[target])
2. run_vigil(target, profile='thorough')        # DAST: 113 detectors + nuclei community templates + sqlmap/dalfox/commix
3. browser_crawl(target)                        # populate Burp proxy history with all routes
4. scan_url(urls=[...crawled endpoints...])     # Burp Pro active scanner on EVERY discovered endpoint
5. auto_probe()                                 # KB-driven edge cases (business logic, auth matrix, race conditions)
6. import_scan_results(path, fmt='vigil')        # merge vigil JSON findings into pipeline
7. get_scanner_findings() or merge_scan()        # collect Burp scanner findings
8. assess_finding → save_finding → generate_report
```

**Lead-first, never tool-skipping**: vigil runs first because it surfaces leads fast, and it bundles nuclei/sqlmap/dalfox/commix — so you need not re-run those for the *same* coverage. They are never disabled: call any `run_*` tool afterward for a targeted re-test, a detector vigil skipped, or when vigil is absent/errored/timed out. **Circuit breaker**: if any single engine (vigil, groma, a scanner) fails or is unavailable, the flow continues on the fallback tools instead of skipping the class — no tool installed by setup.sh is optional, and one engine failing never cancels coverage.

**Nuclei integration**: vigil runs nuclei templates automatically during the `thorough` profile — no separate `nuclei` command needed. Filter with `nuclei_tags='cve,rce'` or `nuclei_severity='critical,high'`. For LLM/AI infrastructure specifically, use `scan_llm_infra(target)` which runs the curated AI/MCP nuclei tag set independently.

**Burp Pro scanner**: `scan_url(target)` scans only the URLs you pass it. For deep coverage, crawl first (`browser_crawl` or `crawl_target`) to populate proxy history, then pass the discovered endpoint list to `scan_url(urls=[...])`. Scanning only the root page misses API endpoints entirely. Poll with `get_scan_status()`. Community edition falls back to `auto_probe` + `fuzz_parameter`.

**Import formats**: `import_scan_results` accepts vigil, groma, nuclei (JSONL), nessus, sarif, burp (issues XML), openvas, zap. Imported findings enter as `status='suspected'` — verify before reporting.

### Web lane

```
configure_scope → run_vigil (automated DAST) → browser_crawl → auto_probe → assess_finding → save_finding → generate_report
```

### Network lane

```
run_groma (full port scan + CVE) → run_network_recon (service enum) → crack_hashes → run_network_tool (lateral) → serve_dashboard
```

### Non-HTTP protocols

```
tcp_proxy_add_listener → (client traffic) → tcp_proxy_messages → tcp_repeat / tcp_fuzz → save_finding
```

## Configuration

### Topologies

Praetor has two moving parts on the wire: the MCP server (talks to the Java extension's REST API on `:8111`) and tools that route through Burp Proxy (`:8080`). Both live inside Claude Code / your host; Burp runs wherever it runs.

#### 1. Same machine (default)

Burp and Claude Code on the same host. No config. The defaults in `.env.example` (`BURP_API_HOST=127.0.0.1`, `BURP_PROXY_HOST=127.0.0.1`) just work. The Java extension binds `127.0.0.1:8111` — unauthenticated, so loopback-only is the safe default.

#### 2. Split — Claude Code on one host, Burp on another

Two correct options. Pick ONE.

**Option A — WSL mirrored networking (recommended when host is Windows).** Add `networkingMode=mirrored` to `%UserProfile%\.wslconfig`, `wsl --shutdown`, reopen. WSL `localhost` IS Windows `localhost`. All defaults work, no port forward, no Host-header tricks. Only trade-off: mirrored mode changes Docker/vpn behavior on some setups.

**Option B — NAT + narrow port forward (WSL with mirrored off, or two separate machines).** Keep the extension's loopback-only bind (it is unauthenticated — never pass `-Dpraetor.allow_non_loopback_bind=true` on a network you don't own). Instead, put a narrow forwarder on the Burp host so only the trusted client-side NIC can reach it.

**Step 1 — find the client-side NIC IP on the Burp host.** The forwarder must listen only on this IP (any other interface stays firewalled).

- WSL on Windows: in Linux, `ip route show default | awk '{print $3}'` prints the Windows-side IP of the WSL vNIC. On Windows, `ipconfig` shows the matching `vEthernet (WSL)` adapter.
- Two separate machines: use SSH port forwarding instead (step 2b) — no NIC pinning needed.

Call this address `<CLIENT_NIC_IP>` below.

**Step 2a — Windows (WSL case), admin PowerShell on the Burp host:**

```
netsh interface portproxy add v4tov4 listenport=8111  listenaddress=<CLIENT_NIC_IP> connectport=8111  connectaddress=127.0.0.1
netsh interface portproxy add v4tov4 listenport=18112 listenaddress=<CLIENT_NIC_IP> connectport=18112 connectaddress=127.0.0.1
New-NetFirewallRule -DisplayName "Praetor+Expedition WSL" -Direction Inbound -LocalPort 8111,18112 -Protocol TCP -Action Allow -Profile Any
```

Use `listenaddress=<CLIENT_NIC_IP>`, NOT `0.0.0.0` — a `0.0.0.0` forwarder grabs `127.0.0.1:8111` on the Burp host too and prevents the extension from binding (`Address already in use: bind` in Burp's extension log).

Bind Burp's Proxy listener to **All interfaces** (Settings → Proxy → Proxy listeners → Edit `:8080`) so the client host can reach `<CLIENT_NIC_IP>:8080` too.

**Step 2b — Two separate machines: SSH local forwarding instead.** No netsh, no firewall rule, scoped per-session:

```
ssh -L 8111:127.0.0.1:8111 -L 18112:127.0.0.1:18112 -L 8080:127.0.0.1:8080 user@burp-host
# then on the client: BURP_API_HOST=127.0.0.1   (loopback via the tunnel — no Host spoof needed)
```

**Step 3 — client-side env:**

```
BURP_API_HOST=<CLIENT_NIC_IP>      # or 127.0.0.1 if using SSH -L
BURP_API_PORT=8111
BURP_PROXY_HOST=<CLIENT_NIC_IP>    # or 127.0.0.1 if using SSH -L
BURP_PROXY_PORT=8080
```

**DNS-rebinding guard.** The extension refuses Host headers that are not `127.0.0.1 / ::1 / localhost` (a direct `curl http://<CLIENT_NIC_IP>:8111/api/health` returns `host_not_allowed`). The MCP client handles this automatically — when `BURP_API_HOST` is non-loopback it spoofs `Host: 127.0.0.1:<port>`. Only matters for operator-side ad-hoc `curl`: pass `-H 'Host: 127.0.0.1:8111'`.

**Caveat for WSL NAT.** The WSL vNIC IP is reassigned on each Windows reboot. After a reboot, re-detect it and update both `.env` and the two `listenaddress=…` entries. SSH `-L` does not have this problem.

### Environment variables

All optional. The core hunt loop runs with no keys.

| Variable | Default | Purpose |
|---|---|---|
| `BURP_API_HOST` / `PORT` | `127.0.0.1` / `8111` | Burp extension API |
| `BURP_API_HOST_HEADER` | auto | Host header for the extension API (auto-spoofs loopback when BURP_API_HOST is non-loopback) |
| `BURP_PROXY_HOST` / `PORT` | `127.0.0.1` / `8080` | Burp proxy listener |
| `PRAETOR_LLM_PROVIDER` | — | LLM for analysis tools (openai/anthropic/ollama/gemini/deepseek/...) |
| `PRAETOR_LLM_API_KEY` | — | LLM key (or use provider-native vars) |
| `PRAETOR_DECISION_PROVIDER` | auto | Decision engine: jev / llm / off |
| `PRAETOR_PROFILE` | lean | Tool lanes to advertise (lean = web + recon_ext; others auto-promote via `run_tool` / `use_lane`). Named profiles: lean / web / recon / bugbounty / network / mobile / llm / cloud / scanners / msf / all / core / codex |
| `PRAETOR_TOOL_RAG` | off | BM25-based tool filtering — projects 300+ tools to top-k most relevant per intent (set `1` to enable) |
| `PRAETOR_TOOL_RAG_TOPK` | 20 | Number of non-core tools to keep visible when Tool RAG is enabled (5–200) |
| `PRAETOR_EVASION` | light | Request evasion profile: off / light / moderate / full — randomizes traffic patterns to avoid blue-team fingerprinting |
| `PRAETOR_CALL_CAP` | 3000 | Session-wide tool call cap (MCP16 budget governor) |
| `PRAETOR_TOOL_RPM` | 60 | Per-tool calls-per-minute rate limit (MCP16) |

Full list with OSINT keys and CI options in `.env.example`.

### Decision engine

Three backends (auto-selected, best first): local [Haruspex](https://github.com/TyrusRC/haruspex) model, any `PRAETOR_LLM_*` provider (including local Ollama), or off (deterministic ordering). The engine orders probes and enriches verdicts — it never drops coverage. **Local Haruspex is off by default** — set `PRAETOR_DECISION_PROVIDER=jev` to opt in (requires GPU or strong CPU). A remote API key (`AI_GATEWAY_API_KEY`) auto-enables the hosted gateway with no local resource cost.

## Knowledge Base

JSON files under `mcp-server/src/praetor/knowledge/`. Each file declares contexts, server-side matchers, and craft guidance. `auto_probe` loads them at runtime.

**Coverage (176 files, 1100+ contexts, 2060+ probes):** OWASP Web Top 10, API Top 10, LLM Top 10, Mobile Top 10, WSTG, ASVS 5.0, AISVS 1.0, MASVS v2, PayloadsAllTheThings, HackTricks Web + Cloud, banking/finance (PCI DSS, PSD2, Open Banking), exposure/OSINT discovery, CDN proxy bypass (Cache-Control CSP stripping, SVG namespace injection, image proxy SSRF), plus recent CVEs and research techniques (WebLogic CVE-2020-14882, React2Shell, PHP2Shell, Brotli, Squidbleed, wp2shell, nginx DAV, SonicWall SMA, Collabora, SharePoint, Next.js cache/SVG RCE, Handlebars AST injection, SAML encrypted assertion bypass, Shared-Parser Confusion, terminal escape injection). Index at [`_INDEX.md`](mcp-server/src/praetor/knowledge/_INDEX.md).

**Machine-readable index** (`_kb_index.json`): every category mapped to OWASP WSTG 4.2 test IDs (134/175), CWE IDs, escalation chains (170/175), prerequisites, tech-stack tags, and reference-only flags. Generated from `_wstg_cwe_map.py` via `_generate_index.py`. Now wired into `_load_all_knowledge` — reference-only and probeless classes are dropped before any file is opened.

**KB query (deterministic, non-ML + budgeted LLM re-rank)**: `auto_probe` orders the knowledge list via `prioritise(knowledge, targets, tech_stack, domain=)`. The sort key is `(targeting, class_value + boost, category)` — targeting dominates (a context whose `param_match` names a live parameter beats a high-tier class with no constraint), unknown classes default above the recon-output tier, and domain-aware signal folds in: a per-engagement `.burp-intel/<domain>/kb_priority.json` lets the operator or grow-agent boost or suppress classes, and confirmed-finding feedback (`findings.json` of the same domain) auto-raises classes that already landed hits. When the deterministic sort has tied the top of the list, the optional Haruspex engine re-ranks the probe budget — gated per engagement by three guards (`tools/scan/_haruspex_budget.py`): a SIGNATURE CACHE at `.burp-intel/<domain>/haruspex.json` replays a prior ordering for the same (top keys, params, tech) shape with zero LLM traffic; a PER-DOMAIN CALL CAP (`PRAETOR_HARUSPEX_MAX_PER_DOMAIN`, default 20) stops the re-ranker once the engagement has spent its budget; and a CONFIDENCE SKIP short-circuits whenever the deterministic sort opens with a wide score gap (≥2× class value, or targeted vs unconstrained next). Tech fingerprint falls back to recent response headers when `profile.json.tech_stack` is empty.

**Search tools**: `search_knowledge(query)` runs BM25 (same scorer that powers `search_tools`) over every category's description + context descriptions + `craft_guidance`; `list_knowledge(tech=, chains_from=, min_severity=)` reads `_kb_index.json` directly so an agent asking "classes that chain from CSRF" / "classes tagged django" / "critical-only classes" gets one targeted call instead of dumping 175 entries.

**Compliance mapping** (`knowledge/compliance_map.json`): every canonical vuln class maps to the standards items it satisfies (WSTG, ASVS 5.0, CWE, CAPEC, OWASP Top 10, PCI DSS v4.0.1, NIST SP 800-53 Rev 5). `save_finding` folds the mapping into `evidence.refs` when the caller supplies none, so reports carry compliance tables without hand-editing. `tools/_compliance.py::refs_for_class(vuln_type)` is the lookup entry point and uses `_vuln_class.canonical()` so aliases (`blind_sqli` / `sqli_blind`, `cookie_without_secure` / `cookie_flags`) share one entry.

## Save-Finding Pipeline

```
replay (≥3× for blind)  →  assess_finding (7-question gate)  →  save_finding (persist + dedup)
```

Gates: scope, reproducibility, impact, dedup, evidence, never-submit class, triager check, evidence quality. Severity is impact-first: confirmed exploit unlocks the class ceiling, unconfirmed caps at MEDIUM, scanner-only caps at LOW, staging caps at MEDIUM. Missing context (environment, exposure, business type) is flagged explicitly — the agent asks the operator instead of assuming. Operators override with `overrides=[...]` or per-program policy.

**5-outcome coverage taxonomy**: every tested tuple records one of `vulnerable`, `clean` (evidence ref required), `ruled_out` (reason required), `not_applicable` (reason required), or `needs_follow_up` — replacing the old binary pass/fail. `coverage_gaps(domain)` computes what remains untested.

## Agents

Two commanders (Opus-tier, strategic), one per-domain orchestrator, and specialized workers (recon, vuln-scanner, finding-verifier, payload-crafter, auth-tester, browser, mobile, network, cloud, LLM, and more). Full roster in [AGENTS.md](AGENTS.md).

## Cross-Host Support

Everything Claude Code auto-loads from disk is also exposed as MCP tools: `praetor_bootstrap()`, `get_rules()`, `list_skills()`/`get_skill()`, `list_agents()`/`get_agent()`. Non-Claude hosts call `praetor_bootstrap()` first. Per-host rule files ship for Claude Code, Codex, Gemini CLI, Cursor, and Windsurf.

The agent roster lives once in `.claude/agents/`. `scripts/sync_agents.py` generates the native per-host agent definitions from it — `.opencode/agent/` for opencode and `.gemini/agents/` for Gemini CLI — so every host runs the same playbooks without a hand-maintained copy. `build.sh` runs `sync_agents.py --check` and fails the build if a wrapper drifts from the roster.

For eager-loading hosts (Codex, dsh), set `PRAETOR_PROFILE` to advertise a smaller tool set. Gated tools stay runnable via `run_tool()`.

## Burp Edition Compatibility

**Professional** — full support.

**Community** — supported with fallbacks. `run_vigil` + `auto_probe` replace the active scanner; `analyze_proxy_passive` replaces passive scan rules; the built-in OOB callback server auto-activates when Collaborator is unavailable; `concurrent_requests` bypasses Intruder throttling. Run `check_pro_features()` at session start.

## Supported Platforms

Linux, macOS, Windows, WSL. The Java extension and Python server use platform-independent libraries.

## Contributing

- Open an issue for non-trivial changes before sending a PR
- Run tests: `cd mcp-server && uv run python -m unittest discover tests` (320+ test files) and `cd burp-extension && mvn package`
- Match existing style (Java: camelCase methods, snake_case JSON keys; Python: PEP 8, async tools)
- No external Java dependencies — extension uses only Montoya API and JDK

## License

[Apache License 2.0](LICENSE)
