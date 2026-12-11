"""Tool-lane gating — advertise only the tools a given engagement needs.

Why: a host that eager-loads every tool schema into its LLM call (dsh / Codex via
the API) pays a large share of its context window on tool definitions before any
work. Claude Code defers schemas (names-only until used) so it never pays that; other
hosts have no such mechanism. The only server-side lever is to REGISTER fewer tools.
This module
classifies every tool into a lane and lets `apply_profile` drop the lanes an
engagement is not using.

Design:
- Each tool belongs to exactly one lane, decided by the package that defined it
  (`fn.__module__`'s 3rd component), with per-tool overrides for the few packages
  that span lanes (exploit = web confirm_* + msf + mcp; redteam = network + report).
- `core` is the complement: anything not claimed by an optional lane stays on
  ALWAYS. Unclassified/new tools default to core — fail-safe (never silently hidden).
- `PRAETOR_PROFILE` selects lanes; DEFAULT `lean` (web + recon_ext) — lane promotion
  via `run_tool` / `use_lane` auto-unlocks the rest. Eager-loading hosts (dsh, Codex)
  drop ~400 tool schemas on session start without losing reachability. Claude Code
  defers tool schemas, so the default has no effect on it. Set `PRAETOR_PROFILE=all`
  to restore the pre-lean behaviour.

Gating NEVER blocks a workflow. A gated tool is removed from the advertised manifest
(no tokens) but kept in HIDDEN, still fully executable. The core `run_tool` dispatcher
runs any hidden tool (and fetches its schema on demand — app-layer lazy loading), and
`promote_lane` re-advertises a lane. When a lane is promoted, `run_tool` / `use_lane`
fire `tools/list_changed`; a client that honours it re-fetches and the lane appears
live — both Claude Code and the dsh MCP client do (dsh's connection.ts wires
`onChanged -> refreshTools -> syncTools`, and the server advertises the
tools.listChanged capability in server.py). `run_tool` still executes a hidden tool
even before promotion, so the mid-engagement pivot is never a dead end regardless.

Safety Rules 5-9 and the save-finding gate are enforced in the tool layer regardless
of which tools are advertised or hidden.
"""

from __future__ import annotations

# ---- lanes -----------------------------------------------------------------

CORE = "core"
LANES = ("web", "recon_ext", "scanners", "network", "msf", "llm", "mobile", "fuzz")
ALL_LANES = frozenset(LANES)

# package (fn.__module__ split('.')[2]) -> lane. Packages not listed are CORE.
_PACKAGE_LANE = {
    # web attack / test surface + Burp HTTP-interaction primitives
    "testing": "web", "testing_extended": "web", "edge": "web", "vuln": "web",
    "auth": "web", "scan": "web", "collaborate": "web", "browser": "web",
    "dom": "web", "dom_probe": "web", "dom_xss_executed": "web",
    "csp_analyzer": "web", "postmessage_probe": "web", "session": "web",
    "repeater": "web", "macro": "web", "payloads": "web", "secrets": "web",
    "analysis": "web", "harvest": "web", "bucket_urls": "web",
    "waf_bypass": "web", "clean_room_confirm": "web", "adhoc_probe": "web",
    "shadow_repeater": "web", "smart_js_analyze": "web",
    "smart_request_triage": "web", "recon": "web", "pyexploit": "web",
    "grpc_probe": "web", "saml_xsw_probe": "web", "dns_rebind_probe": "web",
    "sse_probe": "web", "http3_probe": "web", "sveltekit_probe": "web",
    "nuxt_island_probe": "web", "graphql_csrf_probe": "web",
    "struts2_ognl_probe": "web", "grpc_path_canonicalization_probe": "web",
    "fastmcp_openapi_ssrf_probe": "web", "apollo_federation_probe": "web",
    "graphql_entities_injection_probe": "web",
    "spring_grpc_thread_leak_probe": "web",
    "unicode_normalize_split_probe": "web", "bopla_probe": "web",
    "cve_variant_probe": "web", "version_delta": "web", "rre_chain_finder": "web",
    "auth_negotiate": "web",
    # infra recon CLIs (ProjectDiscovery suite)
    "recon_pd": "recon_ext",
    # external OSINT / DNS / CVE-DB / attack-surface recon — same family as
    # recon_pd; without these keys they defaulted to CORE and shipped in every
    # profile (incl. `core`), defeating a lean manifest on an eager host.
    "recon_extended": "recon_ext", "cve": "recon_ext",
    "easm": "recon_ext", "visual_easm": "recon_ext",
    "secret_audit": "web", "gcp_key_audit": "web",
    # SCA / IaC / cloud / k8s / CI / SAST scanners
    "sca": "scanners", "k8s_audit": "scanners", "cloud_audit": "scanners",
    "iac_scan": "scanners", "ci_audit": "scanners", "source_aware": "scanners",
    "vulnwalker": "scanners", "sast_handoff": "scanners",
    # network / AD lane
    "network": "network", "nmap_report": "network", "redteam": "network",
    "expedition": "network",
    # LLM / AI + MCP-security lane
    "llm_redteam": "llm", "local_llm": "llm", "web_llm_sweep": "llm",
    "scan_llm_infra": "llm", "mcptox": "llm", "owasp_asi_top10": "llm",
    "a2a_agent_card_probe": "llm", "mcp_enumerate": "llm",
    "mcp_jsonrpc_probe": "llm", "mcp_stdio_shell_meta_probe": "llm",
    "mcp_schema_drift": "llm", "mcp_invisible_unicode": "llm",
    "claude_code_hook_scanner": "llm", "cua_probe": "llm",
    # mobile device lane
    "mobile": "mobile",
    # file-fuzzing + CVE-exploitability lane (heavy/loud — bounded, DoS-gated)
    "fuzzing": "fuzz",
}

# per-tool overrides for packages that span lanes. tool name -> lane.
_TOOL_LANE = {
    # exploit pkg: web confirmers vs metasploit vs mcp-attack
    "confirm_rce": "web", "confirm_sqli": "web", "confirm_ssrf": "web",
    "confirm_ssti": "web", "confirm_xxe": "web", "blind_sqli_extract": "web",
    "msf_check": "msf", "msf_exploit": "msf", "msf_module_info": "msf",
    "msf_payload_gen": "msf", "msf_search": "msf", "msfrpc_login": "msf",
    "msfrpc_module_check": "msf", "msfrpc_module_execute": "msf",
    "msfrpc_module_info": "msf", "msfrpc_module_search": "msf",
    "msfrpc_version": "msf", "probe_mcp_server_attacks": "llm",
    # recon pkg: tool-availability diagnostic is core
    "check_recon_tools": CORE,
    # analysis pkg is web, but this one is a source SAST scanner — group it with
    # the other scanners so a `scanners`/`cloud` profile actually carries it.
    "run_mantis": "scanners",
}

# named profiles -> the optional lanes they enable (core is always on).
PROFILES = {
    "all": set(ALL_LANES),
    "core": set(),
    "lean": {"web", "recon_ext"},  # DEFAULT — web + recon_ext; other lanes
                                   # auto-promote on demand via run_tool / use_lane.
    "codex": {"web"},  # lean variant for OpenAI Codex / eager tools-only hosts.
    "web": {"web"},
    "bugbounty": {"web", "recon_ext"},
    "recon": {"web", "recon_ext"},
    "network": {"network"},
    "mobile": {"mobile"},
    "llm": {"llm"},
    "cloud": {"scanners"},
    "scanners": {"scanners"},
    "msf": {"network", "msf"},
}

DEFAULT_PROFILE = "lean"


def tool_lane(name: str, module: str) -> str:
    """The lane a tool belongs to. Override wins; else package; else CORE."""
    if name in _TOOL_LANE:
        return _TOOL_LANE[name]
    parts = module.split(".")
    pkg = parts[2] if len(parts) > 2 else module
    return _PACKAGE_LANE.get(pkg, CORE)


def resolve_lanes(profile: str) -> set[str]:
    """Profile string -> enabled optional lanes (core implicit, always on).

    Accepts a named profile ('web', 'all', 'network', ...) or a comma list of
    lane names ('web,network,mobile'). Unknown tokens are ignored. Always a
    valid set; falls back to the default profile when the string is empty/bad.
    """
    s = (profile or "").strip().lower()
    if not s:
        return set(PROFILES[DEFAULT_PROFILE])
    if s in PROFILES:
        return set(PROFILES[s])
    lanes = {tok.strip() for tok in s.split(",") if tok.strip()}
    valid = lanes & ALL_LANES
    return valid or set(PROFILES[DEFAULT_PROFILE])


# set by apply_profile so a status tool can report what is live.
LAST_APPLIED: dict = {"profile": DEFAULT_PROFILE,
                      "enabled_lanes": sorted(PROFILES[DEFAULT_PROFILE]),
                      "kept": 0, "removed": 0}

# Tools gated OUT of the manifest but kept EXECUTABLE. name -> Tool object. A gated
# tool costs no manifest tokens (not in tools/list) yet is never blocked: the core
# `run_tool` dispatcher runs it from here, and `promote_lane` can re-advertise it.
HIDDEN: dict = {}


def _lane_of(name: str, tool) -> str:
    module = getattr(getattr(tool, "fn", None), "__module__", "") or ""
    return tool_lane(name, module)


def _sort_tool_manifest(tm) -> None:
    """Reorder ``tm._tools`` by name so the tools/list response is stable.

    Prompt-cache prefixes are keyed on the serialised manifest. Without a
    stable order, lane promotion or restart shuffles tools and invalidates
    the host's cache. Sorting alphabetically costs nothing at serve time
    and lets the host reuse the prefix across sessions and across lane
    promotions.
    """
    try:
        ordered = {name: tm._tools[name] for name in sorted(tm._tools)}
        tm._tools.clear()
        tm._tools.update(ordered)
    except Exception:
        pass


def apply_profile(mcp, profile: str) -> dict:
    """Gate tools not in `profile` OUT of the manifest — but keep them executable.

    Removed tools move to HIDDEN (still runnable via `run_tool` / re-advertisable via
    `promote_lane`), so gating shrinks the manifest without ever blocking a workflow.
    Core tools are never gated. Idempotent given the same registered set. The
    surviving manifest is sorted alphabetically before return — see
    ``_sort_tool_manifest`` for the cache rationale.
    """
    global LAST_APPLIED
    enabled = resolve_lanes(profile)
    tm = mcp._tool_manager
    HIDDEN.clear()
    kept = 0
    for name, tool in list(tm._tools.items()):
        lane = _lane_of(name, tool)
        if lane != CORE and lane not in enabled:
            HIDDEN[name] = tool
            tm.remove_tool(name)
        else:
            kept += 1
    _sort_tool_manifest(tm)
    LAST_APPLIED = {"profile": profile, "enabled_lanes": sorted(enabled),
                    "kept": kept, "removed": len(HIDDEN)}
    return LAST_APPLIED


def hidden_by_lane() -> dict:
    """{lane: [tool names]} for the currently-gated (hidden-but-runnable) tools."""
    out: dict = {}
    for name, tool in HIDDEN.items():
        out.setdefault(_lane_of(name, tool), []).append(name)
    for names in out.values():
        names.sort()
    return out


def promote_lane(mcp, lane: str) -> list[str]:
    """Re-advertise every hidden tool of `lane` (move it back into the manifest).

    Returns the promoted tool names. A host that honours tools/list_changed then
    sees them directly; on a host that does not, they were already reachable via
    `run_tool`, so nothing was ever blocked. Updates LAST_APPLIED so `get_profile`
    reports the lane as enabled (not still gated) after a runtime promotion.
    """
    global LAST_APPLIED
    tm = mcp._tool_manager
    promoted = []
    for name, tool in list(HIDDEN.items()):
        if _lane_of(name, tool) == lane:
            tm._tools[name] = tool
            del HIDDEN[name]
            promoted.append(name)
    if promoted:
        _sort_tool_manifest(tm)
        enabled = sorted(set(LAST_APPLIED["enabled_lanes"]) | {lane})
        LAST_APPLIED = {**LAST_APPLIED, "enabled_lanes": enabled,
                        "kept": len(tm._tools), "removed": len(HIDDEN)}
    return promoted
