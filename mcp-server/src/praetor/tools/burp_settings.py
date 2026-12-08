"""burp_settings — single dispatcher over the Burp settings Montoya actually exposes.

Montoya (Burp's extension API) only lets an extension read/drive a subset of Burp's
settings. This tool dispatches to the SAME REST endpoints the existing scope /
proxy_control tools already use (no new Java, no new endpoints) — it is a thinner,
single-entry-point surface over `configure_scope` / `check_scope` / `get_scope` /
`intercept` / `match_replace`.

SETTABLE actions (call `praetor.client`, verbatim endpoints):
    scope_get             GET  /api/scope
    scope_check           POST /api/scope/check            {url}
    scope_add             POST /api/scope/configure         {include: urls, exclude: [],
                                                              auto_filter: False, replace: False,
                                                              keep_in_scope: [], mode}
    scope_exclude         POST /api/scope/configure         {include: [], exclude: urls,
                                                              auto_filter: False, replace: False,
                                                              keep_in_scope: [], mode}
    intercept_on          POST /api/intercept/enable
    intercept_off         POST /api/intercept/disable
    intercept_status      GET  /api/intercept/status
    match_replace_list    GET  /api/match-replace
    match_replace_add     POST /api/match-replace/add       {rules}  (dangerous-header guard —
                                                              same _DANGEROUS_HEADER_PATTERNS
                                                              check as `match_replace`; force=True
                                                              to override)
    match_replace_delete  DELETE /api/match-replace/{rule_id}
    match_replace_clear   POST /api/match-replace/clear
    options_get           GET  /api/burp-control/options?level=project|user  (export
                             Burp options as JSON — Montoya exportProjectOptionsAsJson /
                             exportUserOptionsAsJson)
    options_set           POST /api/burp-control/options  {level, json: options_json}
                             (import — importProjectOptionsFromJson / importUserOptions…)
    task_engine_get       GET  /api/burp-control/task-engine  ({state: RUNNING|PAUSED})
    task_engine_set       POST /api/burp-control/task-engine  {state}  (pause/resume
                             Burp's global task execution engine — TaskExecutionEngine)

READ-ONLY DIAGNOSTIC HELPERS (parse the options_get JSON — read Montoya-only, no new
Java). Use these first when capture is broken before touching options_set:
    proxy_listeners_get     — parsed proxy.request_listeners entries (bind, port,
                              running, invisible, cert_mode, redirect)
    upstream_proxy_get      — parsed proxy.upstream_proxy (outbound chain rules)
    tls_passthrough_get     — parsed proxy.ssl_pass_through rules (hosts Burp lets
                              bypass TLS decryption — a match here explains 'no
                              history for that host')
    http_history_filter_get — proxy.http_history_filter + websockets_history_filter
                              + misc filter (what's HIDDEN from the UI vs ignored)
    capture_diag            — one-shot summary: listeners running/invisible, TLS
                              pass-through hosts, upstream chain count. First call
                              when you suspect Burp is NOT capturing a target.

FOCUSED WRITE HELPERS (export options -> patch -> re-import; safer than hand-editing
the whole options_set blob):
    tls_passthrough_add       url=<host regex>  — append {enabled:true, host, protocol:any}
                              to proxy.ssl_pass_through.rules. Use when a WAF rejects
                              Burp's TLS fingerprint on one host but subdomains must
                              stay MITM'd (narrow rule, e.g. '^dust\\.tt$').
    tls_passthrough_remove    url=<exact host regex> — remove entries whose host
                              equals the string.
    tls_passthrough_clear_all — empty proxy.ssl_pass_through.rules (fresh slate).

NOT SETTABLE via Montoya (returns a documented {"manual": ..., "montoya": False} dict;
`praetor.client` is never called, no silent error):
    proxy_listener        — Proxy > Proxy settings > Proxy listeners
    upstream_proxy        — Settings > Network > Connections > Upstream proxy servers
    tls                   — Settings > Network > TLS
    native_match_replace  — Proxy > Proxy settings > Match and replace (Burp's OWN native
                             rule table — distinct from Praetor's extension-owned
                             match_replace_* rule set, which IS settable above)
    intercept_state_read  — Proxy > Intercept (live held request/response body has no
                             Montoya getter; the on/off state IS readable via
                             intercept_status)
    active_editor         — the request/response the operator has focused in a Burp
                             message editor: Montoya UserInterface only CREATES/REGISTERS
                             editors, it has no getter for the active one (the official
                             PortSwigger server uses first-party internals). Send the item
                             to Repeater/Organizer or cite its proxy_history_index instead.

Unknown action -> {"error": "unknown action '<a>' — see docstring for the supported set"}
"""

import asyncio
import json as _json

from mcp.server.fastmcp import FastMCP

from praetor import client
from praetor.tools._scope_mode import set_mode
from praetor.tools.proxy_control._config import _DANGEROUS_HEADER_PATTERNS

# Serialises every export→mutate→reimport on the full Burp options blob so
# concurrent MCP callers cannot clobber each other's edits. Cross-process races
# with an operator editing the same section in the Burp UI between export and
# reimport are still possible — the handlers that mutate options surface a
# `ui_race_window` note so the operator sees the window exists.
_OPTIONS_WRITE_LOCK = asyncio.Lock()
_UI_RACE_NOTE = (
    "Burp options were re-imported as a whole; any manual UI edit made between "
    "the export and reimport of THIS call is overwritten. Avoid UI edits while "
    "tls_passthrough_* runs."
)


async def _export_project_options() -> dict:
    """Fetch project-level options and return parsed dict or {"error": ...}."""
    raw = await client.get("/api/burp-control/options", params={"level": "project"})
    if "error" in raw:
        return {"error": raw["error"]}
    blob = raw.get("json", "")
    if not isinstance(blob, str) or not blob:
        return {"error": "empty options JSON from Burp"}
    try:
        return {"options": _json.loads(blob)}
    except _json.JSONDecodeError as e:
        return {"error": f"options JSON parse failed: {e}"}


def _dig(d, *path, default=None):
    cur = d
    for k in path:
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return cur


async def _reimport_options(opts: dict) -> dict:
    """Serialise modified options and re-import at project level."""
    try:
        new_json = _json.dumps(opts)
    except (TypeError, ValueError) as e:
        return {"error": f"serialise failed: {e}"}
    res = await client.post(
        "/api/burp-control/options", json={"level": "project", "json": new_json}
    )
    if "error" in res:
        return {"error": res["error"]}
    return {"ok": True, "detail": res}

_MANUAL: dict[str, str] = {
    "proxy_listener": (
        "proxy_listener: Burp's Montoya API has no setter for the proxy listener "
        "bind address/port — configure it in the Burp UI: Proxy > Proxy settings > "
        "Proxy listeners"
    ),
    "upstream_proxy": (
        "upstream_proxy: Burp's Montoya API has no setter for upstream proxy "
        "chaining — configure it in the Burp UI: Settings > Network > Connections > "
        "Upstream proxy servers"
    ),
    "tls": (
        "tls: Burp's Montoya API has no setter for TLS/SSL pass-through or client "
        "certificate configuration — configure it in the Burp UI: Settings > "
        "Network > TLS"
    ),
    "native_match_replace": (
        "native_match_replace: Burp's Montoya API cannot read or write Burp's own "
        "native Proxy > Match and replace rule table (Praetor's match_replace_* "
        "actions manage a separate, extension-owned rule set, not this table) — "
        "configure it in the Burp UI: Proxy > Proxy settings > Match and replace"
    ),
    "intercept_state_read": (
        "intercept_state_read: Burp's Montoya API has no getter for the live "
        "contents of a currently-intercepted (held) request/response — inspect it "
        "in the Burp UI: Proxy > Intercept. (The intercept on/off STATE is readable "
        "via action='intercept_status'.)"
    ),
    "active_editor": (
        "active_editor: Burp's Montoya UserInterface API only creates/registers "
        "message editors — it exposes no getter for the request/response the operator "
        "currently has focused (the official PortSwigger server reads it via first-party "
        "internals outside public Montoya). Send the item to Repeater/Organizer, or work "
        "from its proxy_history_index, instead."
    ),
}


def register(mcp: FastMCP):

    @mcp.tool()
    async def burp_settings(
        action: str,
        urls: list[str] | None = None,
        url: str = "",
        rules: list[dict] | None = None,
        rule_id: str = "",
        force: bool = False,
        mode: str = "operator",
        level: str = "project",
        options_json: str = "",
        state: str = "",
    ) -> dict:
        """Control Burp settings actually exposed by Montoya, dispatched by `action`.

        Settable (routed to the same REST endpoints as configure_scope/check_scope/
        get_scope/intercept/match_replace — see module docstring for exact
        endpoints/payloads): scope_get, scope_check, scope_add, scope_exclude,
        intercept_on, intercept_off, intercept_status, match_replace_list,
        match_replace_add, match_replace_delete, match_replace_clear, options_get,
        options_set, task_engine_get, task_engine_set.

        Read-only diagnostic helpers (parsed from options_get JSON):
        proxy_listeners_get, upstream_proxy_get, tls_passthrough_get,
        http_history_filter_get, capture_diag.

        Focused write helpers (safer than options_set with full blob):
        tls_passthrough_add (url=<host regex>), tls_passthrough_remove
        (url=<exact host regex>), tls_passthrough_clear_all.

        Not settable via Montoya — returns {"manual": "...", "montoya": False}
        naming the Burp UI location, WITHOUT calling the extension: proxy_listener,
        upstream_proxy, tls, native_match_replace, intercept_state_read, active_editor.

        Args:
            action: one of the actions listed above.
            urls: full URLs — used by scope_add (as include) / scope_exclude (as exclude).
            url: single URL — used by scope_check.
            rules: list of {type, match, replace, scope?, enabled?} — used by match_replace_add.
            rule_id: rule id — used by match_replace_delete.
            force: match_replace_add only — allow a rule matching a dangerous header
                pattern (Host/Authorization/Cookie/Content-Length/Transfer-Encoding).
            mode: 'operator' (default, warn-and-log) or 'strict' (hard-block) —
                used by scope_add / scope_exclude (see `configure_scope`).
            level: 'project' (default) or 'user' — used by options_get / options_set.
            options_json: a Burp options JSON string — used by options_set (pair it
                with the JSON from a prior options_get, edited).
            state: 'RUNNING' or 'PAUSED' — used by task_engine_set.
        """
        a = action.lower()

        if a == "scope_get":
            data = await client.get("/api/scope")
            if "error" in data:
                return {"error": data["error"]}
            return data

        if a == "scope_check":
            if not url:
                return {"error": "scope_check requires url"}
            data = await client.post("/api/scope/check", json={"url": url})
            if "error" in data:
                return {"error": data["error"]}
            return data

        if a in ("scope_add", "scope_exclude"):
            try:
                set_mode(mode)
            except ValueError as e:
                return {"error": str(e)}
            payload = {
                "include": (urls or []) if a == "scope_add" else [],
                "exclude": (urls or []) if a == "scope_exclude" else [],
                "auto_filter": False,
                "replace": False,
                "keep_in_scope": [],
                "mode": mode,
            }
            data = await client.post("/api/scope/configure", json=payload)
            if "error" in data:
                return {"error": data["error"]}
            return data

        if a == "intercept_on":
            data = await client.post("/api/intercept/enable")
            if "error" in data:
                return {"error": data["error"]}
            return data

        if a == "intercept_off":
            data = await client.post("/api/intercept/disable")
            if "error" in data:
                return {"error": data["error"]}
            return data

        if a == "intercept_status":
            data = await client.get("/api/intercept/status")
            if "error" in data:
                return {"error": data["error"]}
            return data

        if a == "options_get":
            lvl = (level or "project").lower()
            if lvl not in ("project", "user"):
                return {"error": "level must be 'project' or 'user'"}
            data = await client.get("/api/burp-control/options", params={"level": lvl})
            if "error" in data:
                return {"error": data["error"]}
            return data

        if a == "options_set":
            lvl = (level or "project").lower()
            if lvl not in ("project", "user"):
                return {"error": "level must be 'project' or 'user'"}
            if not options_json:
                return {"error": "options_set requires options_json (a Burp options JSON string)"}
            data = await client.post(
                "/api/burp-control/options", json={"level": lvl, "json": options_json})
            if "error" in data:
                return {"error": data["error"]}
            return data

        if a == "task_engine_get":
            data = await client.get("/api/burp-control/task-engine")
            if "error" in data:
                return {"error": data["error"]}
            return data

        if a == "task_engine_set":
            want = (state or "").strip().upper()
            if want not in ("RUNNING", "PAUSED"):
                return {"error": "task_engine_set requires state='RUNNING' or 'PAUSED'"}
            data = await client.post(
                "/api/burp-control/task-engine", json={"state": want})
            if "error" in data:
                return {"error": data["error"]}
            return data

        if a == "match_replace_list":
            data = await client.get("/api/match-replace")
            if "error" in data:
                return {"error": data["error"]}
            return data

        if a == "match_replace_delete":
            if not rule_id:
                return {"error": "match_replace_delete requires rule_id"}
            data = await client.delete(f"/api/match-replace/{rule_id}")
            if "error" in data:
                return {"error": data["error"]}
            return data

        if a == "match_replace_clear":
            data = await client.post("/api/match-replace/clear")
            if "error" in data:
                return {"error": data["error"]}
            return data

        if a == "match_replace_add":
            if not rules:
                return {"error": "match_replace_add requires rules list"}
            if not force:
                blocked = []
                for i, r in enumerate(rules):
                    match_str = str(r.get("match", "")).lower()
                    for pat in _DANGEROUS_HEADER_PATTERNS:
                        if pat in match_str:
                            blocked.append(
                                f"rule #{i}: matches '{pat}' — set force=True to override"
                            )
                            break
                if blocked:
                    return {
                        "error": (
                            "Refused: dangerous header rewrite detected. "
                            + "; ".join(blocked)
                            + " Re-run with force=True if intentional."
                        )
                    }
            data = await client.post("/api/match-replace/add", json={"rules": rules})
            if "error" in data:
                return {"error": data["error"]}
            return data

        if a == "proxy_listeners_get":
            got = await _export_project_options()
            if "error" in got:
                return got
            listeners = _dig(got["options"], "proxy", "request_listeners", default=[])
            if not isinstance(listeners, list):
                return {"listeners": [], "note": "proxy.request_listeners absent or wrong shape"}
            out = []
            for L in listeners:
                if not isinstance(L, dict):
                    continue
                out.append({
                    "listen_mode": L.get("listen_mode"),
                    "listener_port": L.get("listener_port"),
                    "listener_specific_address": L.get("listener_specific_address"),
                    "running": L.get("running"),
                    "support_invisible_proxying": L.get("support_invisible_proxying"),
                    "redirect_to_host": L.get("redirect_to_host"),
                    "redirect_to_port": L.get("redirect_to_port"),
                    "force_use_ssl": L.get("force_use_ssl"),
                    "certificate_mode": L.get("certificate_mode"),
                })
            return {"listeners": out, "count": len(out)}

        if a == "upstream_proxy_get":
            got = await _export_project_options()
            if "error" in got:
                return got
            up = _dig(got["options"], "proxy", "upstream_proxy", default={})
            return {"upstream_proxy": up}

        if a == "tls_passthrough_get":
            got = await _export_project_options()
            if "error" in got:
                return got
            tls = _dig(got["options"], "proxy", "ssl_pass_through", default={})
            return {"ssl_pass_through": tls}

        if a == "http_history_filter_get":
            got = await _export_project_options()
            if "error" in got:
                return got
            opts = got["options"]
            return {
                "proxy_http_history_filter": _dig(opts, "proxy", "http_history_filter", default={}),
                "proxy_websockets_history_filter": _dig(opts, "proxy", "websockets_history_filter", default={}),
                "misc_filter": _dig(opts, "proxy", "misc", default={}),
            }

        if a == "capture_diag":
            got = await _export_project_options()
            if "error" in got:
                return got
            opts = got["options"]
            listeners_raw = _dig(opts, "proxy", "request_listeners", default=[]) or []
            running = [L for L in listeners_raw if isinstance(L, dict) and L.get("running")]
            invisible = [L for L in running if L.get("support_invisible_proxying")]
            upstream = _dig(opts, "proxy", "upstream_proxy", default={})
            upstream_rules = upstream.get("servers", []) if isinstance(upstream, dict) else []
            tls = _dig(opts, "proxy", "ssl_pass_through", default={})
            tls_hosts = tls.get("rules", []) if isinstance(tls, dict) else []
            return {
                "listeners_running": len(running),
                "listeners_invisible": len(invisible),
                "listeners_summary": [
                    {
                        "bind": f"{L.get('listener_specific_address') or '*'}:{L.get('listener_port')}",
                        "mode": L.get("listen_mode"),
                        "invisible": L.get("support_invisible_proxying"),
                        "cert_mode": L.get("certificate_mode"),
                    } for L in running
                ],
                "upstream_proxy_rules": len(upstream_rules),
                "tls_passthrough_rule_count": len(tls_hosts),
                "tls_passthrough_rules": tls_hosts,
                "hint": (
                    "If listeners_running=0 -> Burp is not listening. "
                    "If tls_passthrough rules match your target -> Burp is forwarding TLS blind "
                    "(no decrypt, no history). "
                    "If upstream_proxy rules point outbound somewhere unexpected -> capture goes elsewhere."
                ),
            }

        if a == "tls_passthrough_add":
            host_pat = (url or "").strip()
            if not host_pat:
                return {"error": "tls_passthrough_add requires url=<host regex> (e.g. '^dust\\.tt$')"}
            async with _OPTIONS_WRITE_LOCK:
                got = await _export_project_options()
                if "error" in got:
                    return got
                opts = got["options"]
                tls = opts.setdefault("proxy", {}).setdefault("ssl_pass_through", {})
                rules = tls.setdefault("rules", [])
                if not isinstance(rules, list):
                    rules = []
                    tls["rules"] = rules
                if any(isinstance(r, dict) and r.get("host") == host_pat for r in rules):
                    return {"ok": True, "note": f"rule '{host_pat}' already present", "rule_count": len(rules)}
                rules.append({"enabled": True, "host": host_pat, "protocol": "any"})
                res = await _reimport_options(opts)
                if "error" in res:
                    return res
                return {"ok": True, "added": host_pat, "rule_count": len(rules), "ui_race_window": _UI_RACE_NOTE}

        if a == "tls_passthrough_remove":
            host_pat = (url or "").strip()
            if not host_pat:
                return {"error": "tls_passthrough_remove requires url=<host regex to remove>"}
            async with _OPTIONS_WRITE_LOCK:
                got = await _export_project_options()
                if "error" in got:
                    return got
                opts = got["options"]
                tls = _dig(opts, "proxy", "ssl_pass_through", default={})
                rules = tls.get("rules", []) if isinstance(tls, dict) else []
                new_rules = [r for r in rules if not (isinstance(r, dict) and r.get("host") == host_pat)]
                removed = len(rules) - len(new_rules)
                if removed == 0:
                    return {"ok": True, "note": f"no rule matched '{host_pat}'", "rule_count": len(rules)}
                tls["rules"] = new_rules
                res = await _reimport_options(opts)
                if "error" in res:
                    return res
                return {"ok": True, "removed": removed, "rule_count": len(new_rules), "ui_race_window": _UI_RACE_NOTE}

        if a == "tls_passthrough_clear_all":
            async with _OPTIONS_WRITE_LOCK:
                got = await _export_project_options()
                if "error" in got:
                    return got
                opts = got["options"]
                tls = opts.setdefault("proxy", {}).setdefault("ssl_pass_through", {})
                before = len(tls.get("rules", []) or [])
                tls["rules"] = []
                res = await _reimport_options(opts)
                if "error" in res:
                    return res
                return {"ok": True, "cleared": before, "ui_race_window": _UI_RACE_NOTE}

        if a in _MANUAL:
            # Keep `manual` + `montoya: False` for every caller that already
            # dispatches on them; add `error` so a generic `"error" in result`
            # check (the dominant pattern) does not silently miss this
            # "cannot do that from Montoya" branch.
            return {
                "error": _MANUAL[a],
                "manual": _MANUAL[a],
                "montoya": False,
            }

        return {"error": f"unknown action '{action}' — see docstring for the supported set"}
