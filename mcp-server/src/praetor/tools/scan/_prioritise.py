"""Order the knowledge base by relevance before the probe budget cuts it off.

The orchestrator walks the knowledge list in order and stops at
`max_probes_per_param`. With ~1585 probes and a budget of 20, the order decides
everything and the list order was arbitrary.

That had a specific, repeatable failure. A context may declare `param_match`
and `tech_match`, and the orchestrator uses them to SKIP non-matching contexts
— so a context declaring neither matches every parameter. Those unconstrained
contexts (clickjacking, session_security, crypto_weakness) sat early in the list
and consumed the entire budget, while `sqli/error_based`, which declares
`param_match: ["id", "uid", ...]`, was never reached. Probing an integer `id`
on a classic-ASP app sent 20 probes and not one of them was SQL injection.

Sorting here rather than in Java keeps the fix in one language and needs no
change to the orchestrator: it still consumes the list in order, the order is
just no longer accidental.
"""

from __future__ import annotations

# Rule 29: spend the budget where MEDIUM+ lives. Injection reaching a sink,
# authorization, authentication/session, and business logic are what programs
# pay for. Header/TLS/config classes are recon output — they are still probed,
# just never at the expense of a class that can produce a real finding.
_CLASS_VALUE: dict[str, int] = {}


def _tier(names: tuple[str, ...], score: int) -> None:
    for n in names:
        _CLASS_VALUE[n] = score


# Keys must match REAL knowledge `category` names (e.g. `nosql`, not `nosqli`),
# or the tier silently never applies and the class drops to _DEFAULT_VALUE. The
# `_injection` suffix rule in class_value() covers the whole `*_injection` family
# (xpath/xslt/ldap/ssi/latex/xml/json/email/css/argv/grpc) without listing each.
_tier((
    "sqli", "nosql", "rce", "command_injection", "ssti", "ssrf", "xxe",
    "deserialization", "path_traversal", "lfi", "file_upload",
    "request_smuggling", "prototype_pollution", "graphql_injection",
    # RCE / SSRF / request-smuggling / prototype-pollution siblings that a
    # stale tier list left dropping to _DEFAULT_VALUE (below XSS).
    "log4shell", "request_splitting", "http_desync", "parser_differential",
    "cspp", "trpc_sspp", "edge_worker_ssrf",
), 6)
_tier((
    "idor", "bola", "bfla", "bopla", "access_control", "auth_bypass",
    "authentication", "authorization", "jwt", "oauth", "saml", "session",
    "mass_assignment", "business_logic", "race_condition", "state_machine_race",
    "second_order", "privilege_escalation",
    # Authz / logic / data-exposure paying classes missed by the prefix
    # fallback (web_llm KB verified present; insecure_deserialization is
    # intentionally omitted — it merges into deserialization at tier 6).
    "payment_flow", "excessive_data_exposure", "mobile_api",
    "scim_provisioning", "webhook_replay", "orm_leak", "web_llm",
    # Modern attack surfaces: gRPC IDOR is authz testing, MCP tool poisoning
    # is privilege escalation, DNS rebinding bypasses network boundaries.
    "grpc", "mcp_server_attacks", "mcp_tool_poisoning", "dns_rebinding",
), 5)
_tier((
    "xss", "dom_xss", "csrf", "cache_poisoning", "cors", "open_redirect",
    "host_header", "graphql", "api_abuse", "websocket",
), 3)
_tier((
    "clickjacking", "session_security", "crypto_weakness", "ssl", "tls",
    "security_headers", "missing_headers", "info_disclosure", "cookie",
    "rate_limit", "version_disclosure",
), 0)

# Unknown-class default sits ABOVE the noise tier (headers/TLS/cookies at 0)
# so a KB file added without an explicit tier entry is probed before recon
# output. Most new KB classes are emerging authz / injection families — a new
# file silently dropping below XSS was the common failure mode here.
_DEFAULT_VALUE = 4


def class_value(category: str) -> int:
    """Impact tier for a knowledge category. Unknown classes sit above the
    recon-output tier (headers/TLS)."""
    cat = (category or "").lower()
    if cat in _CLASS_VALUE:
        return _CLASS_VALUE[cat]
    # The whole `*_injection` family reaches a sink — rank it with the injection
    # tier without enumerating every language (xpath/xslt/ldap/ssi/grpc/...).
    if cat.endswith("_injection"):
        return 6
    # Split files (`ssti_elixir`, `sqli_mssql`) inherit their parent's tier.
    for name, score in sorted(_CLASS_VALUE.items(), key=lambda kv: -len(kv[0])):
        if cat.startswith(name + "_"):
            return score
    return _DEFAULT_VALUE


def _param_hit(param_match: list, params: set[str]) -> bool:
    """True when a declared param_match names one of the target parameters."""
    if not param_match or not params:
        return False
    for want in param_match:
        w = str(want).lower()
        if any(w == p or w in p or p in w for p in params):
            return True
    return False


def score_entry(kb: dict, params: set[str], tech: set[str]) -> tuple[int, int, str]:
    """Sort key for one knowledge file. Higher sorts first.

    Returns (targeting, value, category) — targeting dominates, because a class
    that declares it applies to this parameter is nearly always a better use of
    a probe than a high-value class that says nothing about where it applies.
    """
    category = str(kb.get("category") or "")
    targeting = 0
    universal = True

    for ctx in (kb.get("contexts") or {}).values():
        if not isinstance(ctx, dict):
            continue
        pm = ctx.get("param_match") or []
        tm = ctx.get("tech_match") or []
        if pm or tm:
            universal = False
        if _param_hit(pm, params):
            targeting = max(targeting, 4)
        if tm and tech and any(str(t).lower() in tech for t in tm):
            targeting = max(targeting, targeting + 2 if targeting else 2)

    # A context constrained to OTHER parameters/stacks will be skipped by the
    # orchestrator anyway, so it costs nothing to rank it low. An unconstrained
    # context matches everything, which is exactly why it must not lead: it
    # would spend the budget before any targeted class is reached.
    if universal:
        targeting = -1

    return (targeting, class_value(category), category)


def target_tech_stack(domain: str) -> list[str]:
    """Detected tech for a domain from saved recon, or a header fallback.

    Primary source: `profile.json.tech_stack` populated by discover_attack_surface.
    Fallback: when recon has not run yet, infer a quick stack from the most recent
    proxy history response headers (`Server`, `X-Powered-By`, `Via`, `X-AspNet-*`
    and Set-Cookie prefixes). The fallback is deliberately coarse — it only ever
    raises a score, never lowers one, so a wrong guess costs ranking precision,
    not correctness.
    """
    if not domain:
        return []
    try:
        import json
        from praetor.tools.intel import _intel_path
        path = _intel_path(domain) / "profile.json"
        if path.exists():
            profile = json.loads(path.read_text(encoding="utf-8"))
            stack = profile.get("tech_stack") or []
            if isinstance(stack, list) and stack:
                return [str(t) for t in stack]
    except Exception:
        pass
    return _tech_from_recent_headers(domain)


def _tech_from_recent_headers(domain: str) -> list[str]:
    """Coarse tech hint from the response headers of the last few history
    entries for `domain`. Pure-local read, no HTTP I/O."""
    try:
        import json
        from praetor.tools.intel import _intel_path
        path = _intel_path(domain) / "headers_recent.json"
        if not path.exists():
            return []
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            return []
    except Exception:
        return []
    tech: set[str] = set()
    _MAP = {
        "nginx": "nginx", "apache": "apache", "iis": "iis",
        "cloudflare": "cloudflare", "akamai": "akamai",
        "asp.net": "aspnet", "aspnet": "aspnet", "x-aspnet": "aspnet",
        "php": "php", "express": "express", "node": "nodejs",
        "django": "django", "laravel": "laravel", "rails": "rails",
        "spring": "spring", "tomcat": "tomcat", "nuxt": "nuxt",
        "sveltekit": "sveltekit", "next.js": "nextjs", "nextjs": "nextjs",
        "wordpress": "wordpress", "drupal": "drupal", "joomla": "joomla",
        "jsessionid": "java", "phpsessid": "php", "connect.sid": "express",
        "csrftoken": "django", "_rails_session": "rails",
    }
    for entry in data[-20:]:
        if not isinstance(entry, dict):
            continue
        for h, v in (entry.get("headers") or {}).items():
            blob = f"{h}:{v}".lower()
            for needle, tag in _MAP.items():
                if needle in blob:
                    tech.add(tag)
    return sorted(tech)


def _domain_override(domain: str | None) -> tuple[dict[str, int], set[str]]:
    """Per-engagement KB priority override.

    Lives at `.burp-intel/<domain>/kb_priority.json`:
        {"boost": {"web_llm": 6, "ai_prompt_injection": 6}, "suppress": ["clickjacking"]}
    `boost` raises the (targeting + class_value) sort key by the value supplied
    (clamped 1..10). `suppress` forces the entry to the bottom. Grow-agent may
    write this when it fingerprints an unusual stack; the operator may also
    author it by hand. Fail-open: a missing or malformed file leaves scoring
    untouched.
    """
    if not domain:
        return {}, set()
    try:
        import json
        from praetor.tools.intel import _intel_path
        p = _intel_path(domain) / "kb_priority.json"
        if not p.exists():
            return {}, set()
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}, set()
    boost = {}
    for k, v in (data.get("boost") or {}).items():
        try:
            n = int(v)
        except (TypeError, ValueError):
            continue
        boost[str(k).lower()] = max(1, min(10, n))
    suppress = {str(x).lower() for x in (data.get("suppress") or [])}
    return boost, suppress


def _findings_feedback(domain: str | None) -> dict[str, int]:
    """Count confirmed findings per canonical vuln class on this domain.

    A domain with two or more confirmed SQLi findings almost always has more
    SQLi to find, so the next probe round promotes `sqli` and its split files
    (`sqli_blind`, `sqli_engines`). Returns {category: hit_count}.
    """
    if not domain:
        return {}
    try:
        import json
        from praetor.tools.intel import _intel_path
        p = _intel_path(domain) / "findings.json"
        if not p.exists():
            return {}
        data = json.loads(p.read_text(encoding="utf-8")) or {}
    except Exception:
        return {}
    counts: dict[str, int] = {}
    try:
        from praetor.tools._vuln_class import canonical
    except Exception:
        canonical = lambda x: (x or "").lower()  # noqa: E731
    for f in data.get("findings") or []:
        if not isinstance(f, dict):
            continue
        if (f.get("status") or "").lower() != "confirmed":
            continue
        vt = canonical(f.get("vuln_type") or "")
        if vt:
            counts[vt] = counts.get(vt, 0) + 1
    return counts


def prioritise(
    knowledge: list[dict], targets: list[dict], tech_stack=None,
    domain: str | None = None,
) -> list[dict]:
    """Reorder knowledge files most-relevant-first for this set of targets.

    Scored against the union of the targets' parameters. Per-target ordering
    would be sharper, but the orchestrator takes one list for the whole call and
    skips contexts whose `param_match` misses the parameter it is currently on —
    so a file ranked high for one target costs nothing on the others.

    When `domain` is given, per-engagement overrides and confirmed-finding
    feedback also influence the sort — classes with prior hits on this target
    rise, suppressed classes sink.
    """
    params = {
        str(t.get("parameter") or "").lower()
        for t in targets or []
        if isinstance(t, dict) and t.get("parameter")
    }
    tech = {str(t).lower() for t in (tech_stack or [])}
    boost, suppress = _domain_override(domain)
    feedback = _findings_feedback(domain)

    def _key(kb: dict) -> tuple:
        cat = (kb.get("category") or "").lower()
        targeting, value, cat_name = score_entry(kb, params, tech)
        if cat in suppress:
            return (-99, -99, cat_name)
        extra = 0
        # Per-domain boost: operator / grow-agent decision.
        if cat in boost:
            extra += boost[cat]
        # Findings feedback: ≥2 confirmed hits on this class, +2; 1 hit, +1.
        # Also match on the `category` prefix so sqli → sqli_blind boosts.
        hits = feedback.get(cat, 0)
        for base, count in feedback.items():
            if cat.startswith(base + "_"):
                hits = max(hits, count)
        if hits >= 2:
            extra += 2
        elif hits == 1:
            extra += 1
        return (targeting, value + extra, cat_name)

    return sorted(knowledge, key=_key, reverse=True)


async def prioritise_with_haruspex(
    knowledge: list[dict], targets: list[dict], tech_stack=None,
    budget: int = 40, domain: str = "security",
) -> list[dict]:
    """Deterministic ordering first, then Haruspex re-ranks the top `budget`.

    The deterministic sort runs unconditionally. If the decision engine is
    available, the top `budget` entries (the ones within the probe budget)
    are sent to Haruspex in a single batch call for relevance scoring.
    Haruspex may reorder within the budget window — a class the deterministic
    tier scored lower but Haruspex deems highly relevant for THIS target
    moves up. Entries beyond the budget stay in their deterministic order.

    Three guards cap LLM spend per engagement (`_haruspex_budget` module):
      - CACHE: an identical (top keys, params, tech) signature returns the
        cached order with zero LLM traffic.
      - BUDGET: at PRAETOR_HARUSPEX_MAX_PER_DOMAIN calls the re-rank is
        skipped and the deterministic order stands.
      - CONFIDENCE: when the deterministic top-1 opens with a wide gap
        (2x class value, or targeted vs unconstrained next), the re-rank
        cannot improve the answer — skip the round-trip.

    Fail-open: if Haruspex is off or errors, the deterministic order stands.
    """
    ordered = prioritise(knowledge, targets, tech_stack, domain=domain)
    if budget <= 0 or len(ordered) <= 1:
        return ordered

    from praetor.tools.scan import _haruspex_budget as hb

    top = ordered[:budget]
    rest = ordered[budget:]
    top_keys = [kb.get("category", "") for kb in top]

    # Guard 1: cache. Same (domain, keys, params, tech) → prior order.
    cached = hb.cached_order(domain, top_keys, targets, tech_stack)
    if cached is not None:
        hb.record_skip(domain, "cache")
        key_order = {k: i for i, k in enumerate(cached)}
        top_cached = sorted(top, key=lambda kb: key_order.get(kb.get("category", ""), 999))
        return top_cached + rest

    # Guard 2: per-domain call cap exhausted.
    if hb.is_budget_exceeded(domain):
        hb.record_skip(domain, "budget")
        return ordered

    # Guard 3: deterministic sort already decisive.
    if hb.should_skip_by_confidence(top):
        hb.record_skip(domain, "confidence")
        return ordered

    try:
        from praetor.tools._decision import resolve_decision, rank_relevant
        cfg = resolve_decision()
        if cfg.tier == "off":
            return ordered

        target_desc = ", ".join(
            f"{t.get('parameter', '?')} on {t.get('endpoint', '?')}"
            for t in (targets or [])[:5]
        )
        tech_desc = ", ".join(list(tech_stack or [])[:10])
        state = f"Target: {target_desc}. Tech stack: {tech_desc or 'unknown'}."

        items = [
            {"key": kb.get("category", f"kb-{i}"),
             "state": f"{kb.get('category', '')} — {len(kb.get('contexts', {}))} contexts",
             "label": kb.get("category", "")}
            for i, kb in enumerate(top)
        ]
        ranked = await rank_relevant(state, items, cfg=cfg)
        key_order = {r["key"]: i for i, r in enumerate(ranked)}
        top_reranked = sorted(top, key=lambda kb: key_order.get(kb.get("category", ""), 999))
        final_order = [kb.get("category", "") for kb in top_reranked]
        hb.record_call(domain, top_keys, targets, tech_stack, final_order)
        return top_reranked + rest
    except Exception:
        return ordered
