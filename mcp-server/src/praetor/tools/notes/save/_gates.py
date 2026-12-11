"""Pre-persist validation gates for save_finding (Rule 10c).

Each gate returns an error string that aborts the save, or None to proceed. All
are pure and synchronous except recon_gate, which resolves recon_gate_check via
an inline import at call time so the test patch target stays valid.
"""

import re as _re

from praetor.tools._vuln_class import canonical
from praetor.tools.advisor._context import word_boundary_pattern
from praetor.tools.advisor_kb import (
    CONDITIONAL_NEVER_SUBMIT_TYPES,
    NEVER_SUBMIT_KEYWORDS,
    NEVER_SUBMIT_TYPES,
    SENSITIVE_ENDPOINT_PATTERNS,
)
from praetor.tools.report.severity import (
    SEVERITY_RANK,
    severity_cap_for,
    severity_cvss_conflict,
    tier_guidance,
)

from .._helpers import _load_findings_file, _safe_findings_path
from ._systemic import _find_systemic_sibling

# Tool-call format guard markers: if the caller's evidence_text contains any
# literal Anthropic-style tool-parameter marker, the harness almost certainly
# truncated the parameter block — every later parameter (status / vuln_type /
# parameter / confidence / chain_with) silently reverted to defaults, producing
# a "saved but with empty fields" finding that's hard to spot.
LEAK_MARKERS = (
    "</evidence_text>",
    "</invoke>",
    "<status>",
    "<vuln_type>",
    "<parameter>",
    "<confidence>",
    "<chain_with>",
    "<human_verified>",
)


def evidence_leak_gate(evidence_text: str) -> str | None:
    for m in LEAK_MARKERS:
        if m in (evidence_text or ""):
            return (
                f"Error: evidence_text contains tool-call leak marker {m!r}. "
                "This usually means a malformed parameter block (the harness "
                "swallowed later parameters into evidence_text, leaving "
                "vuln_type / parameter / status / confidence at defaults). "
                "Re-issue save_finding with a clean evidence_text and each "
                "parameter as its own argument."
            )
    return None


def never_submit_gate(vuln_type: str, chain_with, override_set: set,
                      endpoint: str = "", evidence_text: str = "") -> str | None:
    # ── NEVER-SUBMIT gate (canonicalized) ─────────────────────
    # The authoritative Java gate matches vuln_type raw against a
    # differently-spelled set (open_redirect_no_chain, missing_security_header,
    # ...), so a finding tagged in its canonical Python spelling
    # (open_redirect, missing_headers, cookie_flags) slips past the very
    # hard-reject _vuln_class.canonical() exists to enforce — the same
    # spelling bypass q6_never_submit already fixed on the advisory path.
    # Close it here, in the layer that owns canonicalization: an
    # unconditional NEVER-SUBMIT class is reportable only chained.
    canon_vuln = canonical(vuln_type)
    overridden = ("q6_never_submit" in override_set or "never_submit" in override_set)
    if canon_vuln in NEVER_SUBMIT_TYPES and not chain_with and not overridden:
        return (
            f"NEVER-SUBMIT GATE: '{vuln_type}' ({canon_vuln}) — "
            f"{NEVER_SUBMIT_TYPES[canon_vuln]}.\n"
            "  Standalone it is noise a triager closes Informative. Report it\n"
            "  only chained into real impact: pass chain_with=['fNNN'].\n"
            "  Deliberate exception: overrides=['q6_never_submit:<reason>']."
        )
    # ── CONDITIONAL NEVER-SUBMIT (mirror q6_never_submit on the save path) ──
    # These classes flip to reportable ONLY when chained, or — for the
    # endpoint-gated subset (rate_limit / clickjacking / csrf_logout /
    # host_header_no_cache / options_method) — when the endpoint is sensitive.
    # assess_finding enforces this; save_finding did not, so a direct save of
    # cors_no_creds / options_method / info_disclosure on a non-sensitive
    # endpoint persisted standalone. Close that here too.
    if canon_vuln in CONDITIONAL_NEVER_SUBMIT_TYPES and not chain_with and not overridden:
        # Prefixes whose conditional class flips on a sensitive endpoint. Kept in
        # sync with q6_never_submit.ENDPOINT_GATED_KEYS.
        endpoint_gated_prefixes = (
            "rate_limit", "clickjacking", "csrf_logout",
            "host_header_no_cache", "options_method",
        )
        endpoint_gated = any(canon_vuln.startswith(p) for p in endpoint_gated_prefixes)
        sensitive = any(p in (endpoint or "").lower() for p in SENSITIVE_ENDPOINT_PATTERNS)
        if endpoint_gated and sensitive:
            return None  # sensitive-flow impact applies — reportable (mirrors q6)
        return (
            f"NEVER-SUBMIT GATE (conditional): '{vuln_type}' ({canon_vuln}) — "
            f"{CONDITIONAL_NEVER_SUBMIT_TYPES[canon_vuln]}.\n"
            "  Reportable only chained (chain_with=['fNNN'])"
            + (" or on a sensitive endpoint (auth/reset/payment)."
               if endpoint_gated else ".") + "\n"
            "  Deliberate exception: overrides=['q6_never_submit:<reason>']."
        )
    # ── Evidence-text keyword scan (mirror q6_never_submit stage 3) ──
    # A direct save_finding bypassed the advisory Q6 keyword stage, so
    # save_finding(vuln_type='xss', evidence_text='self-XSS: victim pastes
    # payload in devtools') persisted a class the evidence itself flags as
    # never-submit. Mirror the keyword + 24-char negation-window scan here,
    # keyed on the shared NEVER_SUBMIT_KEYWORDS constant. Chained findings pass
    # (the keyword class is reportable once chained), same as q6.
    if not overridden and not chain_with:
        prose = (evidence_text or "").lower()
        negation_window = 24
        negators = (
            " not ", " no ", "isn't ", "is not", "without ", "instead of",
            "ruled out", "not a ", "not just",
        )
        for kw, reason in NEVER_SUBMIT_KEYWORDS.items():
            m = word_boundary_pattern(kw).search(prose)
            if not m:
                continue
            lookback = prose[max(0, m.start() - negation_window):m.start()]
            if any(neg in lookback for neg in negators):
                continue
            return (
                f"NEVER-SUBMIT GATE (evidence keyword): evidence_text matches "
                f"'{kw}' — {reason}.\n"
                "  The evidence itself describes a never-submit class. Report it\n"
                "  only chained into real impact: pass chain_with=['fNNN'].\n"
                "  Deliberate exception: overrides=['q6_never_submit:<reason>']."
            )
    return None


def scanner_proof_gate(evidence_text: str, evidence, reproductions,
                       human_verified: bool, impact: str, description: str,
                       override_set: set) -> str | None:
    # ── Rule 13c: an unverified scanner hit is not a finding ──
    # assess_finding runs this (advisor_kb.scanner_proof); a DIRECT save_finding
    # skipped it, so a nuclei/nikto/ZAP claim whose only basis was the scanner's
    # own output could persist. Mirror the advisory check here: scanner-sourced
    # evidence with NO independent corroboration (captured index, reproductions,
    # OOB/Collaborator interaction, or attacker-capability wording) is ineligible.
    if "scanner_proof" in override_set or human_verified:
        return None
    from praetor.tools.advisor_kb.scanner_proof import _SCANNER_SIGNALS
    from praetor.tools.advisor_kb.q3_impact import _ASSET_SIGNALS, _CAPABILITY_SIGNALS
    from praetor.tools.advisor_kb.q5_evidence import _OOB_MARKERS
    prose = (evidence_text or "").lower()
    if not any(s in prose for s in _SCANNER_SIGNALS):
        return None
    ev = evidence if isinstance(evidence, dict) else {}
    idx = ev.get("proxy_history_index")
    has_handle = isinstance(idx, int) and idx >= 0
    has_repros = bool(reproductions)
    has_oob = bool(ev.get("collaborator_interaction_id")) or any(m in prose for m in _OOB_MARKERS)
    cap_hay = " ".join(p for p in (prose, (impact or "").lower(),
                                   (description or "").lower()) if p)
    has_capability = (any(s in cap_hay for s in _CAPABILITY_SIGNALS)
                      or any(s in cap_hay for s in _ASSET_SIGNALS))
    if has_handle or has_repros or has_oob or has_capability:
        return None
    return (
        "SCANNER-PROOF GATE: evidence_text only repeats a scanner's own hit — "
        "nothing here was independently reproduced, so this is a lead, not a finding.\n"
        "  Next proof: replay the candidate request yourself "
        "(resend_with_modification) and pass evidence={'proxy_history_index': <N>}, "
        "add reproductions=[{proxy_history_index, ...}], resolve an OOB/Collaborator "
        "interaction, or pass human_verified=True after confirming in Burp.\n"
        "  Deliberate exception: overrides=['scanner_proof:<reason>']."
    )


def info_gate(severity: str, title: str, override_set: set) -> str | None:
    # ── INFO gate: a finding board starts at LOW ──
    # An INFO observation is an input to the next question, not an output to
    # file. Saving it makes it a "finding": it lands on the board, reloads
    # every session, gets counted in the report, and ends up submitted and
    # closed Informative. Leads belong in notes.md, where they cost nothing
    # and stay available for the escalation that turns them into a finding.
    if severity == "INFO" and "severity_info" not in override_set:
        return (
            "INFO GATE: findings start at LOW. INFO is a lead, not a result.\n"
            f"  '{title}' describes something observed, not something an "
            f"attacker gains.\n"
            "  Ask what it ENABLES, then file the thing it enabled:\n"
            "    - leaked path / DB error / stack trace -> read the file, reach "
            "the host, or land the injection it points at;\n"
            "    - disclosed version -> land a working exploit for that version;\n"
            "    - enumeration oracle -> pair it with a working account attack.\n"
            "  If the escalation fails, record it with save_target_notes(domain, ...) "
            "so the next session has the lead without carrying a finding.\n"
            "  If it genuinely belongs in the deliverable as context, chain it: "
            "chain_with=['fNNN'].\n"
            "  Deliberate exception: overrides=['severity_info:<reason>']."
        )
    return None


def impact_gate(severity: str, impact: str, override_set: set) -> str | None:
    # ── Impact gate: MEDIUM+ must say what the attacker GAINS ──
    # Q3 in assess_finding demands this before the finding is approved; the
    # answer was then discarded and the report rendered no Impact section at
    # all, leaving it to be reconstructed from memory at write-up time.
    # Capturing it here is what makes the report evidence-backed.
    if SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK["MEDIUM"] and not impact.strip():
        if "q3_impact" not in override_set:
            return (
                f"IMPACT GATE: severity={severity} requires impact='...'.\n"
                f"  State what an attacker DOES with this — whose data, which "
                f"action, what they gain that they could not get legitimately.\n"
                f"  The report renders this verbatim; leaving it empty means the "
                f"deliverable has no impact section and the claim gets closed "
                f"Informative.\n"
                f"  If the impact genuinely comes from a chain, pass "
                f"chain_with=['fNNN'] and restate it here in one line.\n"
                f"  Deliberate exception: overrides=['q3_impact:<reason>']."
            )
    return None


def repro_steps_notice(severity: str, reproduction_steps, override_set: set) -> str | None:
    """Non-blocking nudge, NOT a gate: a MEDIUM+ finding saved with no
    reproduction_steps renders a report with no step-by-step section, so a
    triager cannot replay it cold. Surface the omission on the save result so it
    is visible, not silent — the save still succeeds (unlike impact_gate).
    Silence with overrides=['q_repro_steps:<reason>']."""
    if "q_repro_steps" in override_set:
        return None
    if SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK["MEDIUM"] and not (reproduction_steps or []):
        return (
            f"NOTE: severity={severity} finding saved with no reproduction_steps. "
            "The report will omit the step-by-step PoC a triager replays cold. "
            "Add numbered steps via save_finding(reproduction_steps=[...]) or a "
            "record_retest, or silence with overrides=['q_repro_steps:<reason>']."
        )
    return None


def severity_cvss_gate(
    severity: str,
    cvss4_vector: str,
    cvss4_severity: str,
    vuln_type: str,
    title: str,
    override_set: set,
) -> str | None:
    # ── Severity vs CVSS 4.0 band ─────────────────────────────
    conflict = severity_cvss_conflict(
        severity, cvss4_severity, cap=severity_cap_for(vuln_type, title),
        cvss4_vector=cvss4_vector, vuln_type=vuln_type,
    )
    if conflict and "severity_cvss" not in override_set:
        return (
            f"SEVERITY/CVSS GATE: {conflict}.\n"
            f"  Vector: {cvss4_vector}\n"
            f"  A HIGH label on a LOW vector is the inflation triagers "
            f"downgrade on sight; a LOW label on a CRITICAL vector buries "
            f"the finding at the bottom of the report.\n"
            f"  Fix one of the two: set severity='{cvss4_severity}', or pass "
            f"cvss_vector='CVSS:4.0/...' reflecting the metrics you actually "
            f"observed (AV/AC/PR/UI and the VC/VI/VA impacts).\n"
            f"  Tiers, rated on business impact and not on how the bug was found:\n"
            f"{tier_guidance()}\n"
            f"  Deliberate exception: overrides=['severity_cvss:<reason>']."
        )
    return None


async def systemic_gate(
    resolved_domain: str,
    status: str,
    vuln_type: str,
    endpoint: str,
    parameter: str,
    title: str,
    override_set: set,
) -> str | None:
    # ── Systemic-duplicate gate ───────────────────────────────
    # The same root cause on a second endpoint is one systemic finding with
    # two affected locations, not two findings. Platforms pay the first
    # distinct report and discount or zero the rest, so splitting one
    # unparameterised-query bug across every page that reaches it converts
    # a full-value report into a pile of duplicates — and inflates the
    # board the operator has to read.
    # Now checks both on-disk AND Burp in-memory findings so parallel
    # subagents cannot race past the gate.
    if resolved_domain and status != "likely_false_positive" \
            and "systemic_dup" not in override_set:
        sibling = await _find_systemic_sibling(
            resolved_domain, vuln_type, endpoint, parameter, title
        )
        if sibling is not None:
            others = sibling.get("_endpoints", [])
            return (
                f"SYSTEMIC GATE: {sibling.get('id')} already reports "
                f"{vuln_type or 'this class'} on this target.\n"
                f"  Already covered: {', '.join(others[:5])}"
                f"{' ...' if len(others) > 5 else ''}\n"
                f"  New location:    {endpoint} ({parameter or 'no parameter'})\n"
                "  Same root cause on another endpoint is one systemic finding with\n"
                "  several affected locations — a second report is a duplicate and\n"
                "  earns nothing. Add this endpoint to the existing finding's\n"
                "  description and reproduction_steps instead.\n"
                "  File separately only if the root cause is genuinely different\n"
                "  (different code path, different sink, different fix): "
                "overrides=['systemic_dup:<why this is a distinct defect>']."
            )
    return None


def recon_gate(resolved_domain: str, force_recon_gate: bool, override_set: set) -> str | None:
    # ── Rule 20a: recon gate ──────────────────────────────────
    skip_recon_gate = force_recon_gate or "recon_gate" in override_set
    if resolved_domain and not skip_recon_gate:
        from praetor.tools.intel import recon_gate_check
        gate_err = recon_gate_check(resolved_domain)
        if gate_err is not None:
            return gate_err  # already prefixed "RECON GATE:" by the checker
    return None


def chain_with_gate(chain_with, resolved_domain: str) -> str | None:
    # ── R25: chain_with validator ─────────────────────────────
    if chain_with and resolved_domain:
        try:
            findings_path = _safe_findings_path(resolved_domain)
            if findings_path.exists():
                existing = _load_findings_file(findings_path).get("findings", [])
                by_id = {f.get("id", ""): f for f in existing if f.get("id")}
                bad_chain: list[str] = []
                for cid in chain_with:
                    anchor = by_id.get(cid)
                    if anchor is None:
                        bad_chain.append(f"{cid} (not found)")
                        continue
                    anchor_status = anchor.get("status", "")
                    if anchor_status in ("likely_false_positive", "stale"):
                        bad_chain.append(f"{cid} ({anchor_status})")
                if bad_chain:
                    return (
                        f"CHAIN GATE: chain_with references dead anchors: "
                        f"{', '.join(bad_chain)}. Re-verify each before chaining, "
                        f"or pass overrides=['q4_dedup:reviewed'] only after manual confirmation."
                    )
        except (OSError, ValueError) as e:
            # Fail-closed: a swallowed read/parse error lets a dead anchor pass
            # the Rule 10c dedup gate silently. Surface it so the operator fixes
            # the store (or passes overrides=['q4_dedup:...']) instead of
            # shipping a finding chained to a missing or corrupt anchor.
            return (
                f"CHAIN GATE: cannot validate chain_with anchors for "
                f"'{resolved_domain}' ({type(e).__name__}: {e}). Fix the findings "
                f"store, or pass overrides=['q4_dedup:reviewed'] after manual "
                f"confirmation each anchor exists and is not dead."
            )
    return None


# ── Evidence quality gate (programmatic, inspired by CyberStrike) ────────
# Catches the most common evidence-quality failures that reach save_finding:
# poc_request with no HTTP verb, impact that is too terse to convey meaning,
# high-severity findings with no concrete data reference.

_HTTP_VERB_RE = _re.compile(
    r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\b"
    r"|^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT) /",
    _re.MULTILINE,
)
_CURL_RE = _re.compile(r"\bcurl\b", _re.IGNORECASE)


def evidence_quality_gate(
    severity: str,
    poc_request: str,
    impact: str,
    evidence_text: str,
    override_set: set,
) -> str | None:
    """Programmatic evidence quality checks. Blocks MEDIUM+; silent for LOW."""
    if "evidence_quality" in override_set:
        return None

    sev_rank = SEVERITY_RANK.get(severity, 0)
    issues: list[str] = []

    if poc_request and not _HTTP_VERB_RE.search(poc_request) and not _CURL_RE.search(poc_request):
        issues.append(
            "poc_request contains no HTTP verb (GET/POST/...) and no curl command — "
            "a triager cannot replay it."
        )

    if sev_rank >= SEVERITY_RANK["MEDIUM"] and impact.strip():
        if len(impact.strip()) < 20:
            issues.append(
                f"impact is only {len(impact.strip())} chars — too short to convey "
                "what an attacker gains. State whose data, which action, what is obtained."
            )

    if sev_rank >= SEVERITY_RANK["HIGH"]:
        _DATA_SIGNALS = (
            "user data", "pii", "credential", "password", "token", "session",
            "admin", "privilege", "rce", "remote code", "shell", "command",
            "database", "dump", "exfil", "account", "takeover", "ato",
        )
        hay = " ".join(s.lower() for s in (evidence_text, impact, poc_request) if s)
        if hay and not any(sig in hay for sig in _DATA_SIGNALS):
            issues.append(
                "HIGH/CRITICAL with no concrete impact signal in evidence/impact/poc — "
                "expected: user data, credential, admin, RCE, session, privilege, ATO."
            )

    if not issues:
        return None
    if sev_rank < SEVERITY_RANK["MEDIUM"]:
        return None

    return (
        "EVIDENCE QUALITY GATE:\n"
        + "\n".join(f"  - {i}" for i in issues)
        + "\n  Fix the evidence fields, or overrides=['evidence_quality:<reason>']."
    )


# ── Control-probe gate (Escape/Cascade pattern) ──────────────────────────
# Cascade sends a BASELINE attacker request (e.g. a negative-quantity cart
# item) next to a CONTROL request (e.g. the same request with a positive
# quantity) and reports a logic flaw only when the attacker input causes a
# result the control does not. Without the control, an anomaly could be a
# general bug, a flaky endpoint, or plain reflection -- not proof the flaw
# tracks the attacker's specific input.
LOGIC_FLAW_CONTROL_PROBE_CLASSES = {
    "business_logic", "race_condition", "mass_assignment", "workflow_bypass",
    "float_decimal_rounding", "line_item_mutation", "cross_transport_idor",
    "idor",
}


def _control_probe_status(vuln_type: str, evidence, override_set: set) -> str | None:
    """Return 'ok' / 'missing' / 'no_differential', or None if the gate does
    not apply (wrong class, or operator overrode it)."""
    canon_vuln = canonical(vuln_type)
    if canon_vuln not in LOGIC_FLAW_CONTROL_PROBE_CLASSES:
        return None
    if "control_probe" in override_set:
        return None

    ev = evidence if isinstance(evidence, dict) else {}
    control = ev.get("control_probe")
    if not isinstance(control, dict) or not control:
        return "missing"

    reproductions = ev.get("reproductions") or []
    attacker = (
        reproductions[0]
        if reproductions and isinstance(reproductions[0], dict)
        else ev
    )
    attacker_status = attacker.get("status")
    attacker_hash = attacker.get("body_hash")

    if (
        attacker_hash is not None
        and control.get("status") == attacker_status
        and control.get("body_hash") == attacker_hash
    ):
        return "no_differential"
    return "ok"


def control_probe_gate(vuln_type: str, evidence, override_set: set) -> str | None:
    """Hard-reject the no-differential case only (Escape/Cascade control-probe
    principle).

    A logic-flaw class (business_logic, race_condition, mass_assignment,
    workflow_bypass, float_decimal_rounding, line_item_mutation,
    cross_transport_idor, idor) is reportable only when the attacker request
    produces a result the benign control request does not. `evidence[
    'control_probe']` carries the control result (`{proxy_history_index,
    status, body_hash, note}`); `evidence['reproductions'][0]` (or `evidence`
    itself) carries the attacker result it is compared against.

    A MISSING control probe is not rejected here -- it is a WARN
    (control_probe_notice), because the operator may still have independent
    proof. Same status AND same body_hash on both sides means the anomaly is
    generic, not specific to the attacker input, so that case hard-fails.
    """
    status = _control_probe_status(vuln_type, evidence, override_set)
    if status != "no_differential":
        return None

    ev = evidence if isinstance(evidence, dict) else {}
    control = ev.get("control_probe") or {}
    reproductions = ev.get("reproductions") or []
    attacker = (
        reproductions[0]
        if reproductions and isinstance(reproductions[0], dict)
        else ev
    )
    return (
        f"CONTROL-PROBE GATE (control_probe:no_differential): '{vuln_type}' shows "
        "no differential between the attacker request and the benign control request.\n"
        f"  Control:   status={control.get('status')} body_hash={control.get('body_hash')}\n"
        f"  Attacker:  status={attacker.get('status')} body_hash={attacker.get('body_hash')}\n"
        "  Same status and body means the anomaly is generic, not specific to the\n"
        "  attacker input -- this does not prove the claimed logic flaw.\n"
        "  Send a differential control probe (a benign variant of the same request)\n"
        "  and show the two responses differ, or overrides=['control_probe:<reason>']."
    )


def control_probe_notice(vuln_type: str, evidence, override_set: set) -> str | None:
    """Non-blocking WARN for a logic-flaw class saved with no control probe at
    all. The save still succeeds; the gap is surfaced so the operator adds the
    control before the report ships. Silences on overrides=['control_probe:...']."""
    status = _control_probe_status(vuln_type, evidence, override_set)
    if status == "missing":
        return (
            "NOTE (control_probe:missing): no benign control probe recorded for "
            f"'{vuln_type}'. Per the Escape/Cascade control-probe principle, a "
            "logic-flaw finding should show the attacker input produces a "
            "DIFFERENT result than a benign variant (e.g. negative-quantity vs "
            "positive-quantity cart item), not just an anomaly on its own. Add "
            "evidence={'control_probe': {proxy_history_index, status, body_hash, "
            "note}} and re-save, or silence with overrides=['control_probe:<reason>']."
        )
    if status == "ok":
        return "NOTE (control_probe:ok): control probe differs from the attacker result."
    return None


def evidence_quality_notice(
    severity: str,
    poc_request: str,
    impact: str,
    evidence_text: str,
    override_set: set,
) -> str | None:
    """Non-blocking notice for LOW findings with weak evidence quality."""
    if "evidence_quality" in override_set:
        return None
    sev_rank = SEVERITY_RANK.get(severity, 0)
    if sev_rank >= SEVERITY_RANK["MEDIUM"]:
        return None

    issues: list[str] = []
    if poc_request and not _HTTP_VERB_RE.search(poc_request) and not _CURL_RE.search(poc_request):
        issues.append("poc_request has no HTTP verb or curl command")
    if not issues:
        return None
    return "NOTE (evidence quality): " + "; ".join(issues) + "."
