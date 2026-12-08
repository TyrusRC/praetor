"""Q1: scope verification.

Operator-friendly behaviour. The scope gate protects against accidental
out-of-scope traffic, not against operators who already own authorization.

Rules:
- override `q1_scope` → record the override, no scope call.
- `operator` mode (default, trusted-authorization):
    - write the per-domain `_scope_ack.json` note on first touch.
    - call `/api/scope/check` when a domain is known.
    - explicit out-of-scope → WARN (passed=True, finding still saveable),
      recorded on the finding evidence.
    - no domain / transient error → SKIP (passed=True).
- `strict` mode (public-bounty opt-in):
    - explicit out-of-scope → FAIL, verdict=DO NOT REPORT.
    - transient error → SKIP (passed=True).
    - no domain → SKIP.

HARD Safety Rules 5–9 (destructive payload refusal, ATO brute-force,
real-user exfil) are enforced at the tool layer and are not relaxed here.
"""

from praetor import client
from praetor.tools import _scope_ack
from ..advisor._context import AssessContext
from . import CheckResult


async def check(ctx: AssessContext) -> CheckResult:
    if "q1_scope" in ctx.override_set:
        ctx.issues.append("Q1 OVERRIDE: scope check bypassed by operator")
        return {"passed": True, "reason": "override", "evidence": {}}

    try:
        from praetor.tools import _scope_mode
        mode = _scope_mode.get_mode()
    except Exception:
        mode = "operator"

    # Write the per-domain ack note on first touch. It is audit metadata,
    # not a gate — the call proceeds whether or not the write succeeds.
    if ctx.effective_domain:
        try:
            _scope_ack.ensure_ack(ctx.effective_domain)
        except Exception:
            pass

    if not ctx.effective_domain:
        ctx.issues.append(
            "Q1 SKIP: pass `domain=...` (or full URL endpoint) to enable scope verification"
        )
        return {"passed": True, "reason": "no-domain", "evidence": {"mode": mode}}

    try:
        scope_resp = await client.post(
            "/api/scope/check",
            json={
                "url": ctx.endpoint
                if "://" in ctx.endpoint
                else f"https://{ctx.effective_domain}{ctx.endpoint}"
            },
        )
    except Exception as e:
        ctx.issues.append(f"Q1 SKIP: scope check raised ({type(e).__name__})")
        return {"passed": True, "reason": "exception", "evidence": {"exc": type(e).__name__}}

    if "error" in scope_resp:
        ctx.issues.append(
            f"Q1 SKIP: scope check unavailable ({scope_resp['error'][:60]})"
        )
        return {"passed": True, "reason": "transient", "evidence": scope_resp}

    in_scope = scope_resp.get("in_scope", False)

    if in_scope:
        if mode == "operator":
            ctx.issues.append("Q1 PASS: in-scope (operator mode)")
        else:
            ctx.issues.append("Q1 PASS: in-scope")
        return {"passed": True, "reason": "in-scope", "evidence": scope_resp}

    # Out of scope. Behaviour forks on mode.
    if mode == "strict":
        ctx.issues.append(
            f"Q1 FAIL: endpoint {ctx.endpoint} is OUT OF SCOPE — do not report"
        )
        ctx.verdict = "DO NOT REPORT"
        return {"passed": False, "reason": "out-of-scope", "evidence": scope_resp}

    # operator mode — downgrade to WARN, record on evidence, keep saveable.
    ctx.issues.append(
        f"Q1 WARN: endpoint {ctx.endpoint} is outside configured scope — "
        "operator mode proceeds (authorization owned by operator)"
    )
    return {
        "passed": True,
        "reason": "out-of-scope-operator-warn",
        "evidence": {**scope_resp, "mode": "operator", "warn": True},
    }
