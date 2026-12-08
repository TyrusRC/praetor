"""7-gate assess_finding pipeline — one import point.

Each gate is a pure-ish `async def check(ctx: AssessContext) -> CheckResult`
living in `advisor_kb/q{1..7}_*.py` and `advisor_kb/scanner_proof.py`.
Orchestration is in `advisor/assess.py`. This module is the single
place to import all of them by their stable short-code, so callers
do not depend on the physical layout.

Rule 10b — `assess_finding` must pass all seven before save_finding.
The order below is the real evaluation order (see QUESTION_CHAIN):
    q1_scope       — in scope per program policy
    q2_repro       — reproducible from a cold state
    q6_never_submit— not on the NEVER-SUBMIT list (unless chained)
    q5_evidence    — evidence bar met for the class
    scanner_proof  — scanner-only hits downgraded without replay
    q3_impact      — real impact / named asset / chain anchor
    q4_dedup       — not a systemic duplicate
    q7_triager     — would a triager pay this
    recon_gate     — session-start Rule 20a (recon loaded)

`recon_gate` is enforced at load_target_intel time, not inside
assess_finding; it is re-exported here so operators can introspect
every gate from one surface.
"""

from __future__ import annotations

from typing import Callable

from praetor.tools.advisor_kb import (
    q1_scope,
    q2_repro,
    q3_impact,
    q4_dedup,
    q5_evidence,
    q6_never_submit,
    q7_triager,
    scanner_proof,
)
from praetor.tools.advisor.assess import QUESTION_CHAIN


# Named short-codes → gate module. Stable public surface.
GATES: dict[str, object] = {
    "q1_scope": q1_scope,
    "q2_repro": q2_repro,
    "q6_never_submit": q6_never_submit,
    "q5_evidence": q5_evidence,
    "scanner_proof": scanner_proof,
    "q3_impact": q3_impact,
    "q4_dedup": q4_dedup,
    "q7_triager": q7_triager,
}


def gate_fn(short_code: str) -> Callable:
    """Return the `check` function for a gate's short-code."""
    mod = GATES.get(short_code)
    if mod is None:
        raise KeyError(f"unknown gate short-code: {short_code!r}")
    return getattr(mod, "check")


def recon_gate() -> str:
    """Return the module path for the Rule 20a session-start recon check.

    Not a save_finding gate — it lives on load_target_intel — but part
    of the full short-code surface operators ask about.
    """
    return "praetor.tools.intel.freshness"


def all_short_codes() -> tuple[str, ...]:
    """Every gate short-code in evaluation order."""
    return tuple(name for name, _ in QUESTION_CHAIN)


__all__ = [
    "GATES",
    "QUESTION_CHAIN",
    "gate_fn",
    "recon_gate",
    "all_short_codes",
]
