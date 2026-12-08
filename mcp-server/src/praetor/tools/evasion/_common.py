"""Shared helpers for evasion tools: scope gate, lab gate, oplog writer.

Separated so the tool modules stay small and tests can patch one surface.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from praetor import client
from praetor.tools.notes._helpers import _intel_dir
from praetor.tools.redteam._oplog import record_action


LAB_HOSTS_FILE = "_lab_hosts.txt"


async def scope_ok(url_or_host: str) -> tuple[bool, str]:
    """Return (ok, reason). Rule 1 pre-flight for any send.

    Accepts a bare host (prepends http://) or a full URL. Treats a Burp-side
    error as a soft pass so lab targets without a Burp scope entry still work
    — the operator mode already tolerates out-of-scope sends (Rule 1a).
    """
    url = url_or_host if "://" in url_or_host else f"http://{url_or_host}"
    data = await client.check_scope(url)
    if "error" in data:
        return True, f"scope check skipped: {data['error']}"
    in_scope = bool(data.get("in_scope"))
    return in_scope, "in scope" if in_scope else f"OUT OF SCOPE: {url}"


def lab_ok(host: str, operator_confirms_lab: bool) -> tuple[bool, str]:
    """Lab guardrail: host MUST be listed in `.burp-intel/_lab_hosts.txt`
    AND operator_confirms_lab MUST be True.
    """
    if not operator_confirms_lab:
        return False, "operator_confirms_lab=False -- lab-only tool refuses to run"
    lab_file = _intel_dir() / LAB_HOSTS_FILE
    if not lab_file.exists():
        return False, (
            f"lab host list missing: {lab_file} -- create it and list permitted hosts "
            "one per line before running any av_lab tool"
        )
    allowed = {
        line.strip().lower()
        for line in lab_file.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    if host.lower() not in allowed:
        return False, f"{host} not in {lab_file} -- refuse"
    return True, f"{host} confirmed lab host"


def log_evasion(
    domain: str,
    tool: str,
    command: str,
    *,
    description: str = "",
    target: str = "",
    output: str = "",
    tags: list[str] | None = None,
    detected: bool | None = None,
) -> str:
    """Append an operator-log entry tagged as an evasion probe. Returns op id."""
    tag_list = list(tags or []) + ["evasion"]
    return record_action(
        domain=domain,
        tool=tool,
        command=command,
        description=description,
        target=target,
        output=output,
        tags=tag_list,
        detected=detected,
    )


def dry_run_result(tool: str, plan: dict[str, Any]) -> dict[str, Any]:
    """Uniform dry-run envelope. `plan` is the exact set of actions the tool
    would take if `dry_run=False`.
    """
    return {"tool": tool, "dry_run": True, "plan": plan}
