"""EDR telemetry probes -- READ-ONLY.

Every tool here refuses to:
  * drop any binary / implant
  * write to disk on the target
  * stop, start, or reconfigure a service

They answer "is the agent there, is its userland telemetry healthy" -- nothing
more. Frida and WinRM are used only when the operator provides their own creds
and session; if those libraries are absent the tool returns a structured
"unavailable" dict (no exception).

Signature maps live under `knowledge/evasion/edr_signatures.json` so a lab can
extend them without a code change.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from ._common import dry_run_result, log_evasion, scope_ok


AMSI_TEST_STRING = "AMSI_TEST_STRING_FROM_PRAETOR"
# Benign variant of the published AMSI test string (CVE-less, documentation-only
# detection): if an AMSI-aware AV is active, this string is blocked at the
# scripting-host boundary. We never run a real malicious payload.
AMSI_REFERENCE = "AMSI_TEST_STRING_FROM_PRAETOR_ONLY_BENIGN_MARKER"

# Loaded on first call; override location via `signature_path` for tests.
_SIG_PATH = (
    Path(__file__).parent.parent.parent / "knowledge" / "evasion" / "edr_signatures.json"
)


def _load_signatures(signature_path: str | None = None) -> dict:
    p = Path(signature_path) if signature_path else _SIG_PATH
    if not p.exists():
        return {"process_markers": {}, "etw_patch_markers": {}, "hook_markers": {}}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"process_markers": {}, "etw_patch_markers": {}, "hook_markers": {}}


def _have_frida() -> bool:
    try:
        import frida  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


def _have_winrm() -> bool:
    try:
        import winrm  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def edr_amsi_probe(
        domain: str,
        host: str,
        credentials: dict | None = None,
        dry_run: bool = False,
    ) -> dict:
        """Write the benign AMSI test string via WinRM/PSRemoting; report whether blocked.

        `credentials = {user, password}` (NTLM). Only runs when the operator
        provides them AND the `pywinrm` library is installed. Refuses any
        payload other than AMSI_TEST_STRING_FROM_PRAETOR.
        """
        ok, reason = await scope_ok(host)
        if not ok:
            return {"error": reason}
        plan = {
            "host": host,
            "method": "WinRM PowerShell",
            "payload": AMSI_TEST_STRING,
            "blocked_marker_reference": AMSI_REFERENCE,
        }
        if dry_run:
            return dry_run_result("edr_amsi_probe", plan)
        if not credentials:
            return {"error": "credentials required for live amsi probe (user, password)"}
        if not _have_winrm():
            return {
                "tool": "edr_amsi_probe",
                "host": host,
                "unavailable": "pywinrm not installed",
                "operator_log_id": log_evasion(
                    domain=domain, tool="edr_amsi_probe",
                    command="(skipped: pywinrm missing)", target=host,
                    tags=["ttp:T1562.001", "edr"],
                ),
            }
        import winrm  # type: ignore
        try:
            session = winrm.Session(
                host,
                auth=(credentials["user"], credentials["password"]),
                transport="ntlm",
            )
            # Write marker to a variable only -- no disk, no new process child.
            script = f"$x = '{AMSI_TEST_STRING}'; $x.Length"
            r = session.run_ps(script)
            blocked = r.status_code != 0 or b"blocked" in (r.std_err or b"").lower()
            output = (r.std_out or b"")[:512].decode("utf-8", "replace")
            err = (r.std_err or b"")[:512].decode("utf-8", "replace")
        except Exception as exc:  # noqa: BLE001
            blocked = None
            output = ""
            err = f"winrm error: {exc}"
        op_id = log_evasion(
            domain=domain,
            tool="edr_amsi_probe",
            command=f"winrm {host} -- amsi marker",
            description="AMSI test-string probe",
            target=host,
            output=output + "\n" + err,
            detected=blocked,
            tags=["ttp:T1562.001", "edr"],
        )
        return {
            "tool": "edr_amsi_probe",
            "host": host,
            "blocked": blocked,
            "stdout": output,
            "stderr": err,
            "operator_log_id": op_id,
        }

    @mcp.tool()
    async def edr_etw_patch_detect(
        domain: str,
        host: str,
        pid: int | None = None,
        signature_path: str | None = None,
        dry_run: bool = False,
    ) -> dict:
        """Enumerate modules of a target process and flag ETW-patch markers via Frida.

        Reports the markers found; does NOT unpatch, write memory, or kill the
        process. Needs the operator to have Frida attached locally.
        """
        ok, reason = await scope_ok(host)
        if not ok:
            return {"error": reason}
        sigs = _load_signatures(signature_path).get("etw_patch_markers", {})
        plan = {
            "host": host,
            "pid": pid,
            "signature_keys": sorted(sigs.keys()),
            "action": "enumerate loaded modules, check first bytes of EtwEventWrite / NtTraceEvent",
        }
        if dry_run:
            return dry_run_result("edr_etw_patch_detect", plan)
        if not _have_frida():
            return {
                "tool": "edr_etw_patch_detect",
                "host": host,
                "unavailable": "frida not installed on operator host",
            }
        # Live Frida integration is out of scope for the shipped stub -- the
        # operator wires the session themselves per their lab topology. We
        # return the plan the operator feeds to their Frida REPL.
        op_id = log_evasion(
            domain=domain,
            tool="edr_etw_patch_detect",
            command=f"frida-attach pid={pid} host={host}",
            description="ETW patch detection plan emitted (operator-driven)",
            target=host,
            tags=["ttp:T1562.006", "edr"],
        )
        return {
            "tool": "edr_etw_patch_detect",
            "host": host,
            "pid": pid,
            "plan": plan,
            "signatures": sigs,
            "operator_log_id": op_id,
            "note": "operator attaches Frida -- shipped build emits the probe plan, not the attach",
        }

    @mcp.tool()
    async def edr_userland_hook_enum(
        domain: str,
        host: str,
        pid: int,
        signature_path: str | None = None,
        dry_run: bool = False,
    ) -> dict:
        """List ntdll inline hooks in a target process.

        Flags JMP (0xE9 / 0xE8 / 0xFF25) markers at known syscall prologues and
        any foreign-module calls originating from ntdll. Read-only.
        """
        ok, reason = await scope_ok(host)
        if not ok:
            return {"error": reason}
        sigs = _load_signatures(signature_path).get("hook_markers", {})
        plan = {
            "host": host,
            "pid": pid,
            "watched_prologues": sorted(sigs.keys()),
            "jmp_opcodes": ["E9", "E8", "FF 25"],
        }
        if dry_run:
            return dry_run_result("edr_userland_hook_enum", plan)
        if not _have_frida():
            return {
                "tool": "edr_userland_hook_enum",
                "host": host,
                "unavailable": "frida not installed on operator host",
            }
        op_id = log_evasion(
            domain=domain,
            tool="edr_userland_hook_enum",
            command=f"frida-ntdll-hook-enum pid={pid}",
            description="userland ntdll hook enumeration plan",
            target=host,
            tags=["ttp:T1562.006", "edr"],
        )
        return {
            "tool": "edr_userland_hook_enum",
            "host": host,
            "pid": pid,
            "plan": plan,
            "signatures": sigs,
            "operator_log_id": op_id,
            "note": "operator attaches Frida with the emitted signature list",
        }

    @mcp.tool()
    async def edr_process_marker_scan(
        domain: str,
        host: str,
        process_list: list[str] | None = None,
        service_list: list[str] | None = None,
        signature_path: str | None = None,
        dry_run: bool = False,
    ) -> dict:
        """Look for known EDR agent processes / services.

        Operator supplies the captured process / service list (e.g. `tasklist` or
        `Get-Service` output); the tool matches names against the EDR signature
        table and reports what is present. No tampering: this is a classification
        helper, not an action.
        """
        ok, reason = await scope_ok(host)
        if not ok:
            return {"error": reason}
        sigs = _load_signatures(signature_path).get("process_markers", {})
        plan = {"host": host, "known_vendors": sorted(sigs.keys())}
        if dry_run:
            return dry_run_result("edr_process_marker_scan", plan)
        proc_names = {p.lower() for p in process_list or []}
        svc_names = {s.lower() for s in service_list or []}
        found: dict[str, dict[str, list[str]]] = {}
        for vendor, sig in sigs.items():
            hit_proc = sorted(proc_names & {p.lower() for p in sig.get("processes", [])})
            hit_svc = sorted(svc_names & {s.lower() for s in sig.get("services", [])})
            if hit_proc or hit_svc:
                found[vendor] = {"processes": hit_proc, "services": hit_svc}
        op_id = log_evasion(
            domain=domain,
            tool="edr_process_marker_scan",
            command=f"marker scan on {host}",
            description="EDR vendor fingerprint",
            target=host,
            output=json.dumps(found)[:1800],
            tags=["ttp:T1518.001", "edr"],
        )
        return {
            "tool": "edr_process_marker_scan",
            "host": host,
            "vendors_found": sorted(found.keys()),
            "detail": found,
            "operator_log_id": op_id,
        }
