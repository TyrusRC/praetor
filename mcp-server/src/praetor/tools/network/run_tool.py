"""run_network_tool — sanctioned AD/post-ex tool runner (impacket, netexec,
enum4linux-ng, smbmap, kerbrute, certipy, bloodhound-python, responder,
evil-winrm, ...). Runs the tool, saves output, records an ATT&CK-tagged
operator-log entry. `run_sanctioned()` is the core the pipeline reuses.

HARD: sanctioned tools only; destructive args refused (Rules 5/7/8); online
brute refused (Rule 6); scope is mode-aware.
"""

from __future__ import annotations

import shlex

from datetime import datetime, timezone

from mcp.server.fastmcp import FastMCP

from praetor.tools.exploit._safety import validate_payload
from praetor.tools.recon._common import _check_tool, _run_cmd

from ._guards import sanitize_target, scope_gate
from ._store import write_tool_output

# Sanctioned binaries. Prefix match covers the impacket family.
_SANCTIONED = {
    "nmap", "masscan", "rustscan",
    "netexec", "nxc", "crackmapexec",
    "enum4linux", "enum4linux-ng", "smbmap", "rpcclient", "smbclient",
    "ldapsearch", "ldapdomaindump", "adidnsdump", "nbtscan", "onesixtyone",
    "kerbrute", "certipy", "certipy-ad", "bloodhound-python", "bloodhound",
    "responder", "evil-winrm", "sshuttle", "chisel", "ligolo-ng", "ligolo-proxy",
    "getuserspns.py", "getnpusers.py", "secretsdump.py", "psexec.py",
    "wmiexec.py", "smbexec.py", "dcomexec.py", "ntlmrelayx.py",
    "getadusers.py", "lookupsid.py", "finddelegation.py", "gettgt.py",
    "dpapi.py", "changepasswd.py",
    # MSSQL lateral + Kerberos delegation / coercion / ticket handling
    "mssqlclient.py", "getst.py", "ticketconverter.py", "ticketer.py",
    "describeticket.py", "raisechild.py", "krbrelayx.py", "printerbug.py",
    "petitpotam.py", "dfscoerce.py", "coercer", "mitm6",
    "impacket-secretsdump", "impacket-psexec", "impacket-wmiexec",
    "impacket-getuserspns", "impacket-getnpusers", "impacket-ntlmrelayx",
    "impacket-smbexec", "impacket-smbclient", "impacket-lookupsid",
    "impacket-dpapi", "impacket-changepasswd",
    # ForceChangePassword abuse (net rpc password) + context pivot with a
    # known credential. `net` destructive subcommands (net user /add, net
    # localgroup administrators /add) are still refused by validate_payload.
    "net", "runascs", "runascs.exe", "pywhisker",
    # DACL abuse (bloodyAD: add/remove groupMember, set password, set rbcd,
    # get writable) + Rust BloodHound collector.
    "bloodyad", "rusthound-ce", "rusthound",
    # Targeted Kerberoasting (WriteSPN) + gMSA managed-password dump.
    "targetedkerberoast", "targetedkerberoast.py", "gmsadumper", "gmsadumper.py",
    # Service enumeration (unauthenticated foothold): NFS exports, SNMP MIB
    # walk, SMTP user enum (VRFY/EXPN). Read-only recon; validate_payload
    # still refuses shell-injection / destructive args on the full command.
    "showmount", "snmpwalk", "snmp-check", "smtp-user-enum", "dnscat2",
    # Azure AD / Entra recon (ROADtools). roadrecon dumps directory data via
    # Graph; roadtx is the token/auth sibling. Recon — validate_payload still
    # refuses destructive args on the full command.
    "roadrecon", "roadtx",
    # SCCM/MECM enumeration + attack (sccmhunter). Site/MP enum, credential +
    # PXE abuse. Destructive sub-actions (add device, DPAPI abuse) stay subject
    # to validate_payload + the confirm-before-dangerous contract.
    "sccmhunter", "sccmhunter.py",
}
# Online credential brute — HARD Rule 6. Blocked regardless of mode.
_ONLINE_BRUTE = {"hydra", "medusa", "ncrack", "patator"}


def _tool_ok(binary: str) -> bool:
    b = binary.lower().rsplit("/", 1)[-1]
    if b in _SANCTIONED:
        return True
    return b.startswith("impacket-")


async def run_sanctioned(
    tool: str,
    args: str = "",
    domain: str = "",
    target: str = "",
    description: str = "",
    timeout: int = 300,
) -> dict:
    """Structured core. Returns {ok, error, oplog_id, rc, output, output_path,
    tool, target}. `error` set (ok=False) on any guard rejection / not-installed.
    """
    binary = tool.strip()
    if not binary:
        return {"ok": False, "error": "no tool given"}
    b = binary.lower().rsplit("/", 1)[-1]
    if b in _ONLINE_BRUTE:
        return {"ok": False, "error": (
            f"{binary} is online credential brute-force (HARD Rule 6). "
            "Single-password spray via netexec is allowed; dictionary brute is not.")}
    if not _tool_ok(binary):
        return {"ok": False, "error": (
            f"{binary!r} is not a sanctioned network tool. See redteam_tool_guide().")}

    # Validate the FULL command (binary + args), not args alone: destructive
    # patterns anchored on the binary name (e.g. `net user .../add`,
    # `net localgroup administrators /add`) only match when the binary is
    # present — args-only validation would silently pass them.
    ok, why = validate_payload(f"{b} {args}", vuln_type="network")
    if not ok:
        return {"ok": False, "error": f"destructive args refused (Rules 5/7/8): {why}"}

    if target:
        _t, terr = sanitize_target(target)
        if terr:
            return {"ok": False, "error": terr}
        scope_err = scope_gate(target, tool=b)
        if scope_err:
            return {"ok": False, "error": scope_err}

    if not _check_tool(binary):
        return {"ok": False, "error": f"{binary} not installed — redteam_tool_guide(tool='{b}')"}

    resolved_domain = domain or target or binary
    cmd = [binary] + (shlex.split(args) if args else [])
    stdout, stderr, rc = await _run_cmd(cmd, timeout=timeout, bypass_proxy=True)
    combined = stdout + (("\n[stderr]\n" + stderr) if stderr.strip() else "")

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    out_path = ""
    write_err = ""
    try:
        safe = b.replace("/", "_").replace(".", "_")
        out_path = str(write_tool_output(resolved_domain, f"{safe}-{ts}.txt", combined))
    except (OSError, ValueError) as _e:
        # Don't swallow silently — a lost dump is otherwise invisible. Record the
        # failure in the oplog output so the gap is at least traceable.
        write_err = f"tool-output file not saved: {_e}"
        combined += f"\n[{write_err}]"

    from praetor.tools.redteam._oplog import record_action
    op_id = record_action(resolved_domain, binary, " ".join(cmd), description=description,
                          target=target, output=combined, output_path=out_path, returncode=rc)

    # A tool that exited non-zero with NO stdout did not enumerate — it was
    # refused / auth-failed / unreachable. Reporting ok=True there renders a failed
    # run as "enumerated, no leads" and silently drops kill-chain legs.
    tool_failed = rc != 0 and not stdout.strip()
    return {"ok": not tool_failed,
            "error": (f"{binary} exited rc={rc} with no output" if tool_failed else ""),
            "oplog_id": op_id, "rc": rc, "output": combined, "output_path": out_path,
            "tool": binary, "target": target, "output_write_error": write_err}


async def introspect_module(protocol: str, module: str, timeout: int = 30) -> dict:
    """Query nxc module options: `nxc <protocol> -M <module> --options`.

    Returns {ok, module, protocol, output} or {ok: False, error}.
    """
    if not _check_tool("nxc"):
        return {"ok": False, "error": "nxc not installed"}
    proto = protocol.lower().strip()
    mod = module.strip()
    if not proto or not mod:
        return {"ok": False, "error": "protocol and module are required"}
    cmd = ["nxc", proto, "-M", mod, "--options"]
    stdout, stderr, rc = await _run_cmd(cmd, timeout=timeout, bypass_proxy=True)
    return {"ok": rc == 0, "module": mod, "protocol": proto,
            "output": stdout + (("\n" + stderr) if stderr.strip() else "")}


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def run_network_tool(
        tool: str,
        args: str = "",
        domain: str = "",
        target: str = "",
        description: str = "",
        timeout: int = 300,
    ) -> str:
        """Run a sanctioned network/AD/post-ex tool and record it as evidence.

        Args:
            tool: sanctioned binary — impacket-secretsdump / netexec / nxc /
                enum4linux-ng / smbmap / kerbrute / certipy / bloodhound-python /
                responder / evil-winrm / rpcclient / ldapsearch. redteam_tool_guide()
                lists them + install commands.
            args: arguments as one string (split on spaces; each becomes an argv
                token — no shell). Destructive args refused (Rules 5,7,8).
            domain: engagement key for evidence + operator-log persistence.
            target: host/IP for the scope gate + operator-log dest (recommended).
            description: operator intent for the log ("dump domain hashes").
            timeout: seconds (default 300).

        Records an operator-log entry with ATT&CK auto-mapped from `tool` and
        saves stdout to material/tool-output/. Capture secrets with record_loot().
        For the full chained sweep use run_network_recon.
        """
        res = await run_sanctioned(tool, args, domain, target, description, timeout)
        if not res["ok"]:
            return f"REFUSED / error: {res['error']}"
        tail = "\n".join(res["output"].strip().splitlines()[-25:])
        return (f"{res['tool']} (rc={res['rc']}) -> operator-log {res['oplog_id']}"
                + (f"  output: {res['output_path']}" if res["output_path"] else "")
                + f"\n--- output tail ---\n{tail}")

    @mcp.tool()
    async def nxc_module_options(
        protocol: str,
        module: str,
        timeout: int = 30,
    ) -> str:
        """Show options for a netexec module: nxc <protocol> -M <module> --options.

        Use before running a module to discover its required/optional parameters.
        Common protocols: smb, ldap, mssql, ssh, rdp, ftp, vnc, winrm, wmi.

        Args:
            protocol: nxc protocol (smb, ldap, mssql, ...).
            module: module name (spider_plus, timeroast, mssql_priv, ...).
            timeout: seconds (default 30).
        """
        res = await introspect_module(protocol, module, timeout)
        if not res["ok"]:
            return f"Error: {res.get('error', 'unknown')}"
        return f"nxc {res['protocol']} -M {res['module']} --options\n{res['output']}"
