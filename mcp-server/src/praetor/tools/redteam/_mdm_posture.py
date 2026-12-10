"""MDM posture detection — Intune / JAMF / Workspace ONE / SCCM / Kandji.

Pattern-based detection from host dumps (registry text, process list). Pure
functions — no execution, no network. The `*_hints` call returns public,
documented awareness notes (dev-mode, CA gaps, BYOD scope). Nothing here
weaponises an MDM bypass — it points the operator at the control surface.
"""

from __future__ import annotations

import re
from typing import Iterable

# Registry / path markers per MDM family. Keys are canonical family names.
REGISTRY_MARKERS: dict[str, tuple[str, ...]] = {
    "intune": (
        r"HKLM\SOFTWARE\Microsoft\Enrollments",
        r"HKLM\SOFTWARE\Microsoft\Provisioning\OMADM",
        r"IntuneManagementExtension",
        r"PolicyManager\current\device",
    ),
    "sccm": (
        r"HKLM\SOFTWARE\Microsoft\CCM",
        r"CCMSetup",
        r"SMS_CLIENT",
    ),
    "jamf": (
        "/Library/Application Support/JAMF",
        "/usr/local/bin/jamf",
        "com.jamfsoftware.jamf.daemon",
    ),
    "workspace_one": (
        "AirWatch",
        "AW.Com.Vmware",
        "com.vmware.hub",
        "ws1agent",
        "HubCLI",
    ),
    "kandji": (
        "/Library/Kandji",
        "io.kandji.KandjiAgent",
    ),
    "mosyle": (
        "com.mosyle.business",
        "/Library/Mosyle",
    ),
}

# Process markers per MDM family. Match on substring, case-insensitive.
PROCESS_MARKERS: dict[str, tuple[str, ...]] = {
    "intune": ("IntuneManagementExtension.exe", "Microsoft.Management.Services.IntuneWindowsAgent"),
    "sccm": ("CcmExec.exe", "CcmSetup.exe", "SMSAgentHost"),
    "jamf": ("jamf", "jamfAgent", "jamfdaemon"),
    "workspace_one": ("ws1agent", "awcm", "hubcomponent", "AWCM"),
    "kandji": ("KandjiAgent", "kandji-daemon"),
    "mosyle": ("MosyleBusiness",),
    "defender_for_endpoint": ("MsSense.exe", "SenseIR.exe", "SenseCM.exe"),
}

# Public awareness notes per family. No exploit, no CVE weaponisation — just
# the control gap an operator asks about during scoping.
BYPASS_HINTS: dict[str, tuple[str, ...]] = {
    "intune": (
        "Conditional Access evaluates at sign-in — a device already compliant stays trusted on token refresh",
        "BYOD scope often excludes personal profile; MAM-only lanes do not run Defender tamper",
        "Dev-mode / Developer Unlock on Windows loosens LOB side-load restrictions",
    ),
    "sccm": (
        "Co-management hand-off window (SCCM to Intune) can leave a policy class unenforced",
        "Client cache (`CCMCache`) stores signed packages the operator can inspect for lateral intel",
    ),
    "jamf": (
        "Self Service policies run as root but validate args client-side — check the script arg surface",
        "User-approved MDM is required for kext / system-extension control on macOS 11+",
    ),
    "workspace_one": (
        "Hub profile removal flow is user-visible — treat as HIGH noise",
        "Per-app VPN config can leak which internal hosts are tunnelled",
    ),
    "kandji": (
        "Liftoff enrolment runs once — later re-image skips some compliance rules until next check-in",
    ),
    "mosyle": (
        "Business vs Manager tenants have different command sets — confirm tier before planning",
    ),
    "defender_for_endpoint": (
        "Tamper Protection blocks local disable — awareness only, do not attempt to disable",
    ),
}


def _hits(text: str, markers: Iterable[str]) -> list[str]:
    low = text.lower()
    found: list[str] = []
    for m in markers:
        if m.lower() in low:
            found.append(m)
    return found


def detect_mdm_from_registry(reg_dump: str) -> dict:
    """Return `{family: [markers, ...], ...}` for each MDM family seen."""

    if not reg_dump:
        return {}
    out: dict[str, list[str]] = {}
    for family, markers in REGISTRY_MARKERS.items():
        hits = _hits(reg_dump, markers)
        if hits:
            out[family] = hits
    return out


def detect_mdm_from_processes(proc_list: list[str] | tuple[str, ...]) -> dict:
    """Return `{family: [matched processes, ...], ...}`."""

    if not proc_list:
        return {}
    joined = "\n".join(str(p) for p in proc_list)
    out: dict[str, list[str]] = {}
    for family, markers in PROCESS_MARKERS.items():
        hits = _hits(joined, markers)
        if hits:
            out[family] = hits
    return out


def mdm_bypass_hints(mdm_name: str) -> list[str]:
    """Return public awareness notes for a family. Empty list on unknown."""

    key = (mdm_name or "").strip().lower().replace("-", "_").replace(" ", "_")
    return list(BYPASS_HINTS.get(key, ()))


def summarise(reg_dump: str = "", proc_list: list[str] | None = None) -> dict:
    """Merge registry + process signals into one posture summary."""

    reg_hits = detect_mdm_from_registry(reg_dump or "")
    proc_hits = detect_mdm_from_processes(proc_list or [])
    families = sorted(set(reg_hits) | set(proc_hits))
    posture: dict[str, dict] = {}
    for fam in families:
        confidence = 0
        if fam in reg_hits:
            confidence += 50
        if fam in proc_hits:
            confidence += 50
        posture[fam] = {
            "confidence": min(100, confidence),
            "registry_markers": reg_hits.get(fam, []),
            "process_markers": proc_hits.get(fam, []),
            "hints": mdm_bypass_hints(fam),
        }
    return {"families": families, "posture": posture}


__all__ = [
    "REGISTRY_MARKERS",
    "PROCESS_MARKERS",
    "BYPASS_HINTS",
    "detect_mdm_from_registry",
    "detect_mdm_from_processes",
    "mdm_bypass_hints",
    "summarise",
]
