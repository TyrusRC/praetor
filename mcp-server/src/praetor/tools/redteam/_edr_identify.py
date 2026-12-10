"""EDR / AV family identification from host inventory.

Pattern match a process list, a driver list, and a registry dump against the
public install footprint of major EDR families. Returns one entry per family
observed with the confidence, the raw markers, and a short evasion-awareness
note. Pure analysis — no execution.

Scope: identification, not weaponisation. The `evasion_notes` are PUBLIC
observations (install path, service name, signed-driver quirks). No CVE
weaponisation; where a public BYOVD / signed-bypass is documented it is
referenced by its ATT&CK technique id only.
"""

from __future__ import annotations

from typing import Iterable

# Family footprint: processes, drivers (.sys), registry service paths.
EDR_FAMILIES: dict[str, dict] = {
    "crowdstrike_falcon": {
        "display": "CrowdStrike Falcon",
        "processes": ("CSFalconService.exe", "CSFalconContainer.exe", "falcon-sensor"),
        "drivers": ("csagent.sys", "CSBoot.sys", "CSDeviceControl.sys", "im.sys"),
        "reg_keys": (
            r"HKLM\SYSTEM\CurrentControlSet\Services\CSAgent",
            r"HKLM\SYSTEM\CurrentControlSet\Services\CSFalconService",
        ),
        "evasion_notes": [
            "Kernel driver + userland agent — tampering is high noise",
            "Public technique awareness: T1562.001 Disable or Modify Tools (BYOVD class)",
            "RTR (Real Time Response) uses cloud push — isolation stops RTR but flags",
        ],
    },
    "sentinelone": {
        "display": "SentinelOne Singularity",
        "processes": ("SentinelAgent.exe", "SentinelServiceHost.exe", "SentinelMonitor", "sentineld"),
        "drivers": ("SentinelMonitor.sys", "SentinelDeviceControl.sys"),
        "reg_keys": (
            r"HKLM\SYSTEM\CurrentControlSet\Services\SentinelAgent",
            r"HKLM\SOFTWARE\Sentinel Labs",
        ),
        "evasion_notes": [
            "Static AI engine on write — pack / encrypt payload before drop",
            "Anti-tamper requires passphrase to disable — no local disable path",
        ],
    },
    "defender_for_endpoint": {
        "display": "Microsoft Defender for Endpoint",
        "processes": ("MsSense.exe", "MsMpEng.exe", "SenseIR.exe", "SenseCM.exe", "WdNisSvc.exe"),
        "drivers": ("WdFilter.sys", "WdBoot.sys", "WdNisDrv.sys"),
        "reg_keys": (
            r"HKLM\SYSTEM\CurrentControlSet\Services\Sense",
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Features",
        ),
        "evasion_notes": [
            "AMSI integration — fragment strings and avoid literal API names",
            "Tamper Protection blocks Set-MpPreference disable path",
            "ASR rule set is tenant-dependent — enumerate before assuming",
        ],
    },
    "carbon_black": {
        "display": "VMware Carbon Black",
        "processes": ("cb.exe", "RepMgr.exe", "RepUtils.exe", "RepUx.exe"),
        "drivers": ("ParityDriver.sys", "cbk7.sys", "cbstream.sys"),
        "reg_keys": (
            r"HKLM\SYSTEM\CurrentControlSet\Services\CarbonBlack",
            r"HKLM\SOFTWARE\CarbonBlack",
        ),
        "evasion_notes": [
            "Cloud-managed sensor — offline host still buffers telemetry",
        ],
    },
    "cortex_xdr": {
        "display": "Palo Alto Cortex XDR",
        "processes": ("cyserver.exe", "cytray.exe", "CyveraService.exe"),
        "drivers": ("cyverak.sys", "cyvrmtgn.sys", "cyvrlpc.sys"),
        "reg_keys": (
            r"HKLM\SYSTEM\CurrentControlSet\Services\cyserver",
            r"HKLM\SOFTWARE\Cyvera",
        ),
        "evasion_notes": [
            "Behavioural engine — short-lived child processes trigger the ancestry rule",
        ],
    },
    "elastic_endpoint": {
        "display": "Elastic Endpoint Security",
        "processes": ("elastic-endpoint.exe", "elastic-agent.exe"),
        "drivers": ("elastic-endpoint-driver.sys",),
        "reg_keys": (
            r"HKLM\SYSTEM\CurrentControlSet\Services\ElasticEndpoint",
        ),
        "evasion_notes": [
            "Open-source detection logic — the rule set is public, audit it first",
        ],
    },
    "trellix_hx": {
        "display": "Trellix / FireEye HX",
        "processes": ("xagt.exe", "xagtnotif.exe"),
        "drivers": ("xagtdrv.sys",),
        "reg_keys": (
            r"HKLM\SYSTEM\CurrentControlSet\Services\xagt",
        ),
        "evasion_notes": [
            "Indicator-driven engine — IoC-matched behaviour flags fast",
        ],
    },
}


def _match(haystack: str, needles: Iterable[str]) -> list[str]:
    low = haystack.lower()
    out: list[str] = []
    for n in needles:
        if n.lower() in low:
            out.append(n)
    return out


def identify_edr(
    proc_list: Iterable[str] | None = None,
    driver_list: Iterable[str] | None = None,
    reg_keys: Iterable[str] | None = None,
) -> list[dict]:
    """Return one entry per EDR family seen, ordered by confidence desc.

    Confidence is 0..100. Each matched source (processes, drivers, registry)
    contributes up to ~33 points; two independent sources push the family
    above the 50 heuristic threshold.
    """

    procs = "\n".join(str(p) for p in (proc_list or []))
    drivers = "\n".join(str(d) for d in (driver_list or []))
    regs = "\n".join(str(r) for r in (reg_keys or []))

    results: list[dict] = []
    for family, spec in EDR_FAMILIES.items():
        p_hits = _match(procs, spec["processes"]) if procs else []
        d_hits = _match(drivers, spec["drivers"]) if drivers else []
        r_hits = _match(regs, spec["reg_keys"]) if regs else []
        total = len(p_hits) + len(d_hits) + len(r_hits)
        if total == 0:
            continue
        confidence = 0
        if p_hits:
            confidence += 34
        if d_hits:
            confidence += 33
        if r_hits:
            confidence += 33
        confidence = min(100, confidence)
        results.append(
            {
                "family": family,
                "display": spec["display"],
                "confidence": confidence,
                "process_markers": p_hits,
                "driver_markers": d_hits,
                "registry_markers": r_hits,
                "evasion_notes": list(spec["evasion_notes"]),
            }
        )
    results.sort(key=lambda r: r["confidence"], reverse=True)
    return results


__all__ = ["EDR_FAMILIES", "identify_edr"]
