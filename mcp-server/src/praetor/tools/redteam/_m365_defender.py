"""M365 Defender XDR license + feature inventory (passive).

Classifies tenant license SKUs against the public Microsoft 365 feature matrix
and reports red-team BLIND SPOTS — detection classes a given SKU does NOT
ship. Also compares a tenant's enforced ASR rule list against the public ASR
rule GUID catalog and reports which rules are missing.

Pure analysis from operator-supplied metadata (license dump, ASR rule list,
conditional-access policy summary). Nothing is sent and no identities are
touched.
"""

from __future__ import annotations

from typing import Iterable

# Public license-tier -> feature map. Keys are canonical SKU names (lower).
# `features` is the shipped detection coverage. `gaps` is what the tier does
# NOT include — the operator uses this to know where NOT to expect telemetry.
LICENSE_MATRIX: dict[str, dict] = {
    "m365_e3": {
        "tier": "E3",
        "features": [
            "Defender for Office 365 P1 (optional add-on)",
            "AIP P1",
            "Intune",
        ],
        "gaps": [
            "Defender for Endpoint P2 (no EDR, no Live Response)",
            "Defender for Identity (no on-prem AD recon telemetry)",
            "Defender for Cloud Apps (no SaaS session control)",
            "Automated Investigation and Response",
        ],
    },
    "m365_e5": {
        "tier": "E5",
        "features": [
            "Defender for Endpoint P2",
            "Defender for Identity",
            "Defender for Office 365 P2",
            "Defender for Cloud Apps",
            "Automated Investigation and Response",
            "Advanced Hunting (KQL)",
        ],
        "gaps": [
            "Defender for IoT (separate SKU)",
            "Microsoft Sentinel (separate SKU)",
        ],
    },
    "m365_business_premium": {
        "tier": "Business Premium",
        "features": [
            "Defender for Business (EDR for SMB)",
            "Defender for Office 365 P1",
            "Intune",
        ],
        "gaps": [
            "Defender for Identity",
            "Defender for Cloud Apps",
            "Advanced Hunting KQL surface",
        ],
    },
    "mde_p1": {
        "tier": "Defender for Endpoint P1",
        "features": [
            "Attack Surface Reduction rules",
            "Next-gen antivirus",
            "Device control",
        ],
        "gaps": [
            "Endpoint Detection and Response (EDR)",
            "Live Response",
            "Automated Investigation",
            "Threat & Vulnerability Management",
        ],
    },
    "mde_p2": {
        "tier": "Defender for Endpoint P2",
        "features": [
            "ASR rules",
            "EDR + Live Response",
            "Automated Investigation and Response",
            "Threat & Vulnerability Management",
            "Advanced Hunting (KQL)",
        ],
        "gaps": [],
    },
    "defender_for_identity": {
        "tier": "Defender for Identity",
        "features": [
            "On-prem AD recon telemetry (DCSync, Kerberoast, Golden Ticket)",
            "LDAP enumeration alerts",
            "Lateral movement path analysis",
        ],
        "gaps": ["Endpoint telemetry (requires MDE separately)"],
    },
    "defender_for_cloud_apps": {
        "tier": "Defender for Cloud Apps",
        "features": [
            "OAuth app governance",
            "SaaS session policies",
            "Shadow IT discovery",
        ],
        "gaps": ["On-prem AD (requires Defender for Identity)"],
    },
}


# Public ASR rule GUID catalog (Microsoft published list). Each entry is
# (GUID, short name). The full catalog is stable per Microsoft documentation.
ASR_RULES_CATALOG: tuple[tuple[str, str], ...] = (
    ("56a863a9-875e-4185-98a7-b882c64b5ce5", "Block abuse of exploited vulnerable signed drivers"),
    ("7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c", "Block Adobe Reader from creating child processes"),
    ("d4f940ab-401b-4efc-aadc-ad5f3c50688a", "Block all Office apps from creating child processes"),
    ("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "Block credential stealing from LSASS"),
    ("be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", "Block executable content from email / webmail"),
    ("01443614-cd74-433a-b99e-2ecdc07bfc25", "Block executable files unless they meet prevalence / age / trusted-list"),
    ("5beb7efe-fd9a-4556-801d-275e5ffc04cc", "Block execution of potentially obfuscated scripts"),
    ("d3e037e1-3eb8-44c8-a917-57927947596d", "Block JavaScript or VBScript from launching downloaded executable content"),
    ("3b576869-a4ec-4529-8536-b80a7769e899", "Block Office apps from creating executable content"),
    ("75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", "Block Office apps from injecting code into other processes"),
    ("26190899-1602-49e8-8b27-eb1d0a1ce869", "Block Office communication application from creating child processes"),
    ("e6db77e5-3df2-4cf1-b95a-636979351e5b", "Block persistence through WMI event subscription"),
    ("d1e49aac-8f56-4280-b9ba-993a6d77406c", "Block process creations originating from PSExec and WMI"),
    ("33ddedf1-c6e0-47cb-833e-de6133960387", "Block rebooting machine in Safe Mode"),
    ("b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", "Block untrusted and unsigned processes that run from USB"),
    ("c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb", "Block use of copied or impersonated system tools"),
    ("a8f5898e-1dc8-49a9-9878-85004b8a61e6", "Block Webshell creation for Servers"),
    ("92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b", "Block Win32 API calls from Office macros"),
    ("c1db55ab-c21a-4637-bb3f-a12568109d35", "Use advanced ransomware protection"),
)


def _sku_key(name: str) -> str:
    return (name or "").strip().lower().replace(" ", "_").replace("-", "_")


def classify_license_sku(sku_name: str) -> dict:
    """Return `{tier, features, gaps}` for a license SKU. Unknown -> empty tier."""

    key = _sku_key(sku_name)
    aliases = {
        "e3": "m365_e3",
        "e5": "m365_e5",
        "business_premium": "m365_business_premium",
        "p1": "mde_p1",
        "p2": "mde_p2",
        "mdi": "defender_for_identity",
        "mcas": "defender_for_cloud_apps",
        "mda": "defender_for_cloud_apps",
    }
    key = aliases.get(key, key)
    entry = LICENSE_MATRIX.get(key)
    if not entry:
        return {"sku": sku_name, "tier": "unknown", "features": [], "gaps": []}
    return {
        "sku": sku_name,
        "tier": entry["tier"],
        "features": list(entry["features"]),
        "gaps": list(entry["gaps"]),
    }


def asr_rule_coverage(rules: Iterable[str]) -> dict:
    """Compare enforced ASR rules against the public catalog.

    `rules` is an iterable of rule GUIDs or short-name fragments. Match is
    case-insensitive substring over GUID OR short name.
    """

    supplied = [str(r).strip().lower() for r in (rules or []) if str(r).strip()]
    enforced: list[dict] = []
    missing: list[dict] = []
    for guid, name in ASR_RULES_CATALOG:
        matched = any(guid.lower() in s or s in guid.lower() or s in name.lower() for s in supplied)
        entry = {"guid": guid, "name": name}
        if matched:
            enforced.append(entry)
        else:
            missing.append(entry)
    total = len(ASR_RULES_CATALOG)
    coverage_pct = int(round(100 * len(enforced) / total)) if total else 0
    return {
        "total": total,
        "enforced": enforced,
        "missing": missing,
        "coverage_pct": coverage_pct,
    }


def defender_feature_matrix(
    license_sku: str = "",
    asr_rules: Iterable[str] | None = None,
    conditional_access: Iterable[str] | None = None,
) -> dict:
    """Produce a detection-strength score and a blind-spot list.

    `detection_strength` is 0..100. It weights license tier (up to 60), ASR
    coverage (up to 30), and CA policy count (up to 10). The score is a
    heuristic — use it to compare two tenants, not as an absolute measure.
    """

    lic = classify_license_sku(license_sku) if license_sku else {
        "sku": "",
        "tier": "unknown",
        "features": [],
        "gaps": [],
    }
    asr = asr_rule_coverage(asr_rules or [])
    ca_policies = list(conditional_access or [])

    tier_weight = {
        "E5": 60,
        "Defender for Endpoint P2": 55,
        "Business Premium": 40,
        "E3": 25,
        "Defender for Endpoint P1": 25,
        "Defender for Identity": 20,
        "Defender for Cloud Apps": 20,
        "unknown": 0,
    }
    tier_score = tier_weight.get(lic["tier"], 0)
    asr_score = int(round(30 * asr["coverage_pct"] / 100))
    ca_score = min(10, len(ca_policies) * 2)
    detection_strength = max(0, min(100, tier_score + asr_score + ca_score))

    blind_spots: list[str] = []
    blind_spots.extend(lic["gaps"])
    if asr["coverage_pct"] < 50:
        blind_spots.append(f"ASR coverage low ({asr['coverage_pct']}%) — {len(asr['missing'])} rules unenforced")
    if not ca_policies:
        blind_spots.append("No conditional-access policies supplied — session-based controls unknown")

    return {
        "license": lic,
        "asr": asr,
        "conditional_access_count": len(ca_policies),
        "detection_strength": detection_strength,
        "blind_spots": blind_spots,
    }


__all__ = [
    "LICENSE_MATRIX",
    "ASR_RULES_CATALOG",
    "classify_license_sku",
    "asr_rule_coverage",
    "defender_feature_matrix",
]
