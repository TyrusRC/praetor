"""Engagement pipeline stage enum + helpers.

Defines the canonical phase names used by write_checkpoint and the dashboard
progress bar. Centralised here so the dashboard, the checkpoint merger, and
tests agree on one ordered list.
"""

from __future__ import annotations


PIPELINE_STAGES: list[str] = [
    "recon",
    "scan",
    "fuzz",
    "detect",
    "verify",
    "poc",
    "guide",
    "report",
    "done",
]


# Rough tech -> coverage-tool mapping used by the dashboard gap panel.
# Not exhaustive; adds entries as new probes land.
TECH_COVERAGE_MAP: dict[str, str] = {
    "react": "test_dom_sinks",
    "vue": "test_dom_sinks",
    "angular": "test_dom_sinks",
    "svelte": "test_dom_sinks",
    "nextjs": "test_dom_sinks",
    "wordpress": "run_wpscan",
    "drupal": "run_droopescan",
    "joomla": "run_droopescan",
    "graphql": "test_graphql",
    "apollo": "probe_apollo_sdl_leak",
    "grpc": "probe_grpc_reflection",
    "spring": "probe_struts2_ognl",
    "struts": "probe_struts2_ognl",
    "laravel": "auto_probe",
    "django": "auto_probe",
    "flask": "auto_probe",
    "rails": "auto_probe",
    "express": "auto_probe",
    "nodejs": "test_prototype_pollution",
    "jwt": "test_jwt",
    "oauth": "oauth_flow_simulator",
    "saml": "probe_saml_xsw",
    "s3": "enum_public_buckets",
    "firebase": "run_cloudsploit",
    "kubernetes": "run_kube_hunter",
    "docker": "run_trivy",
    "supabase": "probe_supabase_rls",
    "mongodb": "probe_mongodb_unauth",
    "redis": "probe_redis_unauth",
    "memcached": "probe_memcached_unauth",
    "mqtt": "probe_mqtt_unauth",
    "mysql": "probe_mysql_unauth",
}


def validate_phase(phase: str) -> str:
    """Return the normalised stage name or raise ValueError.

    Empty string passes through unchanged (checkpoint uses "" for "no change").
    """
    if phase is None:
        raise ValueError("phase is required")
    p = str(phase).strip().lower()
    if p == "":
        return ""
    if p not in PIPELINE_STAGES:
        raise ValueError(
            f"invalid phase {phase!r}; expected one of {PIPELINE_STAGES}"
        )
    return p


def next_stage(current: str) -> str:
    """Return the stage after `current`. End of list stays at `report`.

    An unknown stage returns the first stage (`recon`).
    """
    p = (current or "").strip().lower()
    if p not in PIPELINE_STAGES:
        return PIPELINE_STAGES[0]
    idx = PIPELINE_STAGES.index(p)
    if idx >= len(PIPELINE_STAGES) - 1:
        return PIPELINE_STAGES[-1]
    return PIPELINE_STAGES[idx + 1]


def tech_coverage_gaps(fingerprint: dict, probed_tools: set[str] | None = None) -> list[dict]:
    """Return [{tech, recommended_tool}] for techs detected but not covered.

    `fingerprint` is the raw fingerprint.json dict. `probed_tools` is the set of
    tool names already executed (from coverage / activity log); when None, every
    detected tech returns its recommended tool as a gap.
    """
    probed = {str(t).lower() for t in (probed_tools or set())}
    detected: set[str] = set()
    if isinstance(fingerprint, dict):
        for key in ("tech", "technologies", "stack", "detected"):
            v = fingerprint.get(key)
            if isinstance(v, list):
                for item in v:
                    if isinstance(item, str):
                        detected.add(item.strip().lower())
                    elif isinstance(item, dict):
                        name = item.get("name") or item.get("tech") or ""
                        if name:
                            detected.add(str(name).strip().lower())
            elif isinstance(v, dict):
                for name in v.keys():
                    detected.add(str(name).strip().lower())
    gaps: list[dict] = []
    for tech in sorted(detected):
        tool = TECH_COVERAGE_MAP.get(tech)
        if tool and tool.lower() not in probed:
            gaps.append({"tech": tech, "recommended_tool": tool})
    return gaps
