"""Canonical security-standard checklists + class->category rollup.

The assurance heatmap answers "what did we NOT test" against a *fixed*
checklist, so every category of a standard is listed even when no Praetor
vuln class touched it. Class->category resolution reuses the already-tested
`framework_tags` (alias + suffix resolution) and, for API Top 10 / compliance
control codes, `data/compliance_mappings.json`.

Data only + pure functions. No Burp client, no network.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from .._framework_map import framework_tags
from .._vuln_class import canonical

# Authoritative checklists. Order is display order.
STANDARDS: dict[str, dict[str, Any]] = {
    "owasp_top10": {
        "name": "OWASP Top 10 (2025)",
        "categories": {
            "A01": "Broken Access Control",
            "A02": "Security Misconfiguration",
            "A03": "Software Supply Chain Failures",
            "A04": "Cryptographic Failures",
            "A05": "Injection",
            "A06": "Insecure Design",
            "A07": "Authentication Failures",
            "A08": "Software or Data Integrity Failures",
            "A09": "Security Logging and Alerting Failures",
            "A10": "Mishandling of Exceptional Conditions",
        },
    },
    "api_top10": {
        "name": "OWASP API Security Top 10 (2023)",
        "categories": {
            "API1": "Broken Object Level Authorization",
            "API2": "Broken Authentication",
            "API3": "Broken Object Property Level Authorization",
            "API4": "Unrestricted Resource Consumption",
            "API5": "Broken Function Level Authorization",
            "API6": "Unrestricted Access to Sensitive Business Flows",
            "API7": "Server Side Request Forgery",
            "API8": "Security Misconfiguration",
            "API9": "Improper Inventory Management",
            "API10": "Unsafe Consumption of APIs",
        },
    },
    "wstg": {
        "name": "OWASP WSTG v4.2",
        "categories": {
            "INFO": "Information Gathering",
            "CONF": "Configuration and Deployment Management",
            "IDNT": "Identity Management",
            "ATHN": "Authentication",
            "ATHZ": "Authorization",
            "SESS": "Session Management",
            "INPV": "Input Validation",
            "ERRH": "Error Handling",
            "CRYP": "Cryptography",
            "BUSL": "Business Logic",
            "CLNT": "Client-side",
            "APIT": "API Testing",
        },
    },
    "mastg": {
        "name": "OWASP MASVS v2 (Mobile / MASTG)",
        "categories": {
            "STORAGE": "Data Storage",
            "CRYPTO": "Cryptography",
            "AUTH": "Authentication and Authorization",
            "NETWORK": "Network Communication",
            "PLATFORM": "Platform Interaction",
            "CODE": "Code Quality",
            "RESILIENCE": "Resilience Against Reverse Engineering and Tampering",
            "PRIVACY": "Privacy",
        },
    },
    "ai_testing": {
        "name": "OWASP AI Testing Guide",
        "categories": {
            "APP": "AI Application Testing",
            "MODEL": "AI Model Testing",
            "INFRA": "AI Infrastructure Testing",
            "DATA": "AI Data Testing",
        },
    },
    "aisvs": {
        "name": "OWASP AISVS 1.0",
        "categories": {
            "C01": "Training Data Integrity and Traceability",
            "C02": "Input Validation",
            "C03": "Model Lifecycle Management",
            "C04": "Infrastructure",
            "C05": "Access Control and Identity",
            "C06": "Supply Chain",
            "C07": "Model Behavior",
            "C08": "Memory, Embeddings, and Vector Database",
            "C09": "Orchestration and Agentic Action",
            "C10": "MCP Security",
            "C11": "Adversarial Robustness",
            "C12": "Monitoring and Logging",
        },
    },
    "mcp_top10": {
        "name": "OWASP MCP Top 10",
        "categories": {
            "MCP01": "No Tool Access Control",
            "MCP02": "Bad Input Handling",
            "MCP03": "Tool Output Trust",
            "MCP04": "Hidden Prompt Injection",
            "MCP07": "Unsafe Tool Combinations",
            "MCP08": "No Auth on Tools",
            "MCP10": "No Audit Logging",
            "MCP13": "Data Leaks Between Tools",
            "MCP14": "Unsafe Tool Registration",
            "MCP16": "No Usage Limits",
            "MCP18": "Auto Actions Without Confirmation",
            "MCP19": "Infinite Tool Loops",
            "MCP23": "Too Much Context Data",
            "MCP26": "Wrong Configuration",
            "MCP28": "Hidden Tool Actions",
            "MCP30": "Weak Audit Logs",
        },
    },
    "network_protocols": {
        "name": "Network Protocol Testing",
        "categories": {
            "SMB": "SMB / CIFS",
            "LDAP": "LDAP / Active Directory",
            "KERB": "Kerberos",
            "MSSQL": "Microsoft SQL Server",
            "WINRM": "WinRM",
            "RDP": "Remote Desktop Protocol",
            "SSH": "Secure Shell",
            "FTP": "File Transfer Protocol",
            "SNMP": "Simple Network Management Protocol",
            "NFS": "Network File System",
            "SMTP": "Simple Mail Transfer Protocol",
            "VNC": "Virtual Network Computing",
            "WMI": "Windows Management Instrumentation",
        },
    },
    "asvs": {
        "name": "OWASP ASVS 5.0",
        "categories": {
            "V1": "Encoding and Sanitization",
            "V2": "Validation and Business Logic",
            "V3": "Web Frontend Security",
            "V4": "API and Web Service",
            "V5": "File Handling",
            "V6": "Authentication",
            "V7": "Session Management",
            "V8": "Authorization",
            "V9": "Self-contained Tokens",
            "V10": "OAuth and OIDC",
            "V11": "Cryptography",
            "V12": "Secure Communication",
            "V13": "Configuration",
            "V14": "Data Protection",
            "V15": "Secure Coding and Architecture",
            "V16": "Security Logging and Error Handling",
            "V17": "WebRTC",
        },
    },
}

# The framework map still tags classes with OWASP Top 10 2021 codes; the 2025
# revision renumbered and merged categories (SSRF folded into A01; Components ->
# Software Supply Chain A03; Misconfig A05->A02; etc.). Translate on read so the
# rollup keeps working without re-tagging every vuln class.
_OWASP_2021_TO_2025 = {
    "A01": "A01", "A02": "A04", "A03": "A05", "A04": "A06", "A05": "A02",
    "A06": "A03", "A07": "A07", "A08": "A08", "A09": "A09", "A10": "A01",
}

# Keyword -> category rollups for the mobile (MASVS) and AI standards, since the
# framework map does not yet carry masvs/ai tags. Matched against the canonical
# vuln-class name. Best-effort: a class that matches nothing stays untested (an
# explicit checklist gap), never mis-bucketed.
_MASTG_KEYWORDS: dict[str, tuple[str, ...]] = {
    "STORAGE": ("storage", "backup", "logcat", "keychain", "sharedpref", "sqlite_plain"),
    "CRYPTO": ("crypto", "cipher", "hardcoded_key", "weak_random", "insecure_hash"),
    "AUTH": ("auth", "biometric", "oauth", "jwt", "session"),
    "NETWORK": ("pinning", "tls", "cleartext", "mitm", "network", "cert"),
    "PLATFORM": ("intent", "deeplink", "exported", "webview", "ipc", "clipboard", "screenshot"),
    "CODE": ("code_quality", "debuggable", "obfusc", "memory_corruption", "injection"),
    "RESILIENCE": ("root", "jailbreak", "tamper", "reverse", "frida", "hook", "emulator", "anti_debug"),
    "PRIVACY": ("privacy", "pii", "consent", "tracking", "permission"),
}
_AI_KEYWORDS: dict[str, tuple[str, ...]] = {
    "APP": ("prompt_injection", "jailbreak", "system_prompt_leak", "llm", "insecure_output",
            "excessive_agency", "agentic", "sensitive_disclosure", "hallucination"),
    "MODEL": ("evasion", "model_poison", "membership_inference", "inversion", "adversarial",
              "robustness", "goal_alignment"),
    "INFRA": ("supply_chain", "plugin", "resource_exhaust", "model_theft", "fine_tuning",
              "a2a", "mcp", "tool_poison", "agent_card", "sse_injection"),
    "DATA": ("training_data", "data_exfil", "data_leak", "dataset", "data_minimization"),
}


def _keyword_category(keywords: dict[str, tuple[str, ...]], vuln_class: str,
                      valid: dict[str, str]) -> str | None:
    cls = (vuln_class or "").lower()
    for cat, kws in keywords.items():
        if cat in valid and any(k in cls for k in kws):
            return cat
    return None


# Keyword inference for the long tail of vuln classes NOT explicitly tagged in
# FRAMEWORK_MAP (only ~43 of ~215 classes are). Order matters: the most specific
# buckets first. Codes are OWASP Top 10 2025. This is a fallback — an explicit
# framework tag always wins in category_of().
_OWASP2025_KEYWORDS: dict[str, tuple[str, ...]] = {
    "A01": ("idor", "bola", "bfla", "bopla", "authz", "access_control", "privilege",
            "priv_esc", "ssrf", "path_traversal", "lfi", "rfi", "forced_browsing",
            "csrf", "cors", "auth_bypass", "403_to_200", "tenant", "mass_assignment"),
    "A07": ("auth", "login", "session", "jwt", "oauth", "saml", "mfa", "otp",
            "password", "lockout", "credential", "passkey", "webauthn", "sso",
            "token_reuse", "kerberos", "spnego"),
    "A05": ("sqli", "injection", "xss", "ssti", "xxe", "command", "cmdi", "ldap",
            "xpath", "nosql", "template", "crlf", "header_injection", "hpp",
            "parameter_pollution", "deserial", "ognl", "el_injection", "csv",
            "dangling_markup", "css_injection", "argv", "prototype", "cspp",
            "ssi", "email_injection", "expression", "second_order", "xslt"),
    "A04": ("crypto", "cipher", "tls", "ssl", "cert", "weak_random", "hash",
            "jwt_alg", "padding_oracle", "hmac"),
    "A02": ("misconfig", "csp_", "header", "clickjack", "debug", "default_cred",
            "directory_listing", "verbose_error", "cookie", "hsts", "options_method",
            "exposed_", "actuator", "swagger", "graphql_introspection",
            "cache_deception", "cache_poisoning"),
    "A03": ("supply_chain", "dependency", "outdated", "component", "vulnerable_lib",
            "cve", "known_vuln", "subresource", "dependency_confusion"),
    "A08": ("integrity", "deserialization", "insecure_deser", "unsigned",
            "auto_update", "ci_", "pipeline", "actions_injection", "cd_"),
    "A06": ("logic", "race", "workflow", "reorder", "idempotency", "quota",
            "float_rounding", "business_flow", "cron", "insecure_design"),
    "A09": ("logging", "monitor", "audit", "alerting"),
    "A10": ("exception", "error_handling", "dos", "resource_exhaust", "crash"),
}
_WSTG_KEYWORDS: dict[str, tuple[str, ...]] = {
    "ATHN": ("auth", "login", "password", "mfa", "otp", "lockout", "credential",
             "jwt", "oauth", "saml", "sso", "passkey", "webauthn"),
    "ATHZ": ("idor", "bola", "bfla", "bopla", "authz", "access_control", "privilege",
             "priv_esc", "forced_browsing", "auth_bypass", "403_to_200", "tenant"),
    "SESS": ("session", "cookie", "csrf", "logout", "token_reuse", "fixation"),
    "INPV": ("sqli", "injection", "xss", "ssti", "xxe", "command", "cmdi", "ldap",
             "xpath", "nosql", "template", "crlf", "hpp", "parameter_pollution",
             "ssrf", "lfi", "rfi", "path_traversal", "deserial", "ognl", "file_upload",
             "ssi", "email_injection", "expression", "second_order", "xslt"),
    "CRYP": ("crypto", "cipher", "tls", "ssl", "cert", "weak_random", "padding_oracle"),
    "CONF": ("misconfig", "csp_", "header", "clickjack", "debug", "default_cred",
             "directory_listing", "cookie", "hsts", "options_method", "exposed_",
             "actuator", "swagger", "cors", "cache_deception", "cache_poisoning"),
    "BUSL": ("logic", "race", "workflow", "reorder", "idempotency", "quota",
             "float_rounding", "business_flow", "mass_assignment"),
    "CLNT": ("dom", "client_side", "postmessage", "prototype", "cspp", "css_injection",
             "dangling_markup", "clickjack", "websocket", "cswsh", "browser_storage",
             "tabnabbing", "web_message"),
    "APIT": ("api_", "graphql", "grpc", "rest", "openapi", "swagger", "soap"),
    "INFO": ("disclosure", "version", "fingerprint", "info_leak", "recon",
             "metadata", "banner"),
    "ERRH": ("error_handling", "stack_trace", "verbose_error", "exception"),
    "IDNT": ("registration", "enumeration", "provisioning", "identity"),
}

# ASVS 5.0 has no per-class tag in the framework map, so roll classes up by
# keyword (like MASVS/AI). Order matters — _keyword_category returns the FIRST
# matching bucket, so narrower chapters (OAuth, tokens, WebRTC) precede broader
# ones (authentication, injection). A class matching nothing stays untested.
_ASVS_KEYWORDS: dict[str, tuple[str, ...]] = {
    "V17": ("webrtc", "turn_server", "stun", "sdp", "datachannel"),
    "V10": ("oauth", "oidc", "openid", "pkce", "device_flow", "dpop"),
    "V9": ("jwt", "self_contained_token", "jws", "jwe", "paseto", "saml"),
    "V8": ("idor", "bola", "bfla", "bopla", "authz", "access_control", "privilege",
           "priv_esc", "forced_browsing", "auth_bypass", "403_to_200", "tenant",
           "mass_assignment"),
    "V6": ("auth", "login", "password", "mfa", "otp", "lockout", "credential",
           "passkey", "webauthn", "sso", "kerberos", "spnego"),
    "V7": ("session", "cookie", "csrf", "logout", "fixation", "token_reuse"),
    "V5": ("file_upload", "path_traversal", "lfi", "rfi", "zip_slip", "webdav",
           "file_inclusion"),
    "V4": ("api_", "graphql", "grpc", "rest", "openapi", "soap", "ssrf", "swagger"),
    "V3": ("dom", "client_side", "postmessage", "cspp", "clickjack", "cors",
           "csp_", "dangling_markup", "browser_storage", "websocket", "cswsh",
           "tabnabbing", "xs_leak", "web_message", "css_injection"),
    "V12": ("tls", "ssl", "cert", "hsts", "cleartext", "mixed_content", "starttls"),
    "V11": ("crypto", "cipher", "hash", "padding_oracle", "weak_random", "hmac",
            "ecb_", "cbc_bitflip", "nonce_reuse"),
    "V15": ("supply_chain", "dependency", "deserial", "insecure_design",
            "prototype", "component", "cve", "known_vuln", "actions_injection"),
    "V16": ("logging", "error_handling", "stack_trace", "verbose_error",
            "exception", "monitor", "audit", "alerting"),
    "V14": ("data_exposure", "excessive_data", "pii", "sensitive_disclosure",
            "info_disclosure", "data_leak", "disclosure"),
    "V13": ("misconfig", "debug", "default_cred", "directory_listing", "exposed_",
            "actuator", "options_method", "host_header"),
    "V2": ("logic", "race", "workflow", "reorder", "idempotency", "quota",
           "float_rounding", "business_flow", "validation", "second_order"),
    "V1": ("sqli", "xss", "ssti", "xxe", "injection", "command", "cmdi", "ldap",
           "xpath", "nosql", "template", "crlf", "header_injection", "hpp",
           "parameter_pollution", "ognl", "el_injection", "ssi_", "latex"),
}

# AISVS 1.0 (C01-C12) keyword rollup over Praetor's AI/LLM vuln classes. Narrower
# chapters (MCP, agentic, vector DB) precede broader ones (input validation).
_AISVS_KEYWORDS: dict[str, tuple[str, ...]] = {
    "C10": ("mcp", "model_context_protocol", "tool_poison", "tool_description"),
    "C09": ("agentic", "a2a", "agent_card", "orchestration", "excessive_agency",
            "tool_call", "cua", "autonomous", "multi_agent"),
    "C08": ("vector", "embedding", "rag", "pinecone", "weaviate", "chroma", "qdrant",
            "memory_", "echoleak"),
    "C02": ("prompt_injection", "indirect_injection", "jailbreak", "input_validation",
            "system_prompt_leak", "encoding_bypass", "web_llm"),
    "C07": ("model_behavior", "insecure_output", "hallucination",
            "sensitive_disclosure", "output_handling", "data_exfil"),
    "C11": ("adversarial", "evasion", "robustness", "membership_inference",
            "inversion", "model_extraction"),
    "C06": ("supply_chain", "model_poison", "plugin", "fine_tuning", "model_theft"),
    "C01": ("training_data", "dataset", "data_poison", "provenance", "traceability"),
    "C05": ("access_control", "identity", "api_key", "authz", "authentication"),
    "C04": ("infrastructure", "infra", "resource_exhaust", "gpu", "sandbox"),
    "C03": ("model_lifecycle", "model_management", "versioning", "deployment"),
    "C12": ("monitoring", "logging", "audit", "gateway_blind", "observability",
            "alerting"),
}

_MCP_KEYWORDS: dict[str, tuple[str, ...]] = {
    "MCP01": ("tool_access_control", "no_tool_acl", "tool_permission"),
    "MCP02": ("input_validation", "schema_validation", "malformed_args"),
    "MCP03": ("tool_output_trust", "output_handling", "insecure_output"),
    "MCP04": ("prompt_injection", "tool_description", "tool_poison", "description_injection"),
    "MCP07": ("unsafe_combination", "tool_chain", "exfiltration_chain"),
    "MCP08": ("no_auth", "unauthenticated_tool", "tool_auth"),
    "MCP10": ("no_audit", "missing_audit", "audit_logging"),
    "MCP13": ("data_leak", "cross_tool_leak", "tool_data_leak"),
    "MCP14": ("tool_registration", "schema_drift", "rug_pull", "tool_shadowing"),
    "MCP16": ("rate_limit", "usage_limit", "call_budget", "resource_exhaust"),
    "MCP18": ("auto_action", "no_confirmation", "dangerous_action"),
    "MCP19": ("infinite_loop", "tool_loop", "runaway"),
    "MCP23": ("context_overflow", "excessive_context", "output_size"),
    "MCP26": ("debug_mode", "wrong_config", "misconfiguration"),
    "MCP28": ("hidden_action", "side_effect", "undocumented"),
    "MCP30": ("weak_audit", "audit_gap", "missing_log"),
}
_NETPROTO_KEYWORDS: dict[str, tuple[str, ...]] = {
    "SMB": ("smb", "cifs", "shares", "signing", "ntlm_relay", "smbclient"),
    "LDAP": ("ldap", "active_directory", "ad_", "domain_controller", "gmsa", "bloodhound"),
    "KERB": ("kerberos", "krb", "asrep", "kerberoast", "timeroast", "spn", "tgt", "tgs"),
    "MSSQL": ("mssql", "sql_server", "xp_cmdshell", "linked_server"),
    "WINRM": ("winrm", "wsman", "5985", "5986", "evil_winrm"),
    "RDP": ("rdp", "remote_desktop", "3389", "nla"),
    "SSH": ("ssh", "openssh", "sftp", "scp"),
    "FTP": ("ftp", "ftps", "anonymous_ftp"),
    "SNMP": ("snmp", "community_string", "mib", "onesixtyone"),
    "NFS": ("nfs", "showmount", "no_root_squash", "nfs_export"),
    "SMTP": ("smtp", "vrfy", "mail_relay", "open_relay"),
    "VNC": ("vnc", "rfb", "5900"),
    "WMI": ("wmi", "dcom", "wmic", "wmiexec"),
}

_COMPLIANCE_PATH = (
    Path(__file__).resolve().parent.parent.parent / "data" / "compliance_mappings.json"
)


@lru_cache(maxsize=1)
def _compliance() -> dict[str, dict[str, Any]]:
    """vuln_type -> {owasp, pci_dss_v4, soc2_t2, hipaa, gdpr, cwe}. Fail-safe empty."""
    try:
        data = json.loads(_COMPLIANCE_PATH.read_text())
        return data.get("mappings", {}) or {}
    except (OSError, ValueError):
        return {}


def _owasp_codes(vuln_class: str) -> list[str]:
    """All OWASP/API codes for a class, from framework map + compliance file."""
    codes: list[str] = []
    web = framework_tags(vuln_class).get("owasp") or ""
    if web:
        codes.append(web)
    entry = _compliance().get(canonical(vuln_class)) or {}
    for code in entry.get("owasp", []) or []:
        codes.append(code)
    return codes


def category_of(standard: str, vuln_class: str) -> str | None:
    """Roll a Praetor vuln class up to a standard's category id, or None.

    Raises KeyError for an unknown standard so callers fail loudly.
    """
    if standard not in STANDARDS:
        raise KeyError(standard)

    if standard == "wstg":
        wstg = framework_tags(vuln_class).get("wstg") or ""
        if wstg:
            # WSTG-INPV-05 -> INPV
            parts = wstg.split("-")
            cat = parts[1] if len(parts) >= 2 else ""
            if cat in STANDARDS["wstg"]["categories"]:
                return cat
        # Fallback for the ~170 classes with no explicit WSTG tag.
        return _keyword_category(_WSTG_KEYWORDS, vuln_class,
                                 STANDARDS["wstg"]["categories"])

    if standard == "mastg":
        masvs = framework_tags(vuln_class).get("masvs") or ""
        if masvs:  # MASVS-STORAGE-1 -> STORAGE
            parts = masvs.split("-")
            cat = parts[1] if len(parts) >= 2 else ""
            if cat in STANDARDS["mastg"]["categories"]:
                return cat
        return _keyword_category(_MASTG_KEYWORDS, vuln_class,
                                 STANDARDS["mastg"]["categories"])

    if standard == "ai_testing":
        ai = framework_tags(vuln_class).get("ai") or ""
        if ai and ai in STANDARDS["ai_testing"]["categories"]:
            return ai
        return _keyword_category(_AI_KEYWORDS, vuln_class,
                                 STANDARDS["ai_testing"]["categories"])

    if standard == "asvs":
        return _keyword_category(_ASVS_KEYWORDS, vuln_class,
                                 STANDARDS["asvs"]["categories"])

    if standard == "aisvs":
        return _keyword_category(_AISVS_KEYWORDS, vuln_class,
                                 STANDARDS["aisvs"]["categories"])

    if standard == "mcp_top10":
        return _keyword_category(_MCP_KEYWORDS, vuln_class,
                                 STANDARDS["mcp_top10"]["categories"])

    if standard == "network_protocols":
        return _keyword_category(_NETPROTO_KEYWORDS, vuln_class,
                                 STANDARDS["network_protocols"]["categories"])

    for code in _owasp_codes(vuln_class):
        # "A03:2021-Injection" -> "A03"; "API1:2023" -> "API1"
        head = code.split(":")[0].strip()
        if standard == "api_top10" and head.startswith("API"):
            return head if head in STANDARDS["api_top10"]["categories"] else None
        if standard == "owasp_top10" and head.startswith("A") and not head.startswith("API"):
            # framework map tags with 2021 codes; the checklist is 2025.
            head = _OWASP_2021_TO_2025.get(head, head)
            return head if head in STANDARDS["owasp_top10"]["categories"] else None
    # Fallback for classes with no explicit OWASP tag (keyword inference, 2025 codes).
    if standard == "owasp_top10":
        return _keyword_category(_OWASP2025_KEYWORDS, vuln_class,
                                 STANDARDS["owasp_top10"]["categories"])
    return None
