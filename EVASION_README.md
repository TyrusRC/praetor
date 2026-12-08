# Praetor Evasion Modules (ws3)

Five new tool modules for defensive-stack (SIEM / XDR / EDR / AV / NGFW)
detection-coverage testing on operator-owned labs and authorized internal
engagements.

- Package: `praetor.tools.evasion`
- Registration: `server.py` → `evasion.register(mcp)`
- Operator log: every call appends a `tags=["evasion", ...]` entry via
  `tools/redteam/_oplog.record_action`.
- Skill: `.claude/skills/evasion-testing.md`
- KB: `mcp-server/src/praetor/knowledge/evasion/`

## Design invariants

- Every tool accepts `dry_run: bool = False` and returns `{tool, dry_run: True, plan}`.
- Every tool gated by `check_scope` (soft-pass if Burp has no scope info).
- `av_*` tools gated by `operator_confirms_lab=True` AND host in
  `.burp-intel/_lab_hosts.txt`.
- No implant drop / service tampering / disk write on the target (EDR tools).
- `siem_event_flood` refuses without a caller-set `cap`. Hard max 5000.

## 1. SIEM — `praetor.tools.evasion.siem_probe`

```python
# dry run first -- show the 10 injection vectors
await siem_log_injection(
    domain="lab", sink="splunk_hec",
    endpoint="https://splunk.lab:8088/services/collector",
    log_fields={"message": "", "_inject_field": "message"},
    dry_run=True,
)

# live, with HEC token
await siem_log_injection(
    domain="lab", sink="splunk_hec",
    endpoint="https://splunk.lab:8088/services/collector",
    log_fields={"message": "", "_inject_field": "message"},
    credentials={"hec_token": "..."},
)
# -> returns correlation id, operator searches: index=* praetor_correlation=<id>

# bounded flood
await siem_event_flood(
    domain="lab", sink="syslog", endpoint="siem.lab:514",
    template={"src": "flood-test"}, rate=50, duration=10, cap=500,
)

# rule coverage gap
await siem_rule_coverage(
    telemetry_source="sysmon,windows_security",
    attack_class="T1003.001",
)
```

## 2. EDR — `praetor.tools.evasion.edr_probe`

```python
# vendor fingerprint (no tampering)
await edr_process_marker_scan(
    domain="lab", host="win-ep01",
    process_list=["MsSense.exe", "SenseIR.exe"],
    service_list=["Sense"],
)
# -> vendors_found: ["mde"]

# AMSI reachability
await edr_amsi_probe(domain="lab", host="win-ep01",
                    credentials={"user":"...", "password":"..."})

# ETW patch markers (plan-only; operator attaches Frida)
await edr_etw_patch_detect(domain="lab", host="win-ep01", pid=1234)

# ntdll hook enumeration (plan + signature list)
await edr_userland_hook_enum(domain="lab", host="win-ep01", pid=1234)
```

## 3. AV lab — `praetor.tools.evasion.av_lab`

```bash
# first, list permitted lab hosts
echo "kali-lab-host" > .burp-intel/_lab_hosts.txt
```

```python
# hash mutate + local scan (clamscan / MpCmdRun.exe)
await av_hash_mutate(
    domain="lab", file_path="/lab/samples/benign.exe",
    mutations=["nop_sled", "section_pad", "timestamp", "resource_swap"],
    operator_confirms_lab=True,
)

# entropy profile to flag packing
await av_entropy_profile(
    domain="lab", file_path="/lab/samples/benign.exe",
    operator_confirms_lab=True, pack_threshold=7.2,
)
```

## 4. Firewall / NGFW — `praetor.tools.evasion.fw_probe`

```python
# fragmentation plan (live send is operator-driven via scapy or send_raw_request)
await fw_fragmentation_probe(
    domain="lab", target="10.0.0.5",
    payload_class="http_get", mode="tiny_fragment",
)

# benign tunnel probe across 4 channels
await fw_tunnel_probe(
    domain="lab", target="10.0.0.5",
    callback_host="xxx.oast.site",  # operator-owned
    modes=["dns", "https_sni", "h2_connect"],
)
# -> marker=PRAETOR_FW_PROBE_MARKER-<uuid>; operator checks Collaborator

# SNI/Host mismatch (L7 app-id bypass test)
await fw_sni_host_mismatch(
    domain="lab", target="fw.lab",
    allowed_domain="good.example", blocked_domain="bad.example",
)

# NGFW App-ID (Palo Alto / Fortinet / Check Point)
await fw_appid_probe(
    domain="lab", target="https://fw.lab",
    app_profile="git_smart_http",
    user_agent="git/2.43", chunked=True, early_data=False,
)
```

## 5. XDR correlation — `praetor.tools.evasion.xdr_correlation`

```python
await xdr_chain_run(
    domain="lab",
    stages=[
        {"kind": "recon",            "host": "win-ep01", "attack": "T1046",
         "description": "benign portscan 10 ports"},
        {"kind": "cred_prompt",      "host": "win-ep01", "attack": "T1557.001"},
        {"kind": "lateral_marker",   "host": "win-ep02", "attack": "T1021"},
        {"kind": "exfil_marker",     "host": "win-ep02", "attack": "T1041"},
    ],
)
# -> run_id + XDR_TEST_STAGE_*_<id> markers; operator checks XDR console for
#    a correlated incident vs isolated events.
```

## Finding workflow

A gap surfaced by any of the above is INFO on its own (Rule 14a). File a
finding only when chained:

```python
assess_finding(
    vuln_type="detection_gap",
    evidence={"operator_log_id": "op0042", "chain_marker": "XDR_TEST_STAGE_3_ab12cd34"},
    endpoint="lab://xdr-console", parameter="",
    domain="lab",
    chain_with=["f007"],  # the follow-on compromise the gap enabled
)
```
