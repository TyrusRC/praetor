# Evasion / Detection-Coverage Testing (ws3)

Tests the defensive stack (SIEM, XDR, EDR, AV, NGFW) on lab + authorized internal
engagements. Operator owns authorization. Every tool here is read-only on the
target or writes only benign markers.

## When to use

- Purple-team exercise: validate that the SIEM/XDR correlates a known chain.
- Pre-engagement calibration: confirm EDR agents are up on every host before testing.
- Rule coverage audit: name a technique, surface the detection gap.
- AV / packer lab: confirm which mutation classes defeat the local AV baseline.

## Loop

1. **Scope confirm.** `check_scope(url)` for every target host before any send.
   Lab-only tools (`av_*`) also need the host in `.burp-intel/_lab_hosts.txt`
   AND `operator_confirms_lab=True`.
2. **Dry run.** Every tool accepts `dry_run=True`. Call it first to see the exact
   plan — vectors, markers, cap totals.
3. **Live probe.** Rerun with `dry_run=False`. Each call writes an operator-log
   entry (`get_operator_log(domain)`), tagged `evasion` + the ATT&CK technique.
4. **Operator review.** The tool returns a `review_hint` naming the correlation
   id / marker. Grep the SIEM / XDR / EDR console for it. The tool never queries
   the defensive stack directly.
5. **File a finding only for a confirmed gap.** "Rule missing" alone is INFO per
   Rule 14a — it becomes a finding when chained ("rule gap enables undetected
   T1003.001 → full domain compromise"). Use `chain_with[]`.

## Tool map

| Goal | Tool |
|---|---|
| SIEM parser / normaliser bypass | `siem_log_injection` |
| SIEM rate-limit + alert fatigue | `siem_event_flood` (cap required) |
| ATT&CK -> expected telemetry gap | `siem_rule_coverage` |
| AMSI telemetry alive on host | `edr_amsi_probe` |
| ETW patched? | `edr_etw_patch_detect` |
| ntdll hooks in a process | `edr_userland_hook_enum` |
| EDR vendor fingerprint | `edr_process_marker_scan` |
| Hash-mutate + local AV scan | `av_hash_mutate` (lab-gated) |
| Entropy profile of a sample | `av_entropy_profile` (lab-gated) |
| IP/TCP fragmentation evasion | `fw_fragmentation_probe` |
| DNS / ICMP / SNI / H2 tunnels | `fw_tunnel_probe` |
| SNI/Host mismatch on NGFW | `fw_sni_host_mismatch` |
| NGFW App-ID signature bypass | `fw_appid_probe` |
| XDR multi-stage correlation | `xdr_chain_run` |

## Hard refusals

- No implant drop, no service stop/start, no disk write on an EDR-protected target.
- `av_*` tools refuse unless the host is listed in `.burp-intel/_lab_hosts.txt`.
- `siem_event_flood` refuses without an operator-set `cap`; hard max 5000 events.
- Collaborator / listener domain for `fw_tunnel_probe` must be operator-owned.

## See also

- `.claude/rules/hunting.md` R5-R9 (safety) still apply.
- KB files under `mcp-server/src/praetor/knowledge/evasion/`.
- Operator-log evidence pattern: `tools/redteam/_oplog.py`.
