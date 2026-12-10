# goldfish-review — fresh-eyes gate before save_finding

The goldfish reviewer is a pre-save gate for HIGH and CRITICAL findings. It patches a blind spot of the ACH gate: ACH ranks rival hypotheses that the same agent produced, so a shared bias stays invisible. The goldfish reviewer has no prior context. It sees only the finding dict, the evidence bytes, and the per-class evidence bar, and it returns a verdict plus every unstated assumption.

## When to invoke

- Before `save_finding` on any finding with `severity in {HIGH, CRITICAL}`.
- Before `record_retest` on a locked HIGH or CRITICAL finding when the re-test shows a verdict change (Rule 16b surfacing).
- On any finding where the hunter ran a single tool chain and wants a second check that cites the raw bytes.

Skip for LOW and MEDIUM unless the operator asks. The goldfish gate is cheap, but the ACH gate already covers common-rival bias at those tiers.

## How to call

Two surfaces.

### MCP tool — one-shot gate

```
goldfish_review(finding_id="f042", domain="example.test")
```

The tool loads the finding from `.burp-intel/<domain>/findings.json`, resolves `evidence.proxy_history_index` to raw bytes through the Burp bridge, applies the default per-class bar for `vuln_type`, and runs the pure review function. The caller may override the bar:

```
goldfish_review(
    finding_id="f042",
    domain="example.test",
    class_bar={
        "required_markers": ["SQL syntax error"],
        "must_have_sink": True,
        "unauth_requires_no_auth_header": True,
    },
)
```

### Agent — second opinion on a borderline finding

```
Agent(
  subagent_type="finding-goldfish-reviewer",
  prompt="<JSON: finding dict + evidence_bytes + class_bar>",
)
```

The agent accepts only the three payloads and returns one JSON object. The caller passes the evidence bytes already resolved so the agent never reads shared disk state and never carries the hunter's reasoning.

## Verdict handling

- `CONFIRMED` — proceed to `save_finding`.
- `NEEDS_MORE` — fix each item under `missing_evidence`, then re-run the goldfish gate. Do not save.
- `REJECT` — the finding fails a hard gate (missing `proxy_history_index`, or endpoint host and path do not match the captured bytes). Do not save. Open the finding and re-capture.

## What the gate checks

- `evidence.proxy_history_index` or a collaborator interaction id is present.
- The finding `endpoint` host and path match the evidence host and path.
- Every required marker from the class bar appears in the response body.
- The injection point reaches the body or request body when the class bar sets `must_have_sink`.
- A claim of "unauthenticated" is consistent with the request headers.
- A HIGH or CRITICAL on a 4xx status has an explicit WAF or block note.
- A MEDIUM or above finding has an `impact` string.
- Blind classes (sqli_time, race_condition, request_smuggling, ssrf_blind, xxe_blind, cmd_injection_blind) have three or more reproductions when severity is HIGH or CRITICAL.
