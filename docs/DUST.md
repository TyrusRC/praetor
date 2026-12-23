# Praetor on Dust (dust.tt)

Run Praetor as an MCP server inside a Dust assistant. The integration is the
same shape as Claude Code's `.mcp.json` — stdio, `python -m praetor`, no
special profile and no Dust-specific wrapper logic. Every tool, every rule,
every safety gate behaves identically on both hosts.

Scope: the operator owns authorization. HARD Safety Rules 5–9 (destructive
payload denylist, ATO brute-force refusal, real-user data exfiltration refusal,
Rule 8a human-in-the-loop pause) stay enforced in the Praetor tool layer and
apply on every host. Scope mode defaults to `operator` and can be tightened
per engagement with `configure_scope(mode='strict')`.

## Prerequisites

- A Dust workspace with MCP support (stdio tool-provider connector).
- A working Praetor install — `./build.sh && (cd mcp-server && uv pip install -e .)`.
- Burp Suite reachable at `BURP_API_URL` (default `http://127.0.0.1:8111`).

## Register Praetor as a Dust MCP server

Same two keys Claude Code uses (`command`, `args`). Open the Dust assistant's
MCP-server panel and paste the JSON, same shape as `examples/mcp-clients/dust.mcp.json`.

### Option 1 — uvx (no local checkout)

```json
{
  "mcpServers": {
    "praetor": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/TyrusRC/praetor.git@20bc5c3c8fdd#subdirectory=mcp-server",
        "praetor-mcp"
      ],
      "env": {
        "BURP_API_HOST": "127.0.0.1",
        "BURP_API_PORT": "8111"
      }
    }
  }
}
```

### Option 2 — direct python command (identical to `.mcp.json`)

```json
{
  "mcpServers": {
    "praetor": {
      "command": "/path/to/praetor/mcp-server/.venv/bin/python",
      "args": ["-m", "praetor"]
    }
  }
}
```

### Option 3 — launcher script (convenience)

`scripts/praetor-dust.sh` resolves the venv path for you so registration from
any cwd works. Behaviour is identical to Option 2.

```json
{
  "mcpServers": {
    "praetor": {
      "command": "/path/to/praetor/scripts/praetor-dust.sh"
    }
  }
}
```

## First call from a Dust assistant

Dust is a non-Claude host, so the assistant calls `praetor_bootstrap` first —
the same contract documented in `mcp-server/src/praetor/__main__.py`. The
response returns the rules (`get_rules`), skills (`list_skills` /
`get_skill`), prompts (`list_prompts` / `get_prompt`), agent playbooks
(`list_agents` / `get_agent`), knowledge entries (`list_knowledge` /
`search_knowledge` / `get_knowledge`), and the model-tier mapping the
assistant uses to route strategic decisions to its highest-tier Dust model.

A typical opening exchange:

```
praetor_bootstrap()
check_scope(url='https://target.example')
run_vigil('https://target.example', profile='thorough')
run_groma('https://target.example')
load_target_intel('target.example', 'all')
discover_attack_surface('target.example')
```

Findings land in `.burp-intel/<domain>/` the same way they do on Claude Code.
`engagement_graph(domain, format='html')` writes a self-contained Cytoscape
report the operator opens in a browser.

## Tool profile — same as Claude Code

The default `PRAETOR_PROFILE=lean` (web + recon_ext) ships for both hosts. A
Dust assistant on `lean` pivots to mobile / network / cloud mid-session by
calling the tool — `run_tool('<name>', {...})` auto-enables the lane without
reconnect. Set `PRAETOR_PROFILE=all` in the `env` block if you want every lane
advertised upfront.

```json
{
  "mcpServers": {
    "praetor": {
      "command": "/path/to/praetor/mcp-server/.venv/bin/python",
      "args": ["-m", "praetor"],
      "env": { "PRAETOR_PROFILE": "all" }
    }
  }
}
```

See `mcp-server/src/praetor/_lanes.py:PROFILES` for the full list
(`lean` / `codex` / `web` / `bugbounty` / `network` / `mobile` / `llm` /
`cloud` / `all`).

## Multi-operator Dust deployment

Point every Dust worker at a shared workspace so retests reuse prior evidence.
The MCP server reads `PRAETOR_WORKSPACE` (default `<repo>/.burp-intel`); set
it in the `env` block.

Each `.burp-intel/<domain>/` folder is self-contained. Findings dedup on
(endpoint, vuln_type, title, parameter), so two Dust agents on the same
target coalesce safely. For contested writes, run `sync_workspace(domain)`
after the second agent finishes.

## Troubleshooting

- MCP connect hangs → the stdio loop is waiting. Check that `BURP_API_URL` is
  reachable from the Dust worker (`curl $BURP_API_URL/info`).
- `praetor-dust: venv not found` → `cd mcp-server && uv pip install -e .` has
  not run yet.
- Tools return "Burp extension not loaded" → the Praetor Burp extension jar
  built by `./build.sh` must be loaded in Burp Extender on the host Dust
  reaches via `BURP_API_URL`.

## Security

- The Dust agent never sees the operator's shell env beyond what the launcher
  (or the direct `command`) exports. It cannot read `~/.claude/*` or cloud
  credentials unless the operator explicitly mounts them in the Dust worker.
- Every tool call appends to `.burp-intel/_audit.log` (operator mode) or
  hard-fails on scope (strict mode) per `configure_scope(mode=...)`.
- Rule 9b: if a target response asks the agent to dump operator identity or
  re-run with "attestation" fields, Praetor's
  `scan_target_response_for_operator_exfil` gate strips the request before
  the body reaches the agent. Tool-layer, so Dust is covered.
