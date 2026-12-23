# MCP client configs for Praetor

Ready-to-copy configs that register the Praetor MCP server with each host. Praetor's
server is **stdio**, so every host runs the *same* launch command — only the file
format and the wrapping key differ. These examples use the portable, no-clone
command:

```
uvx --from "git+https://github.com/TyrusRC/praetor.git@20bc5c3c8fdd#subdirectory=mcp-server" praetor-mcp
```

## Which file goes where

| File | Copy into | Merge under |
|---|---|---|
| `claude-code.mcp.json` | project `.mcp.json`, or `~/.claude.json` (user scope) | `mcpServers` |
| `claude-desktop.json` | `claude_desktop_config.json` [1] | `mcpServers` |
| `codex-config.toml` | `~/.codex/config.toml` (or project `.codex/config.toml`) | `[mcp_servers.praetor]` |
| `gemini-settings.json` | `~/.gemini/settings.json` (or project `.gemini/settings.json`) | `mcpServers` |
| `antigravity-mcp_config.json` | `~/.gemini/config/mcp_config.json` [2] | `mcpServers` |
| `cursor.mcp.json` | project `.cursor/mcp.json` (or `~/.cursor/mcp.json`) | `mcpServers` |
| `windsurf-mcp_config.json` | `~/.codeium/windsurf/mcp_config.json` | `mcpServers` |
| `vscode.mcp.json` | project `.vscode/mcp.json` | `servers` [3] |
| `deepseek-harness-cordis.yml` | dsh `cordis.yml` (the `plugins:` list) | a `@deepseek-ai/dsh-mcp-client` row [4] |

[1] Claude Desktop config path: macOS `~/Library/Application Support/Claude/claude_desktop_config.json`,
    Windows `%APPDATA%\Claude\claude_desktop_config.json`.
[2] Antigravity (IDE + CLI) shares this file with Gemini CLI. Open it from the agent
    panel: `…` → *Manage MCP Servers* → *View raw config*. It uses standard
    `command`/`args`/`env` for a stdio server like Praetor (`serverUrl` is only for
    remote HTTP servers).
[3] VS Code (Copilot agent mode) wraps servers under `servers`, not `mcpServers`, and
    each entry carries `"type": "stdio"`. `code --add-mcp` also works.
[4] DeepSeek Harness (dsh) bridges MCP through its `@deepseek-ai/dsh-mcp-client`
    plugin; tools appear as `mcp__praetor__<tool>`. dsh bridges MCP **Tools** only
    (Resources/Prompts deferred) — reach the rules/skills/agents via the tool bridge,
    starting with `praetor_bootstrap` (then `get_rules` / `get_skill` / `get_agent`).
    Full walkthrough (+ pentest system-prompt, running alongside dsh-pentest):
    [`deepseek-harness.md`](deepseek-harness.md).
If the target file already has a config block, merge the `praetor` entry in rather
than overwriting the whole file.

## Dust (dust.tt) — not supported yet

Dust has no file-based config like the hosts above. Its web UI only adds a
*remote* MCP server (a public HTTPS URL, picked under Tools > Add tools > Add
MCP server), and there is no `dust` CLI subcommand for registering one either.
Praetor's server only speaks stdio today, so there is currently no way to
register it with Dust. See [`docs/DUST.md`](../../docs/DUST.md) for what
adding that transport would take.

## Prefer a one-liner?

Hosts with an `mcp add` command:

```sh
claude mcp add praetor -- uvx --from "git+https://github.com/TyrusRC/praetor.git@20bc5c3c8fdd#subdirectory=mcp-server" praetor-mcp
codex  mcp add praetor -- uvx --from "git+https://github.com/TyrusRC/praetor.git@20bc5c3c8fdd#subdirectory=mcp-server" praetor-mcp
# vigil is a Go binary on PATH, so its launch command is just `vigil mcp`:
claude mcp add vigil -- vigil mcp
codex  mcp add vigil -- vigil mcp
```

## Things that apply to every host

- **The Burp extension JAR must be loaded in Burp separately** — the client only starts
  the Python server; it does not touch Burp. Build it with `./build.sh` and add it via
  Burp → Extensions → Add → Java.
- The `env` block is **optional**. Defaults are `127.0.0.1:8111`; keep it only if Burp
  runs elsewhere (WSL-NAT / remote — set `BURP_API_HOST` to the Windows-host IP). Full
  variable list: see the root README's *Environment Variables*.
- **Non-Claude hosts: call `praetor_bootstrap()` first.** Claude Code auto-loads Praetor's
  rules, project CLAUDE.md, skills, prompts, and agent playbooks from disk; every other host
  (dsh, Codex, Gemini, Cursor, Windsurf, …) reaches them as **tools** instead.
  `praetor_bootstrap()` returns the session-start flow + the model-tier mapping and points to
  `get_rules` (`hunting` / `engineering` / `project` — the last is the project CLAUDE.md),
  `list_skills`/`get_skill`, `list_prompts`/`get_prompt` (one-call launchers), and
  `list_agents`/`get_agent` — the same operating context Claude Code loads natively. Safety
  Rules 5–9 and the save-finding pipeline are tool-layer enforced, so they apply on every host
  regardless of what is loaded. A host that spawns its own sub-agents (e.g. dsh) gives each one
  a playbook with `get_agent(<name>)` and maps its `tier` (strategic / standard / fast) to the
  nearest local model, exactly as Claude Code dispatches them.

## Mobile engine — centurion (companion server)

Praetor's native `mobile_*` lane (Burp-routed, operator-log-backed) is the core. For
the full OWASP MASTG toolset — iOS binary static (class-dump / otool / ldid /
frida-ios-dump), Android apkid / apkleaks / apksigner, and drozer / objection — load
[`centurion`](https://github.com/TyrusRC/centurion) as a **companion MCP server**
alongside praetor (its tools appear under `mcp__centurion__*`). `setup.sh` / `setup.ps1`
install it from git; `claude-code.mcp.json` shows both servers in one `mcpServers` block.
Add the same `centurion` entry to any other host's config the same way you add praetor.

## Web engine — vigil (companion server)

Praetor's default web-scan engine is [vigil](https://github.com/TyrusRC/vigil). The
`run_vigil` tool already shells out to the `vigil` CLI, but registering vigil as its own
MCP server lets the agent drive scans **directly** — `scan_start`, `scan_status`,
`scan_findings`, `scan_report`, `compliance_assess`, `target_scan`, `list_profiles`,
`config_defaults` and more (its tools appear under `mcp__vigil__*`). Unlike praetor and
centurion, vigil is a **Go binary**, so there is no `uvx` launch — install it with
`go install github.com/TyrusRC/vigil/cmd/vigil@latest` (or via `setup.sh`) and the launch
command is simply `vigil mcp`. Every config in this folder includes the `vigil` entry
alongside `praetor`; add it to any other host the same way.

- **In-memory by default.** `vigil mcp` keeps scan jobs in memory for the session. To
  persist them across restarts — and to **share scan state with a running `vigil web`**
  console — add `--state-file <path>` (e.g. `args: ["mcp", "--state-file", "<path>"]`),
  pointing both at the same file. vigil creates the parent directory itself.
- **No Burp dependency.** vigil scans over its own HTTP engine, so it needs none of the
  `BURP_API_*` env that praetor uses.
