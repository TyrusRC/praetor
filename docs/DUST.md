# Praetor on Dust (dust.tt) — not supported yet

This used to describe a `dust mcp add praetor --command ...` flow identical
to Claude Code's `.mcp.json`. That flow does not exist. Verified against the
official docs (docs.dust.tt/reference/cli, docs.dust.tt/docs/mcp,
docs.dust.tt/docs/remote-mcp-server) on 2026-12-23:

- The `dust` CLI (npm `@dust-tt/dust-cli`) has `login`, `status`, `logout`,
  `chat`, `conversations`, `cache:clear`, `skill:init`, `help`. None of it
  registers an MCP server.
- Adding a custom MCP server to a Dust workspace is a **web-UI-only** flow:
  *Tools > Add tools > Add MCP server*. It takes a **public HTTPS URL**, not
  a local command. Auth on that form is Automatic (OAuth), Bearer token, or
  Static OAuth — there is no "paste a stdio command" option.
- Separately, "Dust MCP server" (docs.dust.tt/docs/dust-mcp-server) is the
  *other* direction — Dust exposing its own agents at `https://dust.tt/mcp`
  for clients like Claude Code to call. Not what this page is about.

Praetor's MCP server (`mcp-server/src/praetor/__main__.py`) only runs
`mcp.run(transport="stdio")`. A stdio process has no URL, so Dust's web UI
has nothing to add it by. **There is currently no supported way to register
Praetor with a Dust assistant.**

## What it would take

The underlying SDK (`mcp==1.27.0`, `FastMCP`) already supports
`transport="streamable-http"` — the gap is real but not large:

1. A `streamable-http` launch mode (new entry point or an env-var switch in
   `__main__.py`), bound to `127.0.0.1` by default like every other Praetor
   listener.
2. A bearer-token check in front of it. `FastMCP`'s built-in `token_verifier`
   requires full OAuth `AuthSettings` (issuer URL, protected-resource
   metadata per RFC 9728) — heavier than Dust's plain "Bearer token" option
   needs. A thin ASGI middleware checking a static `Authorization: Bearer
   <token>` header against an env var (e.g. `PRAETOR_DUST_TOKEN`) is enough
   and matches what Dust's form actually sends.
3. A way to get a public HTTPS URL to that local port without opening an
   inbound firewall port — a tunnel (Cloudflare Tunnel, ngrok) the operator
   runs themselves, or a VM the operator deploys to and controls.
4. Updating `transport_security`/`allowed_hosts` — `FastMCP` auto-restricts
   `allowed_hosts`/`allowed_origins` to localhost when bound to
   `127.0.0.1`; the tunnel's public hostname needs adding explicitly or every
   request 403s on the DNS-rebinding guard.

None of this is built. Exposing an authorized-pentest tool with real
exploitation capability to a public URL is a real change to its threat
model (today everything is stdio/loopback-only, enforced in
`burp-extension/.../BaseHandler.java` and this server alike) — worth a
deliberate decision, not a default-on flag, whenever this is picked back up.

## If you want Dust today

Use the `dust chat` CLI or the Dust web chat as a separate assistant, and run
Praetor through Claude Code / another stdio-capable host as usual. There is
no bridge between the two today.
