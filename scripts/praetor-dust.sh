#!/usr/bin/env bash
# praetor-dust.sh — thin launcher that exposes the Praetor MCP server to the
# Dust agent platform (dust.tt) the same way Claude Code's .mcp.json does.
#
# This is the exact same stdio MCP loop Claude Code uses; the launcher only
# resolves the venv python so a `dust mcp add` from any cwd finds it. If you
# prefer, register the python command directly in Dust — see docs/DUST.md.
#
# USAGE (from the Dust UI or the `dust` CLI):
#   dust mcp add praetor --command /path/to/praetor-dust.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PRAETOR_HOME="${PRAETOR_HOME:-$(cd "$SCRIPT_DIR/.." && pwd)}"
VENV_PY="$PRAETOR_HOME/mcp-server/.venv/bin/python"

if [[ ! -x "$VENV_PY" ]]; then
  echo "praetor-dust: venv not found at $VENV_PY" >&2
  echo "praetor-dust: run 'cd mcp-server && uv pip install -e .' first" >&2
  exit 2
fi

exec "$VENV_PY" -m praetor
