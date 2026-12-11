"""Lightweight localhost dashboard for `.burp-intel/<domain>/`.

Replaces the Ghostwriter sync hub and the BloodHound CE UI with a zero-dep
HTTP view of the engagement workspace:

  /                 dark-theme index — findings worst-first + oplog tail + link
  /graph            BloodHound-style Cytoscape.js attack graph (CDN pinned)
  /graph/data.json  merged nodes/edges (findings + endpoints + AD oplog + assets)
  /findings.json    raw findings store for debugging
  /oplog.jsonl      last 200 operator-log lines
  /health           liveness probe

Served from a daemon ThreadingHTTPServer on 127.0.0.1 so the MCP stays
responsive. One server per domain; re-invocation restarts it idempotently.
Bind host defaults to 127.0.0.1 — never 0.0.0.0.

The reads, graph assembly, panels and HTML pages live in the sibling
`_dashboard_*` modules. This file keeps only the HTTP handler and the MCP tool
surface.
"""

from __future__ import annotations

import json
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from ._dashboard_graph import _build_graph
from ._dashboard_io import (
    _activity_tail_lines,
    _domain_root,
    _oplog_lines,
    _read_json,
)
from ._dashboard_pages import _render_graph_page, _render_index


# domain -> {"server": ThreadingHTTPServer, "thread": Thread, "url": str, "root": Path, "port": int}
_SERVERS: dict[str, dict[str, Any]] = {}
_LOCK = threading.Lock()


def _make_handler(domain: str, root: Path):

    class _Handler(SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=str(root), **kw)

        def log_message(self, fmt, *args):
            return

        def _send(self, body: bytes, ctype: str, status: int = 200) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                self._send(_render_index(domain, root), "text/html; charset=utf-8")
                return
            if path == "/graph":
                self._send(_render_graph_page(domain), "text/html; charset=utf-8")
                return
            if path == "/graph/data.json":
                body = json.dumps(_build_graph(root)).encode("utf-8")
                self._send(body, "application/json")
                return
            if path == "/findings.json":
                data = _read_json(root / "findings.json", {"findings": []})
                self._send(json.dumps(data).encode("utf-8"), "application/json")
                return
            if path == "/oplog.jsonl":
                tail = _oplog_lines(root)[-200:]
                body = ("\n".join(tail) + ("\n" if tail else "")).encode("utf-8")
                self._send(body, "application/x-ndjson")
                return
            if path == "/activity-tail":
                # Query param `domain` is advisory; this handler is bound to one
                # domain root already. Allows the client to pass it for symmetry.
                tail = _activity_tail_lines(root, 20)
                self._send(("\n".join(tail)).encode("utf-8"),
                           "text/plain; charset=utf-8")
                return
            if path == "/health":
                entry = _SERVERS.get(domain, {})
                body = json.dumps({
                    "ok": True,
                    "domain": domain,
                    "port": entry.get("port", 0),
                }).encode("utf-8")
                self._send(body, "application/json")
                return
            if ".." in path:
                self.send_error(403, "forbidden")
                return
            return super().do_GET()

    return _Handler


def _stop_locked(domain: str) -> dict[str, Any]:
    entry = _SERVERS.pop(domain, None)
    if not entry:
        return {"status": "stopped", "domain": domain, "note": "not running"}
    try:
        entry["server"].shutdown()
        entry["server"].server_close()
    except OSError as e:
        return {"status": "error", "domain": domain, "error": str(e)}
    return {"status": "stopped", "domain": domain}


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def serve_dashboard(domain: str, port: int = 9090,
                              host: str = "127.0.0.1") -> dict:
        """Start a localhost HTTP dashboard for `.burp-intel/<domain>/`.

        Args:
            domain: engagement key.
            port: TCP port (default 9090).
            host: bind address; defaults to 127.0.0.1. Override only when you
                have an explicit reason — never bind 0.0.0.0 on an engagement.

        Returns:
            dict with the dashboard URL, root path, and status. Routes:
            `/` index, `/graph` Cytoscape.js attack graph, `/graph/data.json`
            merged nodes/edges, `/findings.json`, `/oplog.jsonl` (tail 200),
            `/health`.
        """
        root = _domain_root(domain)
        if not root.exists():
            return {"error": f"no .burp-intel/{domain} yet — run intel first"}
        with _LOCK:
            _stop_locked(domain)
            try:
                handler = _make_handler(domain, root)
                srv = ThreadingHTTPServer((host, int(port)), handler)
            except OSError as exc:
                return {"error": f"bind failed on {host}:{port}: {exc}"}
            thread = threading.Thread(target=srv.serve_forever,
                                      name=f"praetor-dash-{domain}", daemon=True)
            thread.start()
            url = f"http://{host}:{int(port)}/"
            _SERVERS[domain] = {"server": srv, "thread": thread, "url": url,
                                "root": root, "port": int(port)}
            return {"url": url, "domain": domain, "status": "running",
                    "root": str(root), "graph": f"{url}graph"}

    @mcp.tool()
    async def stop_dashboard(domain: str) -> dict:
        """Stop the dashboard for `domain` if one is running."""
        with _LOCK:
            return _stop_locked(domain)

    @mcp.tool()
    async def get_integration_urls(domain: str) -> dict:
        """One-call directory of the operator-facing URLs and files for a domain.

        Resolves the running `serve_dashboard` URL (if any), the static
        engagement-graph HTML, the latest report, and the raw stores
        (findings.json / oplog). Avoids five separate path lookups mid-session.
        """
        root = _domain_root(domain)
        if not root.exists():
            return {"error": f"no .burp-intel/{domain} yet — run intel first"}
        with _LOCK:
            live = _SERVERS.get(domain, {})
        reports = sorted((root / "reports").glob("*.html")) \
            if (root / "reports").exists() else []
        graphs = sorted(root.glob("engagement_graph*.html"))
        return {
            "domain": domain,
            "root": str(root),
            "dashboard": {"url": live.get("url"), "running": bool(live),
                          "graph": (live.get("url") + "graph") if live else None},
            "static_graph": str(graphs[-1]) if graphs else None,
            "latest_report": str(reports[-1]) if reports else None,
            "findings_json": str(root / "findings.json"),
            "operator_log": str(root / "_activity.jsonl"),
        }
