"""Lightweight localhost dashboard for `.burp-intel/<domain>/`.

Replaces the Ghostwriter sync hub with a zero-dependency HTTP view of the
engagement workspace — findings worst-first, operator-log tail, and a link to
the engagement_graph HTML export. Served from a daemon ThreadingHTTPServer on
127.0.0.1 so the MCP stays responsive. One server per domain; re-invocation
restarts it idempotently. Bind host defaults to 127.0.0.1 — never 0.0.0.0.
"""

from __future__ import annotations

import html
import json
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP


# domain -> {"server": ThreadingHTTPServer, "thread": Thread, "url": str, "root": Path}
_SERVERS: dict[str, dict[str, Any]] = {}
_LOCK = threading.Lock()


def _domain_root(domain: str) -> Path:
    # Resolve relative to the current working directory (.burp-intel/<domain>/),
    # matching every other intel tool.
    return Path.cwd() / ".burp-intel" / domain


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _findings_sorted(root: Path) -> list[dict[str, Any]]:
    data = _read_json(root / "findings.json", {"findings": []})
    items = data.get("findings") or []
    items.sort(key=lambda f: (_SEV_ORDER.get(str(f.get("severity", "")).upper(), 9),
                              str(f.get("id", ""))))
    return items


def _oplog_tail(root: Path, n: int = 50) -> list[dict[str, Any]]:
    # Network-lane operator log lives under network/_oplog.jsonl; web-lane
    # actions land in _activity.jsonl. Read both for a combined tail.
    lines: list[str] = []
    for rel in ("network/_oplog.jsonl", "_activity.jsonl"):
        p = root / rel
        if not p.exists():
            continue
        try:
            lines += p.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
    entries: list[dict[str, Any]] = []
    for ln in lines[-n:]:
        ln = ln.strip()
        if not ln:
            continue
        try:
            entries.append(json.loads(ln))
        except json.JSONDecodeError:
            entries.append({"raw": ln})
    return entries


def _render_index(domain: str, root: Path) -> bytes:
    findings = _findings_sorted(root)
    oplog = _oplog_tail(root, 50)
    graph_link = ""
    for name in ("engagement_graph.html", "engagement.html"):
        if (root / name).exists():
            graph_link = name
            break
    out: list[str] = []
    out.append("<!doctype html><html><head><meta charset='utf-8'>")
    out.append(f"<title>Praetor — {html.escape(domain)}</title>")
    out.append("<meta http-equiv='refresh' content='10'>")
    out.append("<style>body{font-family:system-ui,sans-serif;margin:1.5rem;max-width:960px}"
               "table{border-collapse:collapse;width:100%}th,td{padding:4px 8px;border-bottom:1px solid #ddd;text-align:left}"
               "h2{margin-top:2rem}.sev-CRITICAL{color:#b00020}.sev-HIGH{color:#d35400}"
               ".sev-MEDIUM{color:#b8860b}.sev-LOW{color:#555}code{font-size:0.9em}</style>")
    out.append("</head><body>")
    out.append(f"<h1>Praetor — {html.escape(domain)}</h1>")
    if graph_link:
        out.append(f"<p><a href='{html.escape(graph_link)}'>engagement graph</a></p>")
    out.append(f"<h2>Findings ({len(findings)})</h2>")
    if findings:
        out.append("<table><tr><th>id</th><th>sev</th><th>title</th><th>endpoint</th><th>status</th></tr>")
        for f in findings:
            sev = html.escape(str(f.get("severity", "")).upper())
            out.append(
                "<tr>"
                f"<td><code>{html.escape(str(f.get('id', '')))}</code></td>"
                f"<td class='sev-{sev}'>{sev}</td>"
                f"<td>{html.escape(str(f.get('title', '')))}</td>"
                f"<td><code>{html.escape(str(f.get('endpoint', '')))}</code></td>"
                f"<td>{html.escape(str(f.get('status', '')))}</td>"
                "</tr>"
            )
        out.append("</table>")
    else:
        out.append("<p>(no findings yet)</p>")
    out.append(f"<h2>Operator log — last {len(oplog)}</h2>")
    if oplog:
        out.append("<table><tr><th>id / time</th><th>tool</th><th>detail</th></tr>")
        for e in oplog:
            ident = e.get("id") or e.get("ts") or e.get("time") or ""
            tool = e.get("tool") or e.get("name") or ""
            detail = e.get("command") or e.get("description") or e.get("summary") or e.get("raw") or ""
            out.append(
                "<tr>"
                f"<td><code>{html.escape(str(ident))}</code></td>"
                f"<td>{html.escape(str(tool))}</td>"
                f"<td><code>{html.escape(str(detail))[:300]}</code></td>"
                "</tr>"
            )
        out.append("</table>")
    else:
        out.append("<p>(operator log empty)</p>")
    out.append("<p><small>auto-refreshes every 10s</small></p></body></html>")
    return "\n".join(out).encode("utf-8")


def _make_handler(domain: str, root: Path):
    index_bytes_ref: dict[str, bytes] = {}

    class _Handler(SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=str(root), **kw)

        def log_message(self, fmt, *args):  # silence stderr noise
            return

        def do_GET(self):  # noqa: N802
            if self.path in ("/", "/index.html"):
                body = _render_index(domain, root)
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            # Prevent path traversal outside the per-domain root: SimpleHTTPRequestHandler
            # already resolves against `directory=`, but belt-and-braces reject `..`.
            if ".." in self.path:
                self.send_error(403, "forbidden")
                return
            return super().do_GET()

    _Handler._ix = index_bytes_ref  # type: ignore[attr-defined]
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
            dict with the dashboard URL, root path, and status.
        """
        root = _domain_root(domain)
        if not root.exists():
            return {"error": f"no .burp-intel/{domain} yet — run intel first"}
        with _LOCK:
            _stop_locked(domain)  # idempotent restart
            try:
                handler = _make_handler(domain, root)
                srv = ThreadingHTTPServer((host, int(port)), handler)
            except OSError as e:
                return {"error": f"bind failed on {host}:{port}: {e}"}
            thread = threading.Thread(target=srv.serve_forever, name=f"praetor-dash-{domain}",
                                      daemon=True)
            thread.start()
            url = f"http://{host}:{int(port)}/"
            _SERVERS[domain] = {"server": srv, "thread": thread, "url": url, "root": root}
            return {"url": url, "domain": domain, "status": "running", "root": str(root)}

    @mcp.tool()
    async def stop_dashboard(domain: str) -> dict:
        """Stop the dashboard for `domain` if one is running."""
        with _LOCK:
            return _stop_locked(domain)
