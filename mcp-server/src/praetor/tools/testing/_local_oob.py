"""Self-hosted OOB fallback — local HTTP interaction log server.

Used when Burp Collaborator is not available (Community edition, offline lab,
isolated network). The operator points payloads at ``http://<host>:<port>/<id>``
and this server logs the hit.

Scope:
  - HTTP only. No DNS listener — DNS is out of scope for this helper.
  - Non-blocking. Runs a ``ThreadingHTTPServer`` on a background daemon thread.
  - In-memory buffer only. No disk persistence.
  - Not for external exposure by default. Bind to ``127.0.0.1`` unless the
    operator chose an outbound interface.
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class _Handler(BaseHTTPRequestHandler):
    # Silence default stderr access log.
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _record(self) -> None:
        server: LocalOobServer = self.server._oob  # type: ignore[attr-defined]
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        body = b""
        if length > 0:
            try:
                body = self.rfile.read(min(length, server.max_body_bytes))
            except OSError:
                body = b""

        # Path shape: /<payload_id>/<rest>.
        raw_path = self.path or "/"
        stripped = raw_path.lstrip("/")
        payload_id = ""
        rest = ""
        if "?" in stripped:
            path_part, query = stripped.split("?", 1)
        else:
            path_part, query = stripped, ""
        if "/" in path_part:
            payload_id, rest = path_part.split("/", 1)
        else:
            payload_id = path_part

        # Best-effort decode of the body for log readability; raw bytes are
        # kept as hex when they are not valid UTF-8.
        try:
            body_text = body.decode("utf-8")
            body_encoding = "utf-8"
        except UnicodeDecodeError:
            body_text = body.hex()
            body_encoding = "hex"

        entry = {
            "id": server._next_id(),
            "ts": time.time(),
            "method": self.command,
            "path": raw_path,
            "payload_id": payload_id,
            "rest": rest,
            "query": query,
            "headers": {k: v for k, v in self.headers.items()},
            "host_header": self.headers.get("Host", ""),
            "remote_addr": self.client_address[0] if self.client_address else "",
            "body": body_text,
            "body_encoding": body_encoding,
            "body_len": len(body),
        }
        server._append(entry)

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def do_GET(self) -> None:
        self._record()

    def do_POST(self) -> None:
        self._record()

    def do_PUT(self) -> None:
        self._record()

    def do_DELETE(self) -> None:
        self._record()

    def do_HEAD(self) -> None:
        self._record()


class LocalOobServer:
    """Thread-safe local OOB HTTP logger.

    Methods:
      - ``start()`` — bind and start the background thread.
      - ``stop(timeout=2.0)`` — shut down the server and join the thread.
      - ``get_interactions(payload_id=None)`` — return captured hits, newest
        first; filter by ``payload_id`` when supplied.
      - ``url(payload_id)`` — convenience; return the callback URL.

    Not blocking. The constructor does nothing until ``start()`` is called.
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 0,
                 max_body_bytes: int = 65536, max_entries: int = 1000) -> None:
        self.host = host
        self.port = port
        self.max_body_bytes = max_body_bytes
        self.max_entries = max_entries
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._entries: list[dict] = []
        self._counter = 0
        self._started_at: float | None = None

    @property
    def running(self) -> bool:
        return self._server is not None and self._thread is not None and self._thread.is_alive()

    def _next_id(self) -> int:
        with self._lock:
            self._counter += 1
            return self._counter

    def _append(self, entry: dict) -> None:
        with self._lock:
            self._entries.append(entry)
            if len(self._entries) > self.max_entries:
                # Drop oldest, keep newest.
                drop = len(self._entries) - self.max_entries
                del self._entries[:drop]

    def start(self) -> dict:
        if self.running:
            return {"status": "already_running", "host": self.host,
                    "port": self.port, "url_base": self.url_base()}
        server = ThreadingHTTPServer((self.host, self.port), _Handler)
        # Expose self so the handler can record hits.
        server._oob = self  # type: ignore[attr-defined]
        # Resolve the actual port when the operator passed 0.
        self.port = server.server_address[1]
        self._server = server

        def _serve() -> None:
            try:
                server.serve_forever(poll_interval=0.1)
            except Exception:  # noqa: BLE001
                pass

        thread = threading.Thread(target=_serve, name="praetor-local-oob", daemon=True)
        thread.start()
        self._thread = thread
        self._started_at = time.time()
        return {"status": "started", "host": self.host, "port": self.port,
                "url_base": self.url_base()}

    def stop(self, timeout: float = 2.0) -> dict:
        if not self.running:
            return {"status": "not_running"}
        assert self._server is not None
        assert self._thread is not None
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=timeout)
        self._server = None
        self._thread = None
        return {"status": "stopped"}

    def get_interactions(self, payload_id: str | None = None) -> list[dict]:
        with self._lock:
            rows = list(self._entries)
        if payload_id:
            rows = [r for r in rows if r.get("payload_id") == payload_id]
        # Newest first.
        rows.sort(key=lambda r: r.get("ts", 0), reverse=True)
        return rows

    def url_base(self) -> str:
        return f"http://{self.host}:{self.port}"

    def url(self, payload_id: str) -> str:
        return f"{self.url_base()}/{payload_id}"

    def status(self) -> dict:
        with self._lock:
            count = len(self._entries)
        return {
            "running": self.running,
            "host": self.host,
            "port": self.port,
            "url_base": self.url_base(),
            "interactions": count,
            "started_at": self._started_at,
        }


# Serialisation helper so tool wrappers return JSON-safe dicts.
def entries_as_json(entries: list[dict]) -> str:
    return json.dumps(entries, indent=2, sort_keys=False)
