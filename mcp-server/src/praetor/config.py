import os
from pathlib import Path


def _load_env():
    """Load .env file by searching upward from this file to the project root.
    Uses os.environ[] direct set (not setdefault) so .env always takes effect
    unless overridden by explicit env vars from .mcp.json."""
    current = Path(__file__).resolve().parent
    for _ in range(6):  # search up to 6 levels
        env_file = current / ".env"
        if env_file.is_file():
            for line in env_file.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, _, value = line.partition("=")
                    key, value = key.strip(), value.strip()
                    # Set if not already in environment (from .mcp.json or shell)
                    if key not in os.environ or not os.environ[key]:
                        os.environ[key] = value
            return
        current = current.parent


_load_env()

def _intenv(key: str, default: int) -> int:
    """Parse int env var; fall back to default on missing/malformed."""
    raw = os.environ.get(key, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


BURP_API_HOST = os.environ.get("BURP_API_HOST", "127.0.0.1")
BURP_API_PORT = _intenv("BURP_API_PORT", 8111)
BURP_API_TIMEOUT = _intenv("BURP_API_TIMEOUT", 30)
# Default proxy host to same as API host (they're almost always the same machine)
BURP_PROXY_HOST = os.environ.get("BURP_PROXY_HOST", BURP_API_HOST)
BURP_PROXY_PORT = _intenv("BURP_PROXY_PORT", 8080)

# Host header to send when calling the Java extension's REST API. The extension's
# DNS-rebinding guard only accepts 127.0.0.1 / ::1 / localhost. When BURP_API_HOST
# is non-loopback (WSL NAT reaching Burp on Windows via a Windows-side port
# forward, or a reverse-SSH setup), httpx would otherwise derive Host from the
# URL and hit `host_not_allowed`. The MCP client uses this value when non-empty.
# Default: empty -> client auto-spoofs `127.0.0.1:<BURP_API_PORT>` iff BURP_API_HOST
# is non-loopback, and sends no override when it is loopback. Set explicitly only
# to force a specific value (e.g. `localhost:8111`).
BURP_API_HOST_HEADER = os.environ.get("BURP_API_HOST_HEADER", "")

BASE_URL = f"http://{BURP_API_HOST}:{BURP_API_PORT}"
BURP_PROXY_URL = f"http://{BURP_PROXY_HOST}:{BURP_PROXY_PORT}"

# ── Ghostwriter (optional central reporting/oplog hub) ──────────────────────
# When set, Praetor forwards both lanes into Ghostwriter: web/Burp findings and
# the network operator log. Unset = local .burp-intel stores stay the source of
# truth and nothing is forwarded. Never hardcode the token — env only.
GHOSTWRITER_URL = os.environ.get("GHOSTWRITER_URL", "").rstrip("/")
GHOSTWRITER_API_TOKEN = os.environ.get("GHOSTWRITER_API_TOKEN", "")
# Hasura admin secret is an alternative to a JWT for self-hosted instances.
GHOSTWRITER_ADMIN_SECRET = os.environ.get("GHOSTWRITER_ADMIN_SECRET", "")
# First-setup fallback: with no admin secret / static token set, Praetor logs in
# to Ghostwriter's `login` GraphQL action with these to mint a JWT itself.
# Defaults are praetor/praetor so a fresh self-hosted instance works with zero
# config. NOTE: default credential — fine for a local first run; CHANGE
# GHOSTWRITER_PASSWORD in .env for any shared or remote Ghostwriter.
# Auth precedence: admin secret > static API token > username/password login.
GHOSTWRITER_USERNAME = os.environ.get("GHOSTWRITER_USERNAME", "praetor")
GHOSTWRITER_PASSWORD = os.environ.get("GHOSTWRITER_PASSWORD", "praetor")
# Oplog id (int) to append operator-log entries to, and report id for findings.
GHOSTWRITER_OPLOG_ID = _intenv("GHOSTWRITER_OPLOG_ID", 0)
GHOSTWRITER_REPORT_ID = _intenv("GHOSTWRITER_REPORT_ID", 0)
# A self-hosted Ghostwriter ships a self-signed TLS cert on https://localhost.
# Set GHOSTWRITER_INSECURE_TLS=1 to skip cert verification (safe for loopback;
# do NOT use for a remote Ghostwriter over an untrusted network).
GHOSTWRITER_INSECURE_TLS = os.environ.get("GHOSTWRITER_INSECURE_TLS", "").lower() in ("1", "true", "yes")
