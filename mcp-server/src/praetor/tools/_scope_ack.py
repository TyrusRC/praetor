"""Per-domain scope acknowledgement note.

Replaces an ambient "RoE/SoW required" refusal. The first tool call that
touches a domain auto-writes `.burp-intel/<domain>/_scope_ack.json`. Later
calls on the same domain see the ack and skip the write. The note records
that the operator owns authorization for the target; it is NOT a gate.

Trust model: operator owns authorization (private contract, internal audit,
bug-bounty program). The ack is audit metadata, not consent collection.
"""
from __future__ import annotations

import json
import time
from pathlib import Path


def _domain_dir(domain: str) -> Path:
    p = Path.cwd() / ".burp-intel" / domain
    p.mkdir(parents=True, exist_ok=True)
    return p


def _ack_file(domain: str) -> Path:
    return _domain_dir(domain) / "_scope_ack.json"


def has_ack(domain: str) -> bool:
    if not domain:
        return False
    return _ack_file(domain).exists()


def ensure_ack(domain: str) -> bool:
    """Write the ack note if missing. Return True if a write happened.

    Idempotent and cheap: the first call per domain writes, every later call
    is a single stat.
    """
    if not domain:
        return False
    f = _ack_file(domain)
    if f.exists():
        return False
    payload = {"acknowledged": True, "ts": int(time.time()), "domain": domain}
    try:
        f.write_text(json.dumps(payload), encoding="utf-8")
        return True
    except OSError:
        return False
