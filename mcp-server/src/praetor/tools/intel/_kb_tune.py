"""Self-improving KB proposal loop.

`analyze_kb_gaps` groups confirmed findings by canonical vuln_type. For each
class with 3 or more confirmed findings, it computes the common evidence
shape — a token shared by every finding's response body or evidence text —
and checks whether any matcher in the matching knowledge file already covers
that token. If none does, the class is a stale-matcher and the function
returns a proposal.

Pure function. No side effects. The MCP tool wrapper writes proposals to
`.burp-intel/_kb_proposals/<slug>.json` for operator review.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Iterable

from praetor.tools._vuln_class import canonical

# One finding can supply evidence text under several keys. Keep the set small —
# matcher proposals rely on substrings a Burp matcher can key on at response
# read time.
_EVIDENCE_TEXT_KEYS = (
    "response_body",
    "response_snippet",
    "body",
    "snippet",
    "error_string",
    "marker",
    "proof",
)

# Tokens must be meaningful. Very short tokens match any body; very long ones
# never recur. The window below is what the error-based SQLi, path-traversal
# and template-injection matchers in the shipping KB use.
_MIN_TOKEN_LEN = 5
_MAX_TOKEN_LEN = 80

# Drop common English/HTML noise so the proposed matcher does not fire on
# every page that happens to contain the word "error" or a `<html>` tag.
_STOP_TOKENS = frozenset({
    "error", "errors", "false", "true", "null", "undefined",
    "status", "message", "response", "request", "header", "headers",
    "content", "length", "connection", "server", "accept", "cookie",
    "html", "head", "body", "title", "span", "input", "button",
    "https", "http", "www", "com", "org", "net",
})

_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{4,}")
_MIN_CONFIRMED = 3


def _finding_text(finding: dict) -> str:
    """Join every evidence text field on a finding into one lowercase blob."""
    ev = finding.get("evidence") or {}
    parts: list[str] = []
    for key in _EVIDENCE_TEXT_KEYS:
        val = ev.get(key)
        if isinstance(val, str) and val:
            parts.append(val)
    # The finding itself may carry a top-level marker too.
    for key in ("poc_response", "response_snippet"):
        val = finding.get(key)
        if isinstance(val, str) and val:
            parts.append(val)
    return " ".join(parts).lower()


def _tokens(text: str) -> set[str]:
    """Extract candidate matcher tokens from a text blob."""
    out: set[str] = set()
    for m in _TOKEN_RE.finditer(text):
        tok = m.group(0).lower()
        if len(tok) < _MIN_TOKEN_LEN or len(tok) > _MAX_TOKEN_LEN:
            continue
        if tok in _STOP_TOKENS:
            continue
        out.add(tok)
    return out


def _common_tokens(findings: Iterable[dict]) -> list[str]:
    """Return tokens that appear in every finding, ordered by length desc.

    A token that every finding shares is a candidate matcher. Long tokens
    rank first because a longer substring is a tighter matcher.
    """
    token_sets = [_tokens(_finding_text(f)) for f in findings]
    token_sets = [s for s in token_sets if s]
    if not token_sets:
        return []
    common = set.intersection(*token_sets)
    return sorted(common, key=lambda t: (-len(t), t))


def _common_param(findings: Iterable[dict]) -> str | None:
    """Return the parameter name shared by every finding, else None."""
    params = {(f.get("parameter") or "").strip().lower() for f in findings}
    params.discard("")
    if len(params) == 1:
        return next(iter(params))
    return None


def _kb_file_for(vuln_type: str, kb_dir: Path) -> Path:
    """Map a canonical vuln_type to its knowledge file path."""
    return kb_dir / f"{vuln_type}.json"


def _kb_matcher_words(kb_data: dict) -> set[str]:
    """Flatten every `word` matcher payload in a KB file to a lowercase set."""
    out: set[str] = set()
    contexts = kb_data.get("contexts") or {}
    for ctx in contexts.values():
        if not isinstance(ctx, dict):
            continue
        for probe in ctx.get("probes") or []:
            if not isinstance(probe, dict):
                continue
            for matcher in probe.get("matchers") or []:
                if not isinstance(matcher, dict):
                    continue
                if matcher.get("type") not in ("word", "regex"):
                    continue
                words = matcher.get("words") or matcher.get("patterns") or []
                for w in words:
                    if isinstance(w, str) and w:
                        out.add(w.lower())
    return out


def _kb_covers(token: str, kb_words: set[str]) -> bool:
    """True when any existing KB matcher already keys on this token."""
    for w in kb_words:
        if token in w or w in token:
            return True
    return False


def _proposal_hash(vuln_type: str, token: str) -> str:
    """Deterministic 8-char suffix so the same proposal overwrites in place."""
    raw = f"{vuln_type}|{token}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:8]


def analyze_kb_gaps(findings: list[dict], kb_dir: Path) -> list[dict]:
    """Propose new KB matchers for stale-matcher vuln classes.

    Groups confirmed findings by canonical vuln_type. For each group with
    at least 3 findings, computes the common evidence token set and checks
    the matching knowledge file. Proposes one matcher per class when no
    existing matcher already covers the shared token.

    Args:
        findings: list of finding dicts from `findings.json`.
        kb_dir: path to the knowledge directory.

    Returns:
        List of proposal dicts. Empty when no class has a gap.
    """
    groups: dict[str, list[dict]] = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        if f.get("status") != "confirmed":
            continue
        vt_raw = f.get("vuln_type") or ""
        vt = canonical(vt_raw)
        if not vt:
            continue
        groups.setdefault(vt, []).append(f)

    proposals: list[dict] = []
    for vt, group in groups.items():
        if len(group) < _MIN_CONFIRMED:
            continue

        tokens = _common_tokens(group)
        if not tokens:
            continue

        kb_path = _kb_file_for(vt, kb_dir)
        kb_words: set[str] = set()
        if kb_path.is_file():
            try:
                kb_data = json.loads(kb_path.read_text(encoding="utf-8"))
                kb_words = _kb_matcher_words(kb_data)
            except (OSError, json.JSONDecodeError):
                kb_words = set()

        # Pick the first token the KB does not already cover.
        gap_token: str | None = None
        for t in tokens:
            if not _kb_covers(t, kb_words):
                gap_token = t
                break
        if gap_token is None:
            continue

        source_ids = [f.get("id") for f in group if f.get("id")]
        confidence = min(95, 50 + 10 * len(group))
        common_param = _common_param(group)

        proposal = {
            "vuln_type": vt,
            "matcher_spec": {
                "type": "word",
                "pattern": gap_token,
                "condition": "or",
            },
            "source_findings": source_ids,
            "confidence": confidence,
            "kb_file": kb_path.name,
            "kb_exists": kb_path.is_file(),
            "proposal_id": f"{vt}-{_proposal_hash(vt, gap_token)}",
        }
        if common_param:
            proposal["param_match"] = common_param
        proposals.append(proposal)

    return proposals
