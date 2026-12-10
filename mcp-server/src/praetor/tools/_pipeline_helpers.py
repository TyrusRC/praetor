"""Server-side composition helpers for `run_pipeline` / `batch_call`.

Split out of `pipeline_tool.py` to keep that file focused on the MCP tool
surface (`register(mcp)` and the four `@mcp.tool()` definitions). Nothing
here is public — every name starts with an underscore — but each helper is
imported by the pipeline tool register block.

Content:
- Constants and the denied-pair chain policy.
- JSON-path extraction (``$prev:$.path``, ``$step.N:$.path``) with wildcards.
- Reference substitution (``$prev``, ``$step.N``).
- Tool lookup across the active registry, lane-hidden, and RAG-hidden sets.
- Simple condition evaluation for ``when`` clauses.
- Audit and single-step executor.
"""

from __future__ import annotations

import json
import pathlib
import re
from datetime import datetime, timezone

from mcp.server.fastmcp import Context, FastMCP

from praetor import _lanes, _tool_rag

_MAX_STEP_CHARS = 50_000
_MAX_STEPS = 30
_MAX_BATCH = 15
_PARALLEL_CONCURRENCY = 6

_DENIED_PAIRS: set[tuple[str, str]] = {
    ("extract_js_secrets", "curl_request"),
    ("extract_js_secrets", "send_raw_request"),
    ("extract_js_secrets", "session_request"),
    ("list_credentials", "curl_request"),
    ("list_credentials", "send_raw_request"),
    ("get_secret", "curl_request"),
    ("get_secret", "send_raw_request"),
    ("get_secret", "session_request"),
}


def _check_chain_policy(steps: list[dict]) -> str | None:
    """Return an error string if the pipeline contains a denied tool pair."""
    flat: list[str] = []
    for step in steps:
        if "parallel" in step and isinstance(step["parallel"], list):
            for sub in step["parallel"]:
                flat.append((sub.get("tool") or "").strip())
        else:
            flat.append((step.get("tool") or "").strip())
    for i in range(len(flat) - 1):
        if (flat[i], flat[i + 1]) in _DENIED_PAIRS:
            return (f"denied tool pair ({flat[i]} -> {flat[i+1]}). "
                    "This combination risks data exfiltration through the pipeline. "
                    "Run these tools separately with operator review between them.")
    return None


def _audit_step(tool_name: str, step_idx: int, ok: bool, chars: int = 0,
                error: str = "") -> None:
    """Append a per-step audit entry to the pipeline audit log (MCP10)."""
    try:
        log_dir = pathlib.Path.home() / ".burp-intel" / "_pipeline_audit"
        log_dir.mkdir(parents=True, exist_ok=True)
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "tool": tool_name, "step": step_idx, "ok": ok, "chars": chars,
        }
        if error:
            entry["error"] = error[:500]
        with open(log_dir / "steps.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass


def _result_to_str(result: object) -> str:
    if isinstance(result, str):
        return result
    if isinstance(result, (dict, list)):
        return json.dumps(result, ensure_ascii=False, indent=None)
    return str(result)


def _truncate(text: str, limit: int = _MAX_STEP_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n--- TRUNCATED at {limit} chars ---"


def _extract_jsonpath(data: str, path: str) -> str:
    """Extract a value from a JSON string using a simple JSON-path expression.

    Returns the extracted value as a JSON string, or the original data if
    extraction fails (graceful degradation).
    """
    if not path or not path.startswith("$."):
        return data
    try:
        obj = json.loads(data)
    except (json.JSONDecodeError, TypeError):
        return data

    parts = _parse_path_parts(path[2:])
    try:
        result = _walk(obj, parts)
    except (KeyError, IndexError, TypeError):
        return data
    if isinstance(result, str):
        return result
    return json.dumps(result, ensure_ascii=False)


def _parse_path_parts(path: str) -> list[str | int | None]:
    """Split 'key.nested[0].arr[*].field' into tokens.

    Returns list of: str (key), int (index), None (wildcard [*]).
    """
    parts: list[str | int | None] = []
    for segment in re.split(r"\.(?![^[]*\])", path):
        if not segment:
            continue
        m = re.match(r"^([^[]+)(?:\[(.+?)\])?$", segment)
        if m:
            parts.append(m.group(1))
            if m.group(2) is not None:
                idx_str = m.group(2)
                if idx_str == "*":
                    parts.append(None)
                else:
                    parts.append(int(idx_str))
        else:
            parts.append(segment)
    return parts


def _walk(obj: object, parts: list) -> object:
    """Walk an object by path parts. None = wildcard collect."""
    for part in parts:
        if part is None:
            if not isinstance(obj, list):
                raise TypeError("wildcard on non-list")
            remaining = parts[parts.index(part) + 1:]
            return [_walk(item, remaining) for item in obj]
        elif isinstance(part, int):
            obj = obj[part]
        else:
            obj = obj[part]
    return obj


_REF_PATTERN = re.compile(
    r"\$(?:"
    r"prev(?::(\$\.[^\s}]+))?"
    r"|step\.(\d+)(?::(\$\.[^\s}]+))?"
    r")"
)


def _substitute_refs(value: object, results: list[str]) -> object:
    """Replace $prev, $step.N, $prev:$.path, $step.N:$.path in strings."""
    if isinstance(value, str):
        def _replace(m: re.Match) -> str:
            prev_path = m.group(1)
            step_idx_s = m.group(2)
            step_path = m.group(3)
            if step_idx_s is not None:
                idx = int(step_idx_s)
                if 0 <= idx < len(results):
                    base = results[idx]
                    return _extract_jsonpath(base, step_path) if step_path else base
                return m.group(0)
            if results:
                base = results[-1]
                return _extract_jsonpath(base, prev_path) if prev_path else base
            return m.group(0)
        return _REF_PATTERN.sub(_replace, value)
    if isinstance(value, dict):
        return {k: _substitute_refs(v, results) for k, v in value.items()}
    if isinstance(value, list):
        return [_substitute_refs(v, results) for v in value]
    return value


def _lookup_tool(mcp: FastMCP, name: str):
    tm = mcp._tool_manager
    return (
        tm._tools.get(name)
        or _lanes.HIDDEN.get(name)
        or _tool_rag.HIDDEN_BY_RAG.get(name)
    )


def _eval_condition(condition: str, results: list[str]) -> bool:
    """Evaluate a simple condition against pipeline results.

    Supported forms:
      "$prev contains '<text>'"
      "$prev not_contains '<text>'"
      "$step.N contains '<text>'"
      "$prev.ok == true"
      "$prev.status_code == 200"
    """
    if not condition:
        return True
    resolved = _substitute_refs(condition, results)
    if " contains " in resolved:
        parts = resolved.split(" contains ", 1)
        needle = parts[1].strip().strip("'\"")
        return needle in parts[0]
    if " not_contains " in resolved:
        parts = resolved.split(" not_contains ", 1)
        needle = parts[1].strip().strip("'\"")
        return needle not in parts[0]
    if " == " in resolved:
        parts = resolved.split(" == ", 1)
        return parts[0].strip() == parts[1].strip()
    if " != " in resolved:
        parts = resolved.split(" != ", 1)
        return parts[0].strip() != parts[1].strip()
    return True


async def _run_one(
    mcp: FastMCP, tool_name: str, raw_args: dict,
    results: list[str], step_idx: int, ctx: Context | None,
) -> tuple[str, dict]:
    """Execute one tool call. Returns (result_text, meta_dict)."""
    tool = _lookup_tool(mcp, tool_name)
    if tool is None:
        err = f"step {step_idx}: unknown tool {tool_name!r}"
        _audit_step(tool_name, step_idx, ok=False, error=err)
        return f"ERROR: {err}", {"tool": tool_name, "ok": False, "error": err}

    resolved_args = _substitute_refs(raw_args, results)
    if not isinstance(resolved_args, dict):
        resolved_args = {}

    try:
        raw_result = await tool.run(resolved_args, context=ctx)
        text = _truncate(_result_to_str(raw_result))
        meta = {"tool": tool_name, "ok": True, "chars": len(text)}
        _audit_step(tool_name, step_idx, ok=True, chars=len(text))
        return text, meta
    except Exception as exc:
        err = f"step {step_idx} ({tool_name}): {exc}"
        _audit_step(tool_name, step_idx, ok=False, error=str(exc))
        return f"ERROR: {err}", {"tool": tool_name, "ok": False, "error": str(exc)}


__all__ = [
    "_DENIED_PAIRS",
    "_MAX_BATCH",
    "_MAX_STEPS",
    "_MAX_STEP_CHARS",
    "_PARALLEL_CONCURRENCY",
    "_REF_PATTERN",
    "_audit_step",
    "_check_chain_policy",
    "_eval_condition",
    "_extract_jsonpath",
    "_lookup_tool",
    "_parse_path_parts",
    "_result_to_str",
    "_run_one",
    "_substitute_refs",
    "_truncate",
    "_walk",
]
