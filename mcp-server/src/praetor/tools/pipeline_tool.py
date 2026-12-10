"""run_pipeline / batch_call / describe_tools — server-side tool composition.

Inspired by Cloudflare Code Mode: the model composes tool calls into a
server-side program instead of making N round trips. Only the requested
results enter context; intermediate outputs stay server-side.

Three composition primitives:
  run_pipeline — sequential steps with result forwarding, parallel groups,
                 conditionals, and for-each loops.
  batch_call   — independent parallel calls in one round trip (no chaining).
  describe_tools — batch schema lazy-loading.
"""

from __future__ import annotations

import asyncio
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

# --- Chain policy: dangerous tool-pair sequences (MCP07) ---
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


# ── JSON-path extraction ────────────────────────────────────────────────────
# Supports: $.key, $.key.nested, $.arr[0], $.arr[*].field (collect all)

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


# ── Reference substitution ──────────────────────────────────────────────────

_REF_PATTERN = re.compile(
    r"\$(?:"
    r"prev(?::(\$\.[^\s}]+))?"       # $prev or $prev:$.json.path
    r"|step\.(\d+)(?::(\$\.[^\s}]+))?"  # $step.N or $step.N:$.json.path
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


# ── Conditional evaluation ──────────────────────────────────────────────────

def _eval_condition(condition: str, results: list[str]) -> bool:
    """Evaluate a simple condition against pipeline results.

    Supported forms:
      "$prev contains '<text>'"
      "$prev not_contains '<text>'"
      "$step.N contains '<text>'"
      "$prev.ok == true"  (JSON boolean)
      "$prev.status_code == 200"  (JSON number)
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


# ── Single step executor ────────────────────────────────────────────────────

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


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def run_pipeline(
        steps: list[dict],
        return_all: bool = False,
        stop_on_error: bool = True,
        ctx: Context = None,
    ) -> str:
        """Execute a sequence of tool calls server-side in one round trip.

        Cuts N tool calls to 1. Inspired by Cloudflare Code Mode: composition,
        branching, and result forwarding stay server-side so intermediate
        outputs never inflate the model's context.

        Step types:
          Sequential: {"tool": "<name>", "args": {}}
          Parallel:   {"parallel": [{"tool": "a", "args": {}}, {"tool": "b"}]}
          Conditional: {"tool": "a", "args": {}, "if": "$prev contains 'vuln'"}
          For-each:   {"for_each": "$step.0:$.endpoints[*].url", "tool": "a",
                       "args": {"url": "$item"}}

        Result forwarding (string substitution in args):
          $prev                 — full text of the previous step's result
          $step.0, $step.1      — result of step N (0-indexed)
          $prev:$.key.path      — JSON-path extraction from $prev
          $step.0:$.items[0].id — JSON-path extraction from step 0
          $item                 — current item in a for_each loop

        Common pipelines (token savings shown):
          Recon (3 calls → 1):
            [{"tool":"load_target_intel","args":{"domain":"x","field":"all"}},
             {"tool":"discover_attack_surface","args":{"domain":"x"}},
             {"tool":"auto_probe","args":{"domain":"x"}}]

          Verify (4 calls → 1):
            [{"tool":"get_request_detail","args":{"index":5}},
             {"tool":"resend_with_modification","args":{"index":5}},
             {"tool":"assess_finding","args":{"proxy_history_index":"$prev:$.proxy_history_index"}},
             {"tool":"save_finding","args":{"domain":"x"}}]

          Parallel extract (N calls → 1):
            [{"parallel":[
               {"tool":"extract_js_secrets","args":{"index":10}},
               {"tool":"extract_links","args":{"index":10}},
               {"tool":"extract_api_endpoints","args":{"index":10}}
             ]}]

        Args:
            steps: ordered list of step dicts. Max 30 steps.
            return_all: return every step's result (default: last only).
            stop_on_error: halt on first failure (default True).
        """
        if not steps:
            return json.dumps({"error": "empty pipeline"})
        if len(steps) > _MAX_STEPS:
            return json.dumps({"error": f"max {_MAX_STEPS} steps per pipeline"})

        chain_err = _check_chain_policy(steps)
        if chain_err:
            return json.dumps({"error": chain_err})

        results: list[str] = []
        step_meta: list[dict] = []

        for i, step in enumerate(steps):
            # --- Conditional gate ---
            condition = step.get("if")
            if condition and not _eval_condition(condition, results):
                results.append("")
                step_meta.append({"tool": step.get("tool", "skip"),
                                  "ok": True, "skipped": True})
                continue

            # --- Parallel group ---
            if "parallel" in step and isinstance(step["parallel"], list):
                sub_steps = step["parallel"]
                if len(sub_steps) > _MAX_BATCH:
                    sub_steps = sub_steps[:_MAX_BATCH]
                sem = asyncio.Semaphore(_PARALLEL_CONCURRENCY)

                async def _run_sub(s: dict, idx: int) -> tuple[str, dict]:
                    async with sem:
                        return await _run_one(
                            mcp, s.get("tool", ""), s.get("args", {}),
                            results, idx, ctx,
                        )

                pairs = await asyncio.gather(
                    *(_run_sub(s, i) for s in sub_steps)
                )
                sub_results = [p[0] for p in pairs]
                sub_metas = [p[1] for p in pairs]
                merged = json.dumps(
                    {"parallel_results": sub_results}, ensure_ascii=False,
                )
                results.append(_truncate(merged))
                step_meta.append({
                    "parallel": sub_metas, "ok": all(m["ok"] for m in sub_metas),
                })
                if stop_on_error and not all(m["ok"] for m in sub_metas):
                    return json.dumps({
                        "error": f"step {i}: parallel group had failures",
                        "completed": i + 1,
                        "results": results if return_all else [],
                        "steps": step_meta,
                    })
                continue

            # --- For-each loop ---
            for_each = step.get("for_each")
            if for_each:
                items_str = _substitute_refs(for_each, results)
                try:
                    items = json.loads(items_str)
                    if not isinstance(items, list):
                        items = [items]
                except (json.JSONDecodeError, TypeError):
                    items = [s.strip() for s in items_str.split(",") if s.strip()]
                items = items[:_MAX_BATCH]
                loop_results: list[str] = []
                loop_metas: list[dict] = []
                for item in items:
                    item_str = item if isinstance(item, str) else json.dumps(item)
                    raw_args = step.get("args") or {}
                    resolved = _substitute_refs(raw_args, results)
                    if isinstance(resolved, dict):
                        resolved = json.loads(
                            json.dumps(resolved).replace("$item", item_str)
                        )
                    text, meta = await _run_one(
                        mcp, step.get("tool", ""), resolved, results, i, ctx,
                    )
                    loop_results.append(text)
                    loop_metas.append(meta)
                    if stop_on_error and not meta["ok"]:
                        break
                merged = json.dumps(
                    {"loop_results": loop_results}, ensure_ascii=False,
                )
                results.append(_truncate(merged))
                step_meta.append({
                    "for_each": len(items), "results": loop_metas,
                    "ok": all(m["ok"] for m in loop_metas),
                })
                continue

            # --- Sequential step ---
            tool_name = step.get("tool") or ""
            raw_args = step.get("args") or {}
            text, meta = await _run_one(
                mcp, tool_name, raw_args, results, i, ctx,
            )
            results.append(text)
            step_meta.append(meta)
            if stop_on_error and not meta["ok"]:
                return json.dumps({
                    "error": text,
                    "completed": i,
                    "results": results if return_all else [],
                })

        if return_all:
            return json.dumps({
                "steps": step_meta,
                "results": results,
            }, ensure_ascii=False)

        return results[-1] if results else json.dumps({"error": "no results"})

    @mcp.tool()
    async def batch_call(
        calls: list[dict],
        ctx: Context = None,
    ) -> str:
        """Execute multiple independent tool calls in parallel, one round trip.

        Unlike run_pipeline (sequential with result forwarding), batch_call
        runs all calls simultaneously with no data dependency between them.

        Use for independent operations:
          [{"tool":"extract_js_secrets","args":{"index":10}},
           {"tool":"extract_links","args":{"index":10}},
           {"tool":"detect_tech_stack","args":{"url":"https://x.com"}}]

        Token savings: N independent calls → 1 call. Each result returned
        with its tool name. Max 15 calls per batch.

        Args:
            calls: list of {"tool": "<name>", "args": {}} dicts. Max 15.
        """
        if not calls:
            return json.dumps({"error": "empty batch"})
        if len(calls) > _MAX_BATCH:
            return json.dumps({"error": f"max {_MAX_BATCH} calls per batch"})

        sem = asyncio.Semaphore(_PARALLEL_CONCURRENCY)

        async def _one(call: dict, idx: int) -> dict:
            async with sem:
                tool_name = call.get("tool") or ""
                tool = _lookup_tool(mcp, tool_name)
                if tool is None:
                    _audit_step(tool_name, idx, ok=False, error="not found")
                    return {"tool": tool_name, "ok": False,
                            "error": f"unknown tool {tool_name!r}"}
                raw_args = call.get("args") or {}
                if not isinstance(raw_args, dict):
                    raw_args = {}
                try:
                    raw_result = await tool.run(raw_args, context=ctx)
                    text = _truncate(_result_to_str(raw_result))
                    _audit_step(tool_name, idx, ok=True, chars=len(text))
                    return {"tool": tool_name, "ok": True, "result": text}
                except Exception as exc:
                    _audit_step(tool_name, idx, ok=False, error=str(exc))
                    return {"tool": tool_name, "ok": False, "error": str(exc)}

        results = await asyncio.gather(*(_one(c, i) for i, c in enumerate(calls)))
        return json.dumps({"results": list(results)}, ensure_ascii=False)

    @mcp.tool()
    async def describe_tools(names: list[str], detail: str = "short") -> str:
        """Return input schemas for multiple tools in one call.

        Batch lazy-loading: fetch schemas for N tools in one round trip
        instead of N run_tool(name) calls. Use after pick_tool(task) or
        list_tier1_tools() identifies the tools you need.

        Args:
            names: list of tool names (max 25).
            detail: 'short' (default) returns a one-liner description per
                tool; 'full' returns the original docstring. Short cuts
                token cost by roughly 85 percent for large lookups.
        """
        from praetor.tools._desc_compact import get_compact

        if len(names) > 25:
            return json.dumps({"error": "max 25 tools per call"})

        detail_norm = detail if detail in ("short", "full") else "short"
        schemas: list[dict] = []
        for name in names:
            tool = _lookup_tool(mcp, name)
            if tool is None:
                schemas.append({"tool": name, "error": "not found"})
                continue
            if detail_norm == "full":
                description = tool.description
            else:
                description = get_compact(name, tool.description)
            schemas.append({
                "tool": name,
                "description": description,
                "input_schema": tool.parameters,
            })
        return json.dumps(schemas, ensure_ascii=False)

    @mcp.tool()
    async def search_tools(
        query: str, max_results: int = 10, detail: str = "short"
    ) -> str:
        """Search the tool catalog by keyword. Returns matching tool names,
        descriptions, and input schemas — like Cloudflare Code Mode's search
        tool but over the Praetor tool surface.

        Use BEFORE run_pipeline or batch_call to discover which tools exist
        for a task. Replaces multiple pick_tool/describe_tools round trips.

        Args:
            query: natural-language description of what you need.
            max_results: max tools to return (default 10, max 25).
            detail: 'short' (default) returns a one-liner per tool; 'full'
                returns the full docstring.
        """
        from praetor.tools._desc_compact import get_compact
        max_results = max(1, min(max_results, 25))
        detail_norm = detail if detail in ("short", "full") else "short"
        tm = getattr(mcp, "_tool_manager", None)
        all_tools: dict = {}
        if tm:
            all_tools.update(getattr(tm, "_tools", {}))
        all_tools.update(_lanes.HIDDEN)
        all_tools.update(_tool_rag.HIDDEN_BY_RAG)

        if not all_tools:
            return json.dumps({"results": [], "total": 0})

        from praetor._tool_rag import _tokenize, _BM25, _tool_document

        names: list[str] = []
        docs: list[list[str]] = []
        for name, tool in all_tools.items():
            names.append(name)
            docs.append(_tokenize(_tool_document(tool)))

        query_tokens = _tokenize(query)
        if not query_tokens:
            return json.dumps({"error": "empty query"})

        scorer = _BM25(names, docs)
        ranked = scorer.score(query_tokens)

        results: list[dict] = []
        for name, score in ranked[:max_results]:
            if score <= 0:
                break
            tool = all_tools.get(name)
            if tool is None:
                continue
            raw_desc = getattr(tool, "description", "")
            if detail_norm == "full":
                desc_out = raw_desc
            else:
                desc_out = get_compact(name, raw_desc)
            results.append({
                "tool": name,
                "score": round(score, 2),
                "description": desc_out,
                "input_schema": getattr(tool, "parameters", {}),
            })

        return json.dumps({
            "results": results,
            "total": len(all_tools),
            "query": query,
        }, ensure_ascii=False)


__all__ = ["register"]
