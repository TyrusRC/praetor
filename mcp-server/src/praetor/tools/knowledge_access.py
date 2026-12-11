"""Cross-host knowledge-base access — the probe-class categories as TOOLS.

The knowledge base under `praetor/knowledge/*.json` (probe classes + their
matchers + craft guidance) is exposed as the `burp://knowledge/*` MCP Resources,
but a Tools-only host (dsh / Codex) cannot read resources. `list_knowledge` /
`get_knowledge` give the same content as tools so any host can inspect a class
before pointing `auto_probe(categories=[...])` at it. Mirrors skills_access.

`auto_probe` / `pick_tool` consume the KB internally — reach for these only to
read a category raw. Category JSON can be large; pull one deliberately.
"""

from __future__ import annotations

import json
from pathlib import Path

from mcp.server.fastmcp import FastMCP

# mcp-server/src/praetor/tools/knowledge_access.py -> parents[1] == praetor pkg
KNOWLEDGE_DIR = Path(__file__).resolve().parents[1] / "knowledge"


def knowledge_entries() -> list[dict]:
    """Pure: every category's {name, contexts, description}, sorted. [] if no dir."""
    if not KNOWLEDGE_DIR.exists():
        return []
    out = []
    for f in sorted(KNOWLEDGE_DIR.glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            out.append({
                "name": f.stem,
                "contexts": len(data.get("contexts") or {}),
                "description": (data.get("description") or data.get("category") or "")[:120],
            })
        except Exception as e:  # a malformed KB file must not hide the rest
            out.append({"name": f.stem, "contexts": 0, "description": f"parse error: {e}"})
    return out


def read_knowledge(category: str) -> dict:
    """Pure: {name, data} for one category's JSON, or {error, available}. Traversal-safe."""
    if not category or "/" in category or "\\" in category:
        return {"error": "invalid category name"}
    path = (KNOWLEDGE_DIR / f"{category}.json").resolve()
    try:
        path.relative_to(KNOWLEDGE_DIR.resolve())
    except ValueError:
        return {"error": "invalid category name"}
    if not path.exists():
        return {"error": f"unknown category {category!r}",
                "available": [e["name"] for e in knowledge_entries()]}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:
        return {"error": f"parse error in {category}: {e}"}
    return {"name": category, "data": data}


def _load_kb_index() -> list[dict]:
    """`_kb_index.json` as a list of entries, or [] when unreadable."""
    p = KNOWLEDGE_DIR / "_kb_index.json"
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return []
    return data if isinstance(data, list) else []


_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _sev_ge(entry_sev: str, floor: str) -> bool:
    return _SEV_RANK.get((entry_sev or "").lower(), 0) >= _SEV_RANK.get((floor or "").lower(), 0)


def register(mcp: FastMCP) -> None:
    @mcp.tool()
    async def list_knowledge(
        tech: str = "",
        chains_from: str = "",
        min_severity: str = "",
    ) -> dict:
        """List the knowledge-base probe classes (categories) as a TOOL.

        Without filters, returns every non-reference-only category as
        `{name, contexts, description}`. With filters, consults `_kb_index.json`
        and keeps only matching entries; the richer index fields
        (`tech_stack`, `chains_with`, `top_severity`, `cwe_ids`) are included
        when any filter is active.

        Args:
            tech: keep categories whose `tech_stack` contains this tag
                (e.g. 'aspnet', 'django', 'nginx'). Case-insensitive.
            chains_from: keep categories that another category chains INTO —
                i.e. the given category's `chains_with` list, OR categories
                that list the given one in their own `chains_with`.
            min_severity: keep categories whose `top_severity` is at least this
                tier (info|low|medium|high|critical).
        """
        tech_l = (tech or "").strip().lower()
        chain_l = (chains_from or "").strip().lower()
        sev_l = (min_severity or "").strip().lower()

        if not (tech_l or chain_l or sev_l):
            entries = knowledge_entries()
            return {"count": len(entries), "categories": entries}

        idx = _load_kb_index()
        if not idx:
            return {"count": 0, "categories": [],
                    "error": "_kb_index.json missing — run _generate_index.py"}

        # Pre-compute reverse chain map for the `chains_from` filter.
        chains_into: dict[str, set[str]] = {}
        for e in idx:
            cat = (e.get("category") or "").lower()
            for ch in e.get("chains_with") or []:
                chains_into.setdefault(str(ch).lower(), set()).add(cat)

        seed_chain_set: set[str] = set()
        if chain_l:
            seed = next((e for e in idx if (e.get("category") or "").lower() == chain_l), None)
            if seed:
                seed_chain_set.update((c or "").lower() for c in (seed.get("chains_with") or []))
            seed_chain_set.update(chains_into.get(chain_l, set()))

        out: list[dict] = []
        for e in idx:
            cat = (e.get("category") or "").lower()
            if e.get("is_reference_only"):
                continue
            if tech_l and tech_l not in {t.lower() for t in (e.get("tech_stack") or [])}:
                continue
            if chain_l and cat not in seed_chain_set:
                continue
            if sev_l and not _sev_ge(e.get("top_severity") or "", sev_l):
                continue
            out.append({
                "name": e.get("category"),
                "contexts": e.get("context_count"),
                "description": (e.get("description") or "")[:200],
                "tech_stack": e.get("tech_stack") or [],
                "chains_with": e.get("chains_with") or [],
                "top_severity": e.get("top_severity"),
                "cwe_ids": e.get("cwe_ids") or [],
            })
        out.sort(key=lambda r: (_SEV_RANK.get((r.get("top_severity") or "").lower(), 0),
                                r.get("name") or ""), reverse=True)
        return {"count": len(out), "categories": out,
                "filters": {"tech": tech, "chains_from": chains_from,
                            "min_severity": min_severity}}

    @mcp.tool()
    async def get_knowledge(category: str) -> dict:
        """Load one knowledge category's raw JSON (probes + matchers + craft guidance).

        Call `list_knowledge()` first for names. Returns {name, data} or
        {error, available}. Note: category JSON can be large — `auto_probe`
        already consumes the KB internally; read raw only when you need it.

        Args:
            category: category file stem, e.g. 'sqli', 'ssrf', 'idor'.
        """
        return read_knowledge(category)

    @mcp.tool()
    async def search_knowledge(query: str, max_results: int = 10) -> dict:
        """Semantic-ish search over the knowledge base using BM25.

        Scores each category against the query over its description, every
        context description, and `craft_guidance`. Returns top `max_results`
        with a score and a one-line hook — the retrieval primitive the LLM
        reaches for when `pick_tool` / keyword lookup misses.

        Deterministic: no embeddings, no external calls. The BM25 scorer is the
        same one that powers `search_tools`.

        Args:
            query: natural-language text (e.g. 'bypass CDN cache per-user' or
                'OAuth redirect_uri abuse').
            max_results: 1–25, default 10.
        """
        max_results = max(1, min(int(max_results or 10), 25))
        q = (query or "").strip()
        if not q:
            return {"results": [], "total": 0, "error": "empty query"}
        try:
            from praetor._tool_rag import _BM25, _tokenize
        except Exception as e:
            return {"results": [], "total": 0, "error": f"BM25 unavailable: {e}"}

        idx = _load_kb_index()
        if not idx:
            # Fall back to directory scan if the index is absent.
            idx = [{"category": e["name"], "description": e["description"], "context_count": e["contexts"]}
                   for e in knowledge_entries()]

        names: list[str] = []
        docs: list[list[str]] = []
        meta: dict[str, dict] = {}
        for entry in idx:
            cat = entry.get("category")
            if not cat or entry.get("is_reference_only"):
                continue
            kb = read_knowledge(cat).get("data") or {}
            parts = [entry.get("description") or ""]
            parts.extend(str(x) for x in (kb.get("craft_guidance") or []))
            for ctx in (kb.get("contexts") or {}).values():
                if isinstance(ctx, dict):
                    parts.append(ctx.get("description") or "")
            parts.extend(entry.get("tech_stack") or [])
            parts.extend(entry.get("chains_with") or [])
            doc = " ".join(p for p in parts if p)
            names.append(cat)
            docs.append(_tokenize(doc))
            meta[cat] = entry

        query_tokens = _tokenize(q)
        if not query_tokens:
            return {"results": [], "total": 0, "error": "query did not tokenise"}

        scorer = _BM25(names, docs)
        ranked = scorer.score(query_tokens)
        results = []
        for name, score in ranked[:max_results]:
            if score <= 0:
                break
            e = meta.get(name) or {}
            results.append({
                "name": name,
                "score": round(float(score), 3),
                "description": (e.get("description") or "")[:200],
                "top_severity": e.get("top_severity"),
                "tech_stack": e.get("tech_stack") or [],
                "chains_with": e.get("chains_with") or [],
            })
        return {"results": results, "total": len(results), "query": q}
