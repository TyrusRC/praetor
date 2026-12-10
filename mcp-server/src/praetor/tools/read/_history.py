"""Read: proxy history, request detail, scanner findings."""

from mcp.server.fastmcp import FastMCP

from praetor import client
from praetor.tools._errors import err
from praetor.tools._envelope import apply_fields, compact, paginate
from praetor.processing.formatters import format_proxy_table, format_findings
from ._helpers import _format_raw_findings, _slice_request_detail
from ._noise import is_noise


def register(mcp: FastMCP):

    @mcp.tool()
    async def get_proxy_history(
        limit: int = 50,
        offset: int = 0,
        filter_url: str = "",
        filter_method: str = "",
        filter_status: str = "",
        host: str = "",
        since_index: int = -1,
        drop_noise: bool = True,
    ) -> str:
        """Get HTTP proxy history from Burp Suite with optional filters.

        `drop_noise=True` (default) hides third-party CDN / ads / analytics /
        telemetry / static-media rows so the dump is the target's app + API
        traffic instead of the beacon/asset flood a real browser session captures
        — far cheaper to read. A footer notes how many were hidden; pass
        `drop_noise=False` for the raw list. JS/CSS/JSON/source-maps are kept.

        Performance notes:
          - `host` (exact domain match) is faster than `filter_url`
            (substring) — Burp parses the host once.
          - `since_index` short-circuits iteration: pass the last index you
            saw to tail new entries only (e.g. since_index=12000 on a
            50K-entry history skips 12000 iterations).
          - Both fields are optional; combining them (since_index + host)
            is the cheapest poll for "new entries on this domain only".

        Args:
            limit: Max items to return
            offset: Pagination offset (use since_index instead for polling)
            filter_url: URL substring filter (slower; use `host` if you only
                need an exact domain match)
            filter_method: HTTP method filter (GET/POST/etc)
            filter_status: Status code filter (exact match)
            host: Exact-host filter (e.g. 'api.target.tld') — preferred over
                filter_url for domain-only narrowing
            since_index: Return only entries with index > since_index
                (default -1 = no lower bound)
        """
        params = {"limit": limit, "offset": offset}
        if filter_url:
            params["filter_url"] = filter_url
        if filter_method:
            params["filter_method"] = filter_method
        if filter_status:
            params["filter_status"] = filter_status
        if host:
            params["host"] = host
        if since_index >= 0:
            params["since_index"] = since_index

        data = await client.get("/api/proxy/history", params=params)
        if "error" in data:
            return err(data['error'])
        hidden = 0
        if drop_noise:
            items = data.get("items") or []
            # A host/URL the caller is filtering on is being targeted on purpose —
            # never let the noise deny-list hide it (e.g. testing an extension host).
            keep = tuple(h for h in (host, filter_url) if h)
            kept = [e for e in items if not is_noise(e, keep)]
            hidden = len(items) - len(kept)
            data["items"] = kept
        out = format_proxy_table(data)
        if hidden:
            out += f"\n\n(hid {hidden} noise rows — drop_noise=False to include)"
        return out

    @mcp.tool()
    async def get_proxy_count() -> str:
        """Sub-millisecond proxy-history size check.

        Returns just the total count — useful for orientation before
        deciding whether to fetch the table, or to confirm new traffic is
        landing. Cheap enough to call repeatedly in a polling loop.
        """
        data = await client.get("/api/proxy/count")
        if "error" in data:
            return err(data['error'])
        return f"Proxy history: {data.get('count', 0)} entries"

    @mcp.tool()
    async def get_request_detail(
        index: int,
        full_body: bool = False,
        fields: list[str] | None = None,
        body_first: int = 1024,
        body_last: int = 0,
        max_body_bytes: int = 0,
    ) -> str | dict:
        """Get request/response details for a proxy history item.

        Args:
            index: Proxy history index
            full_body: Return complete response body without truncation (str mode only)
            fields: When provided, return a dict containing only these fields.
                Whitelist: method, url, host, path, query_params, status_code,
                mime_type, content_type, response_length, request_headers,
                response_headers, request_body, response_body, has_form,
                has_redirect, location_header, set_cookie, error_markers.
                Common triage slice: ['status_code', 'content_type', 'has_form',
                'has_redirect', 'location_header'] — ~99% token reduction vs str.
            body_first: Head bytes to keep when fields= slice includes bodies
                (default 1024). Ignored when max_body_bytes>0.
            body_last: Tail bytes to keep when fields= slice includes bodies
                (default 0). Ignored when max_body_bytes>0.
            max_body_bytes: When >0 (recommended, 4096 is a good default),
                cap request/response body length and stamp the envelope with
                `truncated=True` + `response_body_sha256`/`request_body_sha256`
                so the caller can detect elision and re-fetch. Supersedes the
                legacy body_first/body_last head+tail slice.
        """
        data = await client.get(f"/api/proxy/history/{index}")
        if "error" in data:
            return {"error": data["error"]} if fields else f"Error: {data['error']}"

        if fields:
            return _slice_request_detail(data, fields, body_first, body_last, max_body_bytes)

        # Legacy str format — preserve existing behavior for backwards compat
        lines = []
        lines.append(f"=== Request [{data.get('method')}] {data.get('url')} ===")
        lines.append("")

        for h in data.get("request_headers", []):
            lines.append(f"  {h['name']}: {h['value']}")
        req_body = data.get("request_body", "")
        if req_body:
            lines.append(f"\n--- Request Body ({len(req_body)} chars) ---")
            lines.append(req_body[:5000])

        lines.append(f"\n=== Response [{data.get('status_code')}] ({data.get('response_length', 0)} bytes, {data.get('mime_type', '')}) ===")
        for h in data.get("response_headers", []):
            lines.append(f"  {h['name']}: {h['value']}")
        resp_body = data.get("response_body", "")
        if resp_body:
            max_body = 0 if full_body else 5000
            lines.append(f"\n--- Response Body ({len(resp_body)} chars) ---")
            if max_body > 0 and len(resp_body) > max_body:
                lines.append(resp_body[:max_body] + f"\n...[truncated, {len(resp_body)} total chars — use full_body=True for complete response]")
            else:
                lines.append(resp_body)

        return "\n".join(lines)

    @mcp.tool()
    async def get_scanner_findings(
        severity: str = "",
        confidence: str = "",
        host: str = "",
        limit: int = 25,
        offset: int = 0,
        actionable_only: bool = True,
        summary_only: bool = False,
        fields: list[str] | None = None,
    ) -> str | dict:
        """Get scanner/audit findings from Burp Suite Professional with noise filtering.

        Args:
            severity: Filter by severity (HIGH, MEDIUM, LOW, INFORMATION)
            confidence: Filter by confidence (CERTAIN, FIRM, TENTATIVE)
            host: Substring-match the finding's base URL (e.g. the current
                target's hostname) to isolate one target's issues — Burp's
                findings are project-wide and mix every host you've scanned.
            limit: Max findings per page (default 25)
            offset: Pagination offset
            actionable_only: Filter out noise/informational findings (default True). Set False to see everything.
            summary_only: Return counts/metadata only
            fields: Per-finding allowlist (e.g. ['name','severity','confidence','url'])
        """
        params = {"limit": 500}
        if severity:
            params["severity"] = severity
        if confidence:
            params["confidence"] = confidence
        if host:
            params["host"] = host

        data = await client.get("/api/scanner/findings", params=params)
        if "error" in data:
            if summary_only or fields:
                return {"error": data["error"]}
            return err(data['error'])

        if summary_only or fields:
            items = data.get("findings") or data.get("items") or []
            total = len(items)
            page, off, next_off = paginate(items, limit=limit, offset=offset)
            counts: dict = {}
            for f in items:
                s = str(f.get("severity", "?")).lower()
                counts[s] = counts.get(s, 0) + 1
            out: dict = {"total": total, "counts": counts, "returned": len(page), "offset": off}
            if next_off is not None:
                out["next_offset"] = next_off
            if not summary_only:
                out["findings"] = [apply_fields(f, fields) for f in page] if fields else page
            return compact(out)

        if not actionable_only and severity == "INFORMATION":
            # Raw mode: skip filtering for explicit INFORMATION requests
            return _format_raw_findings(data)

        return format_findings(data)
