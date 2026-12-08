"""Expedition rules engine — distinct from match-replace.

A rule couples a MATCH expression (dissector field predicate) with ACTIONS
(drop, annotate, webhook, etc). Match-replace rewrites bytes; rules TRIGGER
on bytes. Both coexist.

Wraps /rules, /rules/{id}, /rules/reorder, /rules/webhooks, /rules/from-message,
/rules/{id}/enable, /rules/{id}/move.
"""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from . import _client


_REQUIRED_RULE_KEYS = ("name", "match", "actions")


def _validate_rule_shape(rule: dict) -> str | None:
    """Minimum shape-check so a malformed dict is rejected before it
    crosses MCP → HTTP → Java. The authoritative validator is still
    RuleCodec on the server; this catches typos and forgotten keys
    at the client boundary."""
    if not isinstance(rule, dict):
        return "rule must be a dict"
    missing = [k for k in _REQUIRED_RULE_KEYS if k not in rule]
    if missing:
        return f"rule is missing required keys: {', '.join(missing)}"
    if not isinstance(rule["match"], dict):
        return "rule.match must be a dict (dissector field predicate)"
    if not isinstance(rule["actions"], list) or not rule["actions"]:
        return "rule.actions must be a non-empty list"
    return None


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def tcp_rules_list() -> dict:
        """List all rules and the webhooks-enabled flag."""
        return await _client.get("/rules")

    @mcp.tool()
    async def tcp_rules_get(rule_id: int) -> dict:
        """Get one rule by id."""
        return await _client.get(f"/rules/{rule_id}")

    @mcp.tool()
    async def tcp_rules_add(rule: dict, index: int = -1) -> dict:
        """Add a rule. Rule schema follows RuleCodec (see expedition docs):
        at minimum {name, enabled, match: {...}, actions: [...]}.

        Args:
            rule: rule object as a dict.
            index: insertion position (-1 = append).
        """
        err = _validate_rule_shape(rule)
        if err:
            return {"error": err}
        body = dict(rule)
        if index >= 0:
            body["index"] = index
        return await _client.post("/rules", json=body)

    @mcp.tool()
    async def tcp_rules_update(rule_id: int, rule: dict) -> dict:
        """Replace a rule's definition. Supply the full rule object."""
        err = _validate_rule_shape(rule)
        if err:
            return {"error": err}
        return await _client.put(f"/rules/{rule_id}", json=rule)

    @mcp.tool()
    async def tcp_rules_delete(rule_id: int) -> dict:
        """Delete one rule."""
        return await _client.delete(f"/rules/{rule_id}")

    @mcp.tool()
    async def tcp_rules_clear() -> dict:
        """Delete every rule."""
        return await _client.delete("/rules")

    @mcp.tool()
    async def tcp_rules_enable(rule_id: int, enabled: bool = True) -> dict:
        """Toggle a single rule."""
        return await _client.post(f"/rules/{rule_id}/enable", json={"enabled": enabled})

    @mcp.tool()
    async def tcp_rules_move(rule_id: int, to: int) -> dict:
        """Move a rule to position `to` in the ordered list."""
        return await _client.post(f"/rules/{rule_id}/move", json={"to": to})

    @mcp.tool()
    async def tcp_rules_reorder(ids: list[int]) -> dict:
        """Replace the full ordering by giving a list of rule ids in the new order."""
        return await _client.post("/rules/reorder", json={"ids": ids})

    @mcp.tool()
    async def tcp_rules_webhooks(enabled: bool) -> dict:
        """Globally enable or disable rule webhook delivery."""
        return await _client.post("/rules/webhooks", json={"enabled": enabled})

    @mcp.tool()
    async def tcp_rules_from_message(
        connection_id: int,
        message_id: int = -1,
        index: int = -1,
        add: bool = True,
    ) -> dict:
        """Synthesize a rule from captured traffic (RuleFromTraffic.fromConnection).

        Args:
            connection_id: capture connection id.
            message_id: optional specific message id; omit (-1) to pick by index.
            index: optional message index within the connection.
            add: True (default) adds the synthesized rule to the engine and
                returns {rule, ok}; False only returns the proposed rule.
        """
        body: dict = {"connection_id": connection_id, "add": add}
        if message_id >= 0:
            body["message_id"] = message_id
        if index >= 0:
            body["index"] = index
        return await _client.post("/rules/from-message", json=body)
