from __future__ import annotations

import json
import os
import sys
from typing import Any

from app.audit import AuditStore
from app.models import ReviewDecisionRequest, RiskLevel, TriageRequest
from app.policies import PolicyRegistry
from app.triage import TriageEngine

TOOLS_SCHEMA = [
    {
        "name": "list_policy_packs",
        "description": "List all available swappable YAML Policy Packs.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "triage_request",
        "description": (
            "Redact PII/secrets, retrieve policy citations, classify risk, "
            "enforce safety floor, and log to SHA-256 audit chain."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "pack_id": {"type": "string"},
                "title": {"type": "string"},
                "body": {"type": "string"},
                "requester_role": {"type": "string"},
                "system_name": {"type": "string"},
                "metadata": {"type": "object"},
            },
            "required": ["pack_id", "title", "body"],
        },
    },
    {
        "name": "get_pending_reviews",
        "description": "Fetch pending Human-in-the-Loop review cases from the Review Desk queue.",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "default": 20}},
        },
    },
    {
        "name": "submit_review_decision",
        "description": (
            "Record a human reviewer decision (approve|reject|escalate|override) on a case."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string"},
                "reviewer": {"type": "string"},
                "decision": {
                    "type": "string",
                    "enum": ["approve", "reject", "escalate", "override"],
                },
                "override_risk_level": {"type": "string", "enum": ["GREEN", "YELLOW", "RED"]},
                "notes": {"type": "string"},
            },
            "required": ["case_id", "reviewer", "decision"],
        },
    },
    {
        "name": "verify_audit_chain",
        "description": "Verify the SHA-256 hash-chained audit log for tamper evidence.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


class TriageMCPServer:
    """Lightweight stdio JSON-RPC 2.0 MCP server for n8n-ai-triage-desk."""

    def __init__(self, engine: TriageEngine) -> None:
        self.engine = engine

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "list_policy_packs":
            return {"packs": [p.to_summary() for p in self.engine.registry.list_packs()]}
        if name == "triage_request":
            req = TriageRequest(**{**arguments, "source": "mcp"})
            return self.engine.triage(req).model_dump()
        if name == "get_pending_reviews":
            limit = int(arguments.get("limit", 20))
            recs = self.engine.store.list_reviews(status="PENDING_REVIEW", limit=limit)
            return {"reviews": [r.model_dump() for r in recs]}
        if name == "submit_review_decision":
            case_id = str(arguments["case_id"])
            override = arguments.get("override_risk_level")
            decision_req = ReviewDecisionRequest(
                reviewer=str(arguments["reviewer"]),
                decision=str(arguments["decision"]),
                override_risk_level=RiskLevel(override) if override else None,
                notes=str(arguments.get("notes", "")),
            )
            updated, audit_hash = self.engine.store.record_decision(case_id, decision_req)
            return {"review": updated.model_dump(), "audit_hash": audit_hash}
        if name == "verify_audit_chain":
            return self.engine.store.verify_chain().model_dump()
        raise ValueError(f"Unknown MCP tool: {name!r}")

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        req_id = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") or {}
        try:
            if method == "initialize":
                result: Any = {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "n8n-ai-triage-desk", "version": "0.1.0"},
                    "capabilities": {"tools": {}},
                }
            elif method == "tools/list":
                result = {"tools": TOOLS_SCHEMA}
            elif method == "tools/call":
                tool_out = self.call_tool(params["name"], params.get("arguments") or {})
                result = {"content": [{"type": "text", "text": json.dumps(tool_out, indent=2)}]}
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": str(exc)},
            }


def main() -> None:
    registry = PolicyRegistry()
    store = AuditStore(os.getenv("TRIAGE_DB_PATH", "data/audit.sqlite3"))
    server = TriageMCPServer(TriageEngine(registry=registry, store=store))
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        response = server.handle_message(json.loads(line))
        sys.stdout.write(json.dumps(response) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
